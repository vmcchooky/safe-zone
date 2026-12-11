package feed

import (
	"fmt"
	"io"
	"net"
	"sort"
	"strings"

	"safe-zone/internal/analysis"
)

type AdmissionMode string

const (
	AdmissionLegacy AdmissionMode = "legacy"
	AdmissionShadow AdmissionMode = "corroborated-url-host-shadow"
	AdmissionFilter AdmissionMode = "corroborated-url-host-filter"
)

type AdmissionStats struct {
	Mode                   AdmissionMode `json:"mode"`
	AuthoritativeHosts     int           `json:"authoritative_hosts"`
	ContextualHosts        int           `json:"contextual_hosts"`
	URLHosts               int           `json:"url_hosts"`
	PathScopedURLHosts     int           `json:"path_scoped_url_hosts"`
	CorroboratedURLHosts   int           `json:"corroborated_url_hosts"`
	AuthoritativeRetention float64       `json:"authoritative_retention"`
}

type AdmissionPlan struct {
	Authoritative []string       `json:"authoritative"`
	Contextual    []string       `json:"contextual"`
	ParseStats    ParseStats     `json:"parse_stats"`
	Stats         AdmissionStats `json:"admission_stats"`
	// UnclassifiableDomains counts distinct domains that were not admitted
	// because the per-domain state map reached its cap. They are neither
	// authoritative nor contextual: they were seen and then dropped, which is
	// the safe direction, and this is how a reader of the plan knows.
	UnclassifiableDomains int `json:"unclassifiable_domains"`
}

// ShadowDiff measures what the evaluation-only Filter mode would drop from
// a Shadow sync, without changing the loaded set. It answers the M7 sizing
// question (how many runtime members are URL-only contextual) from real
// sync data instead of estimates.
type ShadowDiff struct {
	// ContextualLoaded counts contextual members the Shadow sync loads
	// that Filter would refuse.
	ContextualLoaded int `json:"contextual_loaded"`
	// ContextualPSLRefused counts contextual candidates refused as public
	// suffixes before the Filter comparison.
	ContextualPSLRefused int `json:"contextual_psl_refused"`
	// ContextualSharedHostRefused counts contextual candidates refused as
	// shared serving hosts before the Filter comparison.
	ContextualSharedHostRefused int `json:"contextual_shared_host_refused"`
	// Sample holds the first entries of the sorted contextual list,
	// bounded so sync reports stay small.
	Sample []string `json:"sample,omitempty"`
}

// shadowSampleCap bounds the ShadowDiff sample.
const shadowSampleCap = 50

// summarizeShadowGapFromVerdicts derives the ShadowDiff from verdicts the
// caller already computed while filtering the merged plan, so the PSL and
// shared-host checks run once per domain instead of again here.
func summarizeShadowGapFromVerdicts(contextual []string, verdicts map[string]admissionVerdict) *ShadowDiff {
	diff := &ShadowDiff{}
	for _, domain := range contextual {
		verdict := verdicts[domain]
		if verdict.pslRefused {
			diff.ContextualPSLRefused++
		}
		if verdict.sharedRefused {
			diff.ContextualSharedHostRefused++
		}
		if verdict.refused() {
			continue
		}
		diff.ContextualLoaded++
		if len(diff.Sample) < shadowSampleCap {
			diff.Sample = append(diff.Sample, domain)
		}
	}
	sort.Strings(diff.Sample)
	return diff
}

// SummarizeShadowGap computes the Filter gap over one Shadow plan's
// contextual list. Pure: shared-root refusal here never touches ParseStats
// counters (the runtime list filter below records those). The caller passes
// plan order (sorted); the sample is re-sorted defensively.
func SummarizeShadowGap(contextual []string) *ShadowDiff {
	diff := &ShadowDiff{}
	for _, domain := range contextual {
		pslRefused := isPublicSuffixMember(domain)
		sharedHostRefused := analysis.IsSharedServingHost(domain) || analysis.IsSharedHostingRoot(domain)
		if pslRefused {
			diff.ContextualPSLRefused++
		}
		if sharedHostRefused {
			diff.ContextualSharedHostRefused++
		}
		if pslRefused || sharedHostRefused {
			continue
		}
		diff.ContextualLoaded++
		if len(diff.Sample) < shadowSampleCap {
			diff.Sample = append(diff.Sample, domain)
		}
	}
	// Deterministic sample regardless of caller order (plan output is
	// already sorted; defense in depth for report stability).
	sort.Strings(diff.Sample)
	return diff
}

type admissionState struct {
	authoritative bool
	urlSeen       bool
	pathScoped    bool
	resourceSeen  bool
	firstResource [32]byte
	corroborated  bool
}

func NormalizeAdmissionMode(value string) (AdmissionMode, error) {
	mode := AdmissionMode(strings.TrimSpace(value))
	if mode == "" {
		return AdmissionLegacy, nil
	}
	switch mode {
	case AdmissionLegacy, AdmissionShadow, AdmissionFilter:
		return mode, nil
	default:
		return "", fmt.Errorf("unsupported feed admission mode %q", value)
	}
}

// PlanAdmission classifies whole-domain evidence as authoritative and demotes
// singleton path-scoped URL hosts to contextual evidence. A second distinct URL
// resource corroborates the host. IP URL indicators remain authoritative because
// their address is already the narrowest host-level identity available here.
func PlanAdmission(r io.Reader, mode AdmissionMode) (AdmissionPlan, error) {
	return planAdmissionWithLimit(r, mode, resolvedFeedDomainLimit())
}

// planAdmissionWithLimit is PlanAdmission with an explicit cap on the
// per-domain state map, so tests can exercise the bound without a
// multi-million-domain feed.
func planAdmissionWithLimit(r io.Reader, mode AdmissionMode, limit int) (AdmissionPlan, error) {
	mode, err := NormalizeAdmissionMode(string(mode))
	if err != nil {
		return AdmissionPlan{}, err
	}
	// A non-positive limit means unbounded, per the documented meaning of
	// SAFE_ZONE_FEED_MAX_DISTINCT_DOMAINS=0. Normalising at the boundary rather
	// than only at the environment reader keeps every caller correct: a raw 0
	// made len(states) >= limit true for every domain, so an "unbounded" run
	// classified everything as unclassifiable and ingested nothing.
	if limit <= 0 {
		limit = unboundedFeedDomains
	}
	// states is bounded for the same reason as the parser's deduplication set:
	// one entry per distinct domain, each a heap-allocated struct, and a
	// hostile feed can name millions. Past the cap the domain is not retained,
	// so it cannot be classified — which means it is *not* admitted. That is
	// the safe direction (an unclassified IOC is dropped rather than trusted)
	// and the overflow is counted on the plan so the operator sees it.
	states := make(map[string]*admissionState)
	overCapacity := 0
	var parseStats ParseStats
	err = ParseEachIndicator(r, func(indicator Indicator, _ bool) error {
		state := states[indicator.Domain]
		if state == nil {
			// A non-positive limit means unbounded, per
			// SAFE_ZONE_FEED_MAX_DISTINCT_DOMAINS=0. Testing it unguarded made
			// len(states) >= 0 true for every domain, so an "unbounded" run
			// classified everything as unclassifiable and ingested nothing.
			if limit >= 0 && len(states) >= limit {
				overCapacity++
				return nil
			}
			state = &admissionState{}
			states[indicator.Domain] = state
		}
		if indicator.Kind == IndicatorURL {
			state.urlSeen = true
			state.pathScoped = state.pathScoped || indicator.PathScoped
		}
		if mode == AdmissionLegacy || indicator.Kind == IndicatorDomain || !indicator.PathScoped || net.ParseIP(indicator.Domain) != nil {
			state.authoritative = true
			return nil
		}
		if !state.resourceSeen {
			state.firstResource = indicator.resourceFingerprint
			state.resourceSeen = true
			return nil
		}
		if indicator.resourceFingerprint != state.firstResource {
			state.authoritative = true
			state.corroborated = true
		}
		return nil
	}, &parseStats)
	if err != nil {
		return AdmissionPlan{}, err
	}

	plan := AdmissionPlan{ParseStats: parseStats, Stats: AdmissionStats{Mode: mode}}
	// Unclassifiable because the state map was full. Surfaced on the plan so the
	// sync report and the operator both see that coverage was reduced, rather
	// than the plan quietly describing a smaller feed than was downloaded.
	plan.UnclassifiableDomains = overCapacity
	for domain, state := range states {
		if state.urlSeen {
			plan.Stats.URLHosts++
		}
		if state.pathScoped {
			plan.Stats.PathScopedURLHosts++
		}
		if state.corroborated {
			plan.Stats.CorroboratedURLHosts++
		}
		if state.authoritative {
			plan.Authoritative = append(plan.Authoritative, domain)
			continue
		}
		plan.Contextual = append(plan.Contextual, domain)
	}
	sort.Strings(plan.Authoritative)
	sort.Strings(plan.Contextual)
	plan.Stats.AuthoritativeHosts = len(plan.Authoritative)
	plan.Stats.ContextualHosts = len(plan.Contextual)
	if parseStats.Valid > 0 {
		plan.Stats.AuthoritativeRetention = float64(len(plan.Authoritative)) / float64(parseStats.Valid)
	}
	return plan, nil
}
