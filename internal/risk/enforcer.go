package risk

import (
	"math"
	"strings"

	"safe-zone/internal/analysis"
	"safe-zone/internal/osint"
	"safe-zone/internal/whois"
)

// MLObservation is classifier evidence; it carries no verdict or score.
type MLObservation struct {
	Mode           analysis.MLMode `json:"mode,omitempty"`
	Action         string          `json:"action,omitempty"`
	Probability    float64         `json:"probability,omitempty"`
	ModelVersion   string          `json:"model_version,omitempty"`
	CanarySelected bool            `json:"canary_selected,omitempty"`
}

// VerdictEnforcer is the only risk-layer path that promotes advisory evidence
// into a Result.
type VerdictEnforcer interface {
	Enabled() bool
	EnforceML(MLObservation, analysis.Result) (analysis.Result, bool)
	EnforceOSINT(osint.Report, analysis.Result) (analysis.Result, bool)
	EnforceEnrichment(enrichmentSignals, analysis.Result) (analysis.Result, bool)
}

type verdictEnforcer struct {
	enabled     bool
	mlTelemetry *mlTelemetry
}

func newVerdictEnforcer(telemetry *mlTelemetry) *verdictEnforcer {
	return &verdictEnforcer{enabled: true, mlTelemetry: telemetry}
}

func (e *verdictEnforcer) Enabled() bool {
	return e != nil && e.enabled
}

func (e *verdictEnforcer) EnforceML(observation MLObservation, current analysis.Result) (analysis.Result, bool) {
	if !e.Enabled() ||
		observation.Mode != analysis.MLModeEnforce ||
		!observation.CanarySelected ||
		observation.Action != analysis.MLActionPromoteMalicious ||
		current.Verdict != analysis.VerdictSuspicious {
		return current, false
	}
	if e.mlTelemetry != nil {
		e.mlTelemetry.enforcePromotions.Add(1)
	}
	current.Verdict = analysis.VerdictMalicious
	current.Confidence = observation.Probability
	current.Score = int(math.Round(observation.Probability * 100))
	if current.Score < 70 {
		current.Score = 70
	}
	if current.Score > 100 {
		current.Score = 100
	}
	if current.Category != "phishing" && current.Category != "malware" {
		current.Category = "malware"
	}
	current.Reasons = append(current.Reasons, mlClassifierReason)
	if observation.ModelVersion != "" {
		current.Reasons = append(current.Reasons, "ml_classifier_model_version:"+observation.ModelVersion)
	}
	return current, true
}

func (e *verdictEnforcer) EnforceOSINT(report osint.Report, current analysis.Result) (analysis.Result, bool) {
	if !e.Enabled() || !report.ShouldBlock {
		return current, false
	}
	if current.Score < 90 {
		current.Score = 90
	}
	current.Verdict = analysis.VerdictMalicious
	if current.Confidence < 0.92 {
		current.Confidence = 0.92
	}
	current.Category = "phishing"
	if !reasonContains(current.Reasons, "public warning evidence") {
		current.Reasons = append(current.Reasons, "public warning evidence: official/trusted source reports phishing")
	}
	return current, true
}

func (e *verdictEnforcer) EnforceEnrichment(signals enrichmentSignals, result analysis.Result) (analysis.Result, bool) {
	if !e.Enabled() {
		return result, false
	}
	if signals.DNS != DNSOutcomeOK {
		result.Reasons = append(result.Reasons, signals.DNS.String())
	}
	tlsScore := signals.TLS.Score
	registeredDomain := whois.RegisteredDomain(result.Domain)
	isCDNOrTrustedInfra := analysis.IsCDNRoot(registeredDomain) || analysis.IsTrustedInfraSuffix(result.Domain)
	if signals.TLS.AdvisoryScore > 0 && (result.Score < minScoreForFullTLSWeight || isCDNOrTrustedInfra) {
		strong := tlsScore - signals.TLS.AdvisoryScore
		if strong < 0 {
			strong = 0
		}
		if tlsScore > strong+maxTLSAdvisoryPromotion {
			tlsScore = strong + maxTLSAdvisoryPromotion
		}
	}
	result.Score += tlsScore + signals.WHOIS.Score
	result.Reasons = append(result.Reasons, signals.TLS.Reasons...)
	result.Reasons = append(result.Reasons, signals.WHOIS.Reasons...)
	if result.Score > 100 {
		result.Score = 100
	}
	switch {
	case result.Score >= 70:
		result.Verdict = analysis.VerdictMalicious
	case result.Score >= 40:
		result.Verdict = analysis.VerdictSuspicious
	default:
		result.Verdict = analysis.VerdictSafe
	}
	result.Confidence = math.Min(1, 0.45+float64(result.Score)/120)
	return result, true
}

func reasonContains(reasons []string, needle string) bool {
	for _, reason := range reasons {
		if strings.Contains(reason, needle) {
			return true
		}
	}
	return false
}
