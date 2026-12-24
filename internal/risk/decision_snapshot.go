package risk

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

type DecisionSnapshotStatus struct {
	ID                 string `json:"id"`
	AlgorithmRevision  string `json:"algorithm_revision"`
	ConfigRevision     string `json:"config_revision,omitempty"`
	ModelRevision      string `json:"model_revision,omitempty"`
	FeedRevision       string `json:"feed_revision,omitempty"`
	FeedRevisionKnown  bool   `json:"feed_revision_known"`
	BrandRevision      string `json:"brand_revision,omitempty"`
	BrandRevisionKnown bool   `json:"brand_revision_known"`
	PolicyRevision     int64  `json:"policy_revision"`
	WhitelistRevision  int64  `json:"whitelist_revision"`
	ExceptionsRevision string `json:"exceptions_revision,omitempty"`
}

func (s *Service) DecisionSnapshotStatus() DecisionSnapshotStatus {
	return s.decisionSnapshot()
}

func (s *Service) decisionSnapshot() DecisionSnapshotStatus {
	status := DecisionSnapshotStatus{AlgorithmRevision: analysisAlgorithmRevision}
	if s == nil {
		status.ID = decisionSnapshotID(status)
		return status
	}
	status.ConfigRevision = s.currentConfigRevision()
	if s.ml != nil {
		status.ModelRevision = s.ml.currentMLPolicyRevision()
	}
	s.lastRevisionMu.Lock()
	status.FeedRevision = s.lastFeedRevision
	status.BrandRevision = s.lastBrandRevision
	status.FeedRevisionKnown = s.lastRevisionsKnown
	status.BrandRevisionKnown = s.lastRevisionsKnown
	s.lastRevisionMu.Unlock()
	status.PolicyRevision = s.policySnapshotRevision.Load()
	if s.whitelist != nil {
		status.WhitelistRevision = s.whitelist.Revision()
	}
	if s.adblock != nil {
		if snapshot := s.adblock.adblockExceptions.Load(); snapshot != nil {
			status.ExceptionsRevision = snapshot.revision
		}
	}
	status.ID = decisionSnapshotID(status)
	return status
}

func decisionSnapshotID(status DecisionSnapshotStatus) string {
	feed := status.FeedRevision
	if !status.FeedRevisionKnown {
		feed = "unknown"
	}
	brand := status.BrandRevision
	if !status.BrandRevisionKnown {
		brand = "unknown"
	}
	material := fmt.Sprintf("algo=%s\ncfg=%s\nmodel=%s\nfeed=%s\nbrand=%s\npolicy=%d\nwhitelist=%d\nexceptions=%s\n",
		status.AlgorithmRevision, status.ConfigRevision, status.ModelRevision,
		feed, brand, status.PolicyRevision, status.WhitelistRevision, status.ExceptionsRevision)
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:8])
}

func (s *Service) rememberCacheRevisions(feedRevision, brandRevision string, known bool) {
	if s == nil || !known {
		return
	}
	s.lastRevisionMu.Lock()
	s.lastFeedRevision = feedRevision
	s.lastBrandRevision = brandRevision
	s.lastRevisionsKnown = true
	s.lastRevisionMu.Unlock()
}

func (s *Service) stampDecisionSnapshot(assess *Assessment) {
	if s == nil || assess == nil || assess.SnapshotID != "" {
		return
	}
	assess.SnapshotID = s.decisionSnapshot().ID
}
