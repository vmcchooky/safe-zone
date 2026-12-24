package risk

import "testing"

func TestStampDecisionSnapshotSetsOnce(t *testing.T) {
	s := &Service{}
	assess := newDomainAssessment()
	s.stampDecisionSnapshot(&assess)
	if assess.SnapshotID == "" {
		t.Fatal("snapshot ID not stamped")
	}
	assess.SnapshotID = "preset"
	s.stampDecisionSnapshot(&assess)
	if assess.SnapshotID != "preset" {
		t.Fatalf("snapshot ID = %q, want preset preserved", assess.SnapshotID)
	}
}

func TestDecisionSnapshotIDStableAndSensitive(t *testing.T) {
	base := DecisionSnapshotStatus{AlgorithmRevision: "a", ConfigRevision: "c1"}
	if decisionSnapshotID(base) != decisionSnapshotID(base) {
		t.Fatal("same status must digest to same ID")
	}
	changed := base
	changed.ConfigRevision = "c2"
	if decisionSnapshotID(base) == decisionSnapshotID(changed) {
		t.Fatal("config change must change snapshot ID")
	}
	known := base
	known.FeedRevisionKnown = true
	if decisionSnapshotID(base) == decisionSnapshotID(known) {
		t.Fatal("unknown feed revision must not collide with known empty")
	}
}
