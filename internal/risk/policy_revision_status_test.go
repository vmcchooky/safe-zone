package risk

import (
	"context"
	"testing"

	"safe-zone/internal/config"
)

// The published policy revision is the durable sequence from the store,
// not a per-process counter: two processes reporting the same pair of
// revision and checksum are provably serving the same policy state, and
// the reload event a writer publishes carries the sequence it wrote.
func TestPolicySnapshotRevisionTracksDurableSequence(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	svc := NewService(Options{
		AnalysisConfig: config.DefaultAnalysisConfig(),
		Store:          db,
	})
	t.Cleanup(func() { _ = svc.Close() })

	durableBefore, err := db.GetPolicyRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before := svc.DecisionSnapshotStatus().PolicyRevision; before != durableBefore {
		t.Fatalf("published policy revision %d must equal the durable sequence %d", before, durableBefore)
	}

	if err := svc.UpsertOverride(ctx, "policy-sequence.example.com", "block", "test"); err != nil {
		t.Fatal(err)
	}
	durableAfter, err := db.GetPolicyRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if durableAfter != durableBefore+1 {
		t.Fatalf("override write must bump the durable revision: %d -> %d", durableBefore, durableAfter)
	}

	if err := svc.RefreshPolicySnapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if got := svc.DecisionSnapshotStatus().PolicyRevision; got != durableAfter {
		t.Fatalf("decision snapshot policy revision = %d, want %d", got, durableAfter)
	}
	pipeline := svc.DecisionPipelineStatus()
	if pipeline.PolicySnapshotRevision != durableAfter {
		t.Fatalf("decision pipeline policy revision = %d, want %d", pipeline.PolicySnapshotRevision, durableAfter)
	}
	if len(pipeline.PolicySnapshotChecksum) != 64 {
		t.Fatalf("policy snapshot checksum must be a sha256 hex digest, got %q", pipeline.PolicySnapshotChecksum)
	}
	if got := svc.currentPolicySnapshotRevision(); got != durableAfter {
		t.Fatalf("reload events must carry the durable sequence %d, got %d", durableAfter, got)
	}
}

// The allow-list status publishes the digest of the rows the RAM index
// was built from, so a split between core-api and dns-resolver is
// visible without reading the database.
func TestWhitelistLoadStatusExposesChecksum(t *testing.T) {
	t.Setenv("SAFE_ZONE_WHITELIST_MIN_ENTRIES", "0")
	t.Setenv("SAFE_ZONE_WHITELIST_MIN_PERCENT", "0")
	db := newTestDB(t)
	ctx := context.Background()
	if err := db.UpdateWhitelist(ctx, []string{"alpha.example", "beta.example"}); err != nil {
		t.Fatal(err)
	}

	wl := NewWhitelist(db)
	if err := wl.LoadFromDB(); err != nil {
		t.Fatal(err)
	}
	status := wl.LoadStatus()
	if !status.Loaded || status.Revision < 1 {
		t.Fatalf("whitelist status after a successful load = %+v", status)
	}
	if len(status.Checksum) != 64 {
		t.Fatalf("whitelist status checksum must be a sha256 hex digest, got %q", status.Checksum)
	}
}
