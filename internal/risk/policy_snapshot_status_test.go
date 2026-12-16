package risk

import (
	"context"
	"testing"
)

// A failed snapshot refresh keeps the previous snapshot in force with no
// other signal, so the failure must be countable and the last successful
// load stamped: an operator (or alert rule) needs to tell "healthy" from
// "serving a snapshot of unknown age" via /v1/status.
func TestPolicySnapshotRefreshFailureIsVisibleInStatus(t *testing.T) {
	svc, _ := newOverrideTestService(t)

	before := svc.DecisionPipelineStatus()
	if before.PolicySnapshotLoadedAt == "" {
		t.Fatal("expected initial snapshot load to stamp policy_snapshot_loaded_at")
	}
	if before.PolicySnapshotRefreshFailures != 0 || before.PolicySnapshotConsecutiveRefreshFailures != 0 {
		t.Fatalf("fresh service snapshot failures = %d/%d, want 0/0",
			before.PolicySnapshotRefreshFailures, before.PolicySnapshotConsecutiveRefreshFailures)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := svc.RefreshPolicySnapshot(cancelled); err == nil {
		t.Fatal("refresh with cancelled context must fail")
	}

	failed := svc.DecisionPipelineStatus()
	if failed.PolicySnapshotRefreshFailures != 1 || failed.PolicySnapshotConsecutiveRefreshFailures != 1 {
		t.Fatalf("after failed refresh failures = %d/%d, want 1/1",
			failed.PolicySnapshotRefreshFailures, failed.PolicySnapshotConsecutiveRefreshFailures)
	}
	if failed.PolicySnapshotLastFailureAt == "" {
		t.Fatal("expected policy_snapshot_last_failure_at to be stamped")
	}
	if failed.PolicySnapshotLoadedAt != before.PolicySnapshotLoadedAt {
		t.Fatalf("loaded_at moved on failure: %q -> %q", before.PolicySnapshotLoadedAt, failed.PolicySnapshotLoadedAt)
	}

	if err := svc.RefreshPolicySnapshot(context.Background()); err != nil {
		t.Fatalf("refresh after failure: %v", err)
	}
	recovered := svc.DecisionPipelineStatus()
	if recovered.PolicySnapshotRefreshFailures != 1 || recovered.PolicySnapshotConsecutiveRefreshFailures != 0 {
		t.Fatalf("after recovery failures = %d/%d, want total 1 / consecutive 0",
			recovered.PolicySnapshotRefreshFailures, recovered.PolicySnapshotConsecutiveRefreshFailures)
	}
}
