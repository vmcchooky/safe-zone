package store

import (
	"context"
	"testing"
)

func mustPolicyRevision(ctx context.Context, t *testing.T, db *DB) int64 {
	t.Helper()
	revision, err := db.GetPolicyRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return revision
}

// Every path that writes a policy table bumps the durable revision in the
// same transaction: a reader that polls the revision never learns about a
// write late, and a refresh that races a write reloads.
func TestPolicyRevisionBumpsOnEveryPolicyWrite(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	seeded := mustPolicyRevision(ctx, t, db)
	if seeded < 1 {
		t.Fatalf("a fresh database creates the default group; policy revision = %d, want >= 1", seeded)
	}
	step := func(label string, want int64) {
		t.Helper()
		if got := mustPolicyRevision(ctx, t, db); got != want {
			t.Fatalf("revision after %s = %d, want %d", label, got, want)
		}
	}

	groupID, err := db.CreateGroup(ctx, "wave5", "test", []string{"social_media"}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	step("create group", seeded+1)

	if err := db.UpdateGroup(ctx, groupID, "wave5", "test", []string{"ads"}, false, true); err != nil {
		t.Fatal(err)
	}
	step("update group", seeded+2)

	mappingID, err := db.AddMappingInt(ctx, "ip", "198.51.100.7", groupID)
	if err != nil {
		t.Fatal(err)
	}
	step("add mapping", seeded+3)

	if err := db.UpsertGroupOverride(ctx, groupID, "grouped.example.com", "block", "test"); err != nil {
		t.Fatal(err)
	}
	step("upsert group override", seeded+4)

	if err := db.DeleteGroupOverride(ctx, groupID, "grouped.example.com"); err != nil {
		t.Fatal(err)
	}
	step("delete group override", seeded+5)

	if err := db.DeleteMapping(ctx, mappingID); err != nil {
		t.Fatal(err)
	}
	step("delete mapping", seeded+6)

	if err := db.UpsertOverride(ctx, "global.example.com", "allow", "test"); err != nil {
		t.Fatal(err)
	}
	step("upsert override", seeded+7)

	if err := db.DeleteOverride(ctx, "global.example.com"); err != nil {
		t.Fatal(err)
	}
	step("delete override", seeded+8)

	if err := db.DeleteGroup(ctx, groupID); err != nil {
		t.Fatal(err)
	}
	step("delete group", seeded+9)
}

// The two review paths that write overrides from inside their own
// transactions must move the same durable revision.
func TestAgentReviewPathsBumpPolicyRevision(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	before := mustPolicyRevision(ctx, t, db)

	proposal, err := db.CreateAgentProposal(ctx, AgentProposal{
		Domain:     "proposal-revision.example.com",
		Action:     "block",
		Score:      80,
		Confidence: 0.9,
		Reasons:    []string{"test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ReviewAgentProposal(ctx, proposal.ID, true, "reviewer", "ok"); err != nil {
		t.Fatal(err)
	}
	if got := mustPolicyRevision(ctx, t, db); got != before+1 {
		t.Fatalf("revision after proposal approval = %d, want %d (override written in-transaction)", got, before+1)
	}

	if _, err := db.ApproveFalsePositive(ctx, 0, "fp-revision.example.com", "wrongly blocked", "review", "reviewer", "report", "block"); err != nil {
		t.Fatal(err)
	}
	if got := mustPolicyRevision(ctx, t, db); got != before+2 {
		t.Fatalf("revision after false-positive approval = %d, want %d", got, before+2)
	}
}

// The snapshot publishes the revision and digest of the state it holds:
// the revision counts writes, the checksum identifies content, so a
// rewrite that changes nothing moves one and not the other.
func TestPolicySnapshotCarriesDurableRevisionAndChecksum(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	groupID, err := db.CreateGroup(ctx, "checksum", "test", nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertOverride(ctx, "checksum.example.com", "block", "test"); err != nil {
		t.Fatal(err)
	}

	snap, err := db.LoadPolicySnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	durable := mustPolicyRevision(ctx, t, db)
	if snap.Revision != durable {
		t.Fatalf("snapshot revision %d must equal the durable sequence %d", snap.Revision, durable)
	}
	if len(snap.Checksum) != 64 {
		t.Fatalf("snapshot checksum must be a sha256 hex digest, got %q", snap.Checksum)
	}

	if err := db.UpdateGroup(ctx, groupID, "checksum", "test", nil, false, false); err != nil {
		t.Fatal(err)
	}
	rewritten, err := db.LoadPolicySnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rewritten.Revision != snap.Revision+1 {
		t.Fatalf("rewrite bumped revision to %d, want %d", rewritten.Revision, snap.Revision+1)
	}
	if rewritten.Checksum != snap.Checksum {
		t.Fatalf("a write that changes no policy content must keep the checksum: %q -> %q", snap.Checksum, rewritten.Checksum)
	}

	if err := db.UpsertGroupOverride(ctx, groupID, "checksum.example.com", "allow", "changed"); err != nil {
		t.Fatal(err)
	}
	changed, err := db.LoadPolicySnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if changed.Revision <= rewritten.Revision {
		t.Fatalf("content change must advance the revision, got %d", changed.Revision)
	}
	if changed.Checksum == rewritten.Checksum {
		t.Fatal("a real content change must move the checksum")
	}
}

// The default-group seed runs on every open; a second run must neither
// insert nor bump.
func TestCreateDefaultGroupsIsIdempotent(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	before := mustPolicyRevision(ctx, t, db)
	if err := db.CreateDefaultGroups(ctx); err != nil {
		t.Fatal(err)
	}
	if after := mustPolicyRevision(ctx, t, db); after != before {
		t.Fatalf("re-running the default-group seed bumped the policy revision: %d -> %d", before, after)
	}
}
