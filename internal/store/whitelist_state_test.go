package store

import (
	"context"
	"testing"
)

// The revision, the rows and the digest come from one read transaction,
// and the digest identifies content: re-importing the same set bumps the
// revision but keeps the checksum, so two processes publishing equal
// checksums are provably serving the same allow list.
func TestLoadWhitelistStatePairsRevisionRowsAndChecksum(t *testing.T) {
	t.Setenv("SAFE_ZONE_WHITELIST_MIN_ENTRIES", "0")
	t.Setenv("SAFE_ZONE_WHITELIST_MIN_PERCENT", "0")
	db := newTestDB(t)
	ctx := context.Background()

	empty, err := db.LoadWhitelistState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if empty.Revision != 0 || len(empty.Domains) != 0 || len(empty.Checksum) != 64 {
		t.Fatalf("empty whitelist state = %+v", empty)
	}

	if err := db.UpdateWhitelist(ctx, []string{"alpha.example", "beta.example"}); err != nil {
		t.Fatal(err)
	}
	first, err := db.LoadWhitelistState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if first.Revision < 1 || len(first.Domains) != 2 {
		t.Fatalf("first import state = %+v", first)
	}
	if first.Checksum == empty.Checksum {
		t.Fatal("importing domains must change the checksum")
	}

	if err := db.UpdateWhitelist(ctx, []string{"beta.example", "alpha.example"}); err != nil {
		t.Fatal(err)
	}
	second, err := db.LoadWhitelistState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if second.Revision <= first.Revision {
		t.Fatalf("re-import must bump the revision: %d -> %d", first.Revision, second.Revision)
	}
	if second.Checksum != first.Checksum {
		t.Fatalf("re-importing the same set must keep the checksum: %q -> %q", first.Checksum, second.Checksum)
	}

	if err := db.UpdateWhitelist(ctx, []string{"gamma.example"}); err != nil {
		t.Fatal(err)
	}
	third, err := db.LoadWhitelistState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if third.Checksum == second.Checksum {
		t.Fatal("changing the set must move the checksum")
	}
}
