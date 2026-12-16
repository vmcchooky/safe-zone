package store

import (
	"context"
	"testing"
)

// Regression: the snapshot loader appended CIDRs in scan order and
// GroupForClient returned the first containing CIDR, so a broad mapping
// inserted first shadowed a narrower one — the DB path sorts
// longest-prefix-first (groups.go reloadCIDRCache) and the snapshot must
// agree with it.
func TestPolicySnapshotOverlappingCIDRLongestPrefixWins(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	broadID, err := db.CreateGroup(ctx, "broad", "test", nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	narrowID, err := db.CreateGroup(ctx, "narrow", "test", nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	// Broad first, narrow second: insertion order must not matter.
	if _, err := db.AddMappingInt(ctx, "cidr", "10.0.0.0/8", broadID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddMappingInt(ctx, "cidr", "10.1.2.0/24", narrowID); err != nil {
		t.Fatal(err)
	}

	want, err := db.GetGroupForClient(ctx, "10.1.2.3", "", false)
	if err != nil {
		t.Fatalf("db group: %v", err)
	}
	if want.ID != narrowID {
		t.Fatalf("db path sanity: got group %d, want narrow %d", want.ID, narrowID)
	}

	snap, err := db.LoadPolicySnapshot(ctx)
	if err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	got, found := snap.GroupForClient("10.1.2.3", "", false)
	if !found {
		t.Fatal("snapshot found no group for 10.1.2.3")
	}
	if got.ID != narrowID {
		t.Fatalf("snapshot group = %d (%s), want narrow %d (longest-prefix)", got.ID, got.Name, narrowID)
	}
}

// The RAM snapshot must resolve groups and overrides identically to the
// per-query SQL paths it replaces, including precedence and the
// registrable-domain floor.
func TestPolicySnapshotMatchesDBLookups(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	defaultGroup, err := db.GetGroupByName(ctx, "default")
	if err != nil {
		t.Fatalf("get default group: %v", err)
	}
	familyID, err := db.CreateGroup(ctx, "family", "test", []string{"ads"}, false, true)
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	if _, err := db.AddMappingInt(ctx, "ip", "192.168.1.50", familyID); err != nil {
		t.Fatalf("add ip mapping: %v", err)
	}
	if _, err := db.AddMappingInt(ctx, "client_id", "tablet-1", familyID); err != nil {
		t.Fatalf("add client_id mapping: %v", err)
	}
	if _, err := db.AddMappingInt(ctx, "cidr", "192.168.2.0/24", familyID); err != nil {
		t.Fatalf("add cidr mapping: %v", err)
	}
	if err := db.UpsertOverride(ctx, "example.com", "allow", "global allow"); err != nil {
		t.Fatalf("upsert global override: %v", err)
	}
	if err := db.UpsertOverride(ctx, "blocked.test", "block", "global block"); err != nil {
		t.Fatalf("upsert global block: %v", err)
	}
	if err := db.UpsertGroupOverride(ctx, familyID, "sub.example.com", "block", "group block"); err != nil {
		t.Fatalf("upsert group override: %v", err)
	}

	snap, err := db.LoadPolicySnapshot(ctx)
	if err != nil {
		t.Fatalf("load snapshot: %v", err)
	}

	clients := []struct {
		ip, id  string
		trusted bool
	}{
		{ip: "192.168.1.50"},
		{id: "tablet-1", trusted: true},
		{id: "tablet-1"},
		{ip: "192.168.2.9"},
		{ip: "203.0.113.1"},
		{},
	}
	for _, tc := range clients {
		want, err := db.GetGroupForClient(ctx, tc.ip, tc.id, tc.trusted)
		if err != nil {
			t.Fatalf("db group for %+v: %v", tc, err)
		}
		got, found := snap.GroupForClient(tc.ip, tc.id, tc.trusted)
		if !found || got.ID != want.ID {
			t.Errorf("client %+v: snapshot = %v found=%v, db = %d", tc, got, found, want.ID)
		}
	}

	domains := []string{
		"sub.example.com",
		"a.b.sub.example.com",
		"www.example.com",
		"example.com",
		"blocked.test",
		"other.test",
		"example.co.uk",
		"sub.example.co.uk",
	}
	for _, groupID := range []int64{familyID, defaultGroup.ID} {
		for _, domain := range domains {
			want, err := db.GetEffectiveOverride(ctx, groupID, domain)
			if err != nil {
				t.Fatalf("db override %s: %v", domain, err)
			}
			got := snap.EffectiveOverride(groupID, domain)
			switch {
			case want == nil && got == nil:
			case want == nil || got == nil || got.ID != want.ID || got.Action != want.Action:
				t.Errorf("group %d domain %s: snapshot=%+v db=%+v", groupID, domain, got, want)
			}
		}
	}
}
