package store

import (
	"context"
	"testing"
)

func TestListOverridesPageWindowsAndTotal(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	for _, d := range []string{"a-example.com", "b-example.com", "c-example.com", "d-example.com", "e-example.com"} {
		if err := db.UpsertOverride(ctx, d, "block", "test"); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.UpsertOverride(ctx, "allowed-example.com", "allow", "test"); err != nil {
		t.Fatal(err)
	}

	page, total, err := db.ListOverridesPage(ctx, "", 2, 0)
	if err != nil {
		t.Fatalf("ListOverridesPage: %v", err)
	}
	if total != 6 || len(page) != 2 {
		t.Fatalf("page = %d items total %d, want 2/6", len(page), total)
	}

	last, total, err := db.ListOverridesPage(ctx, "allow", 10, 0)
	if err != nil {
		t.Fatalf("ListOverridesPage allow: %v", err)
	}
	if total != 1 || len(last) != 1 || last[0].Domain != "allowed-example.com" {
		t.Fatalf("allow page = %+v total %d, want the single allow row", last, total)
	}

	pastEnd, total, err := db.ListOverridesPage(ctx, "", 2, 100)
	if err != nil {
		t.Fatalf("ListOverridesPage past end: %v", err)
	}
	if total != 6 || len(pastEnd) != 0 {
		t.Fatalf("past-end page = %d items total %d, want 0/6", len(pastEnd), total)
	}
}

func TestListGroupsAndMappingsPage(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	groups, err := db.ListGroups(ctx)
	if err != nil {
		t.Fatalf("ListGroups: %v", err)
	}
	page, total, err := db.ListGroupsPage(ctx, 1, 0)
	if err != nil {
		t.Fatalf("ListGroupsPage: %v", err)
	}
	if total != int64(len(groups)) || len(page) != 1 {
		t.Fatalf("groups page = %d items total %d, want 1/%d", len(page), total, len(groups))
	}

	mappings, total, err := db.ListMappingsPage(ctx, 2, 0)
	if err != nil {
		t.Fatalf("ListMappingsPage: %v", err)
	}
	if total < 0 || len(mappings) > 2 {
		t.Fatalf("mappings page = %d items total %d", len(mappings), total)
	}
}
