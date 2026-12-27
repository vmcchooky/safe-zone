package store

import (
	"context"
	"path/filepath"
	"testing"

	"safe-zone/internal/analysis"
)

func openSharedBrandHandles(t *testing.T) (writer, reader *DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "shared-brands.db")
	writer, err := New(path, 30)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	reader, err = New(path, 30)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	return writer, reader
}

// Every brand write commits its revision bump in the same transaction, so
// no reader can observe the new rows labelled with the old revision.
func TestBrandsRevisionBumpsInsideWriteTransactions(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	seeded, err := db.GetBrandsRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if seeded < 1 {
		t.Fatalf("a fresh database seeds the default brands; revision = %d, want >= 1", seeded)
	}

	created, err := db.CreateBrand(ctx, analysis.Brand{Name: "wave5", OfficialDomain: "wave5.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	afterCreate, err := db.GetBrandsRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if afterCreate != seeded+1 {
		t.Fatalf("revision after create = %d, want %d", afterCreate, seeded+1)
	}

	if _, err := db.UpdateBrand(ctx, created.ID, analysis.Brand{Name: "wave5", OfficialDomain: "renamed.example.com"}); err != nil {
		t.Fatal(err)
	}
	afterUpdate, err := db.GetBrandsRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if afterUpdate != afterCreate+1 {
		t.Fatalf("revision after update = %d, want %d", afterUpdate, afterCreate+1)
	}

	if err := db.DeleteBrand(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	afterDelete, err := db.GetBrandsRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if afterDelete != afterUpdate+1 {
		t.Fatalf("revision after delete = %d, want %d", afterDelete, afterUpdate+1)
	}
}

// Re-seeding on an existing database inserts nothing, so it must not bump
// the revision either: the seed runs on every open of every process.
func TestSeedDefaultBrandsLeavesRevisionAloneWhenNothingInserts(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	before, err := db.GetBrandsRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SeedDefaultBrands(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := db.GetBrandsRevision(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("a no-op seed bumped the brands revision: %d -> %d", before, after)
	}
}

// core-api (writer handle) and dns-resolver (reader handle) share the
// SQLite file but not the RAM snapshot. Inside the verification window
// the resolver keeps serving without I/O; one reconciler tick must apply
// the other process's write. That tick is the worst-case staleness bound.
func TestBrandSnapshotConvergesAcrossHandlesOnReconcile(t *testing.T) {
	writer, reader := openSharedBrandHandles(t)
	ctx := context.Background()

	resolver := NewBrandStore(reader, nil, 0, 0)
	if _, err := resolver.ListBrands(ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := writer.CreateBrand(ctx, analysis.Brand{Name: "converge", OfficialDomain: "converge.example.com"}); err != nil {
		t.Fatal(err)
	}

	stale, err := resolver.ListBrands(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, brand := range stale {
		if brand.Name == "converge" {
			t.Fatal("inside its verification window the reader must serve the pre-write snapshot")
		}
	}

	changed, err := resolver.ReconcileBrands(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("reconcile after a brand write must reload the snapshot")
	}

	converged, err := resolver.ListBrands(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, brand := range converged {
		if brand.Name == "converge" {
			found = true
		}
	}
	if !found {
		t.Fatal("one reconcile tick must apply the writer's brand")
	}

	if changed, err := resolver.ReconcileBrands(ctx); err != nil || changed {
		t.Fatalf("reconcile with no further writes: changed=%v err=%v, want false nil", changed, err)
	}
}
