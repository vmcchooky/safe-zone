package risk

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/config"
	"safe-zone/internal/store"
)

// core-api writes a brand through its own handle; dns-resolver shares the
// SQLite file but keeps its own RAM snapshot. Inside the verification
// window the resolver keeps serving without I/O, and one reconciler tick
// must apply the write — that tick is the worst-case staleness bound the
// wave promises.
func TestBrandReconcilerAppliesCrossProcessBrandWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared-brands.db")
	writer, err := store.New(path, 30)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })

	reader, err := store.New(path, 30)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(Options{
		AnalysisConfig: config.DefaultAnalysisConfig(),
		Store:          reader,
		BrandCacheTTL:  time.Hour,
	})
	t.Cleanup(func() {
		_ = svc.Close()
		_ = reader.Close()
	})
	ctx := context.Background()

	if _, err := svc.ListBrands(ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := writer.CreateBrand(ctx, analysis.Brand{
		Name:           "quorix",
		OfficialDomain: "quorix.io.vn",
	}); err != nil {
		t.Fatal(err)
	}

	stale, err := svc.ListBrands(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, brand := range stale {
		if brand.Name == "quorix" {
			t.Fatal("inside its verification window the reader must serve the pre-write snapshot")
		}
	}

	svc.reconcileBrands(ctx)

	converged, err := svc.ListBrands(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, brand := range converged {
		if brand.Name == "quorix" {
			found = true
		}
	}
	if !found {
		t.Fatal("one reconciler tick must apply the other process's brand write")
	}
}

// The reconciler must not crash or spam when the brand store does not
// support reconciliation (in-memory fakes in tests, future stores).
func TestReconcileBrandsIgnoresStoresWithoutSupport(t *testing.T) {
	svc := NewService(Options{AnalysisConfig: config.DefaultAnalysisConfig()})
	t.Cleanup(func() { _ = svc.Close() })
	svc.reconcileBrands(context.Background())
}
