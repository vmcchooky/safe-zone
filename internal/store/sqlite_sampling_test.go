package store

import (
	"context"
	"database/sql"
	"math"
	"strconv"
	"testing"
	"time"
)

// Regression (algorithm audit): write sampling was verdict-blind, so at
// e.g. 10% a one-off SUSPICIOUS domain had ~90% chance of never reaching
// analysis_log — and therefore never became an OSINT-audit candidate.
// Non-SAFE verdicts are always retained; sampling only thins SAFE rows.
func TestTelemetrySamplingExemptsNonSafeVerdicts(t *testing.T) {
	db := newTestDB(t)
	db.writePercent = 0

	now := time.Now().UTC().Format(time.RFC3339Nano)
	db.RecordAnalysis(TelemetryEntry{Domain: "keep-suspicious.test", Verdict: "SUSPICIOUS", AnalyzedAt: now})
	db.RecordAnalysis(TelemetryEntry{Domain: "keep-malicious.test", Verdict: "MALICIOUS", AnalyzedAt: now})
	db.RecordAnalysis(TelemetryEntry{Domain: "drop-safe.test", Verdict: "SAFE", AnalyzedAt: now})
	time.Sleep(300 * time.Millisecond)

	for _, tc := range []struct {
		filter TelemetryFilter
		want   int
	}{
		{TelemetryFilter{Domain: "keep-suspicious"}, 1},
		{TelemetryFilter{Domain: "keep-malicious"}, 1},
		{TelemetryFilter{Domain: "drop-safe"}, 0},
	} {
		entries, err := db.QueryRecentFiltered(context.Background(), tc.filter, 10, 0)
		if err != nil {
			t.Fatalf("query %+v: %v", tc.filter, err)
		}
		if len(entries) != tc.want {
			t.Fatalf("filter %+v: got %d entries, want %d", tc.filter, len(entries), tc.want)
		}
	}
}

func TestTelemetryWriteSampling(t *testing.T) {
	db := newTestDB(t)

	// 100%: every entry is persisted (default behavior).
	db.writePercent = 100
	for i := 0; i < 40; i++ {
		db.RecordAnalysis(TelemetryEntry{
			Domain:     "full-" + strconv.Itoa(i) + ".test",
			Verdict:    "SAFE",
			AnalyzedAt: time.Now().UTC().Format(time.RFC3339Nano),
		})
	}
	time.Sleep(200 * time.Millisecond)
	entries, err := db.QueryRecent(context.Background(), 1000, 0)
	if err != nil {
		t.Fatalf("query recent: %v", err)
	}
	if len(entries) != 40 {
		t.Fatalf("writePercent=100: got %d entries, want 40", len(entries))
	}

	// 0%: telemetry writes are fully disabled; no new rows appear.
	db.writePercent = 0
	for i := 0; i < 40; i++ {
		db.RecordAnalysis(TelemetryEntry{
			Domain:     "none-" + strconv.Itoa(i) + ".test",
			Verdict:    "SAFE",
			AnalyzedAt: time.Now().UTC().Format(time.RFC3339Nano),
		})
	}
	time.Sleep(200 * time.Millisecond)
	after, err := db.QueryRecent(context.Background(), 1000, 0)
	if err != nil {
		t.Fatalf("query recent after sampling: %v", err)
	}
	if len(after) != 40 {
		t.Fatalf("writePercent=0: got %d entries, want unchanged 40", len(after))
	}

	// ~10%: roughly one in ten entries lands within a small tolerance.
	db.writePercent = 10
	before := len(after)
	for i := 0; i < 2000; i++ {
		db.RecordAnalysis(TelemetryEntry{
			Domain:     "sample-" + strconv.Itoa(i) + ".test",
			Verdict:    "SAFE",
			AnalyzedAt: time.Now().UTC().Format(time.RFC3339Nano),
		})
	}

	// RecordAnalysis is intentionally non-blocking and the writer drains in a
	// goroutine. Close performs the production drain path, so the assertion is
	// about the sampled result rather than how quickly a CI runner schedules
	// SQLite writes. Re-open the file for a read-only query after the flush.
	if err := db.Close(); err != nil {
		t.Fatalf("flush sampled telemetry: %v", err)
	}
	readDB, err := sql.Open("sqlite", db.dbPath)
	if err != nil {
		t.Fatalf("open flushed telemetry db: %v", err)
	}
	t.Cleanup(func() { _ = readDB.Close() })
	var total int
	if err := readDB.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM analysis_log").Scan(&total); err != nil {
		t.Fatalf("count flushed sampled telemetry: %v", err)
	}
	written := total - before
	if written < 160 || written > 240 {
		t.Fatalf("writePercent=10: sampled %d entries, want ~200", written)
	}
}

// TestSamplingDistribution verifies the pure sampler spreads uniformly for
// consecutive sequence numbers across several percentages (bucket max error
// stays well inside +/-10%% of nominal), catching clustered-hash regressions.
func TestSamplingDistribution(t *testing.T) {
	const n = 100000
	cases := []int{1, 5, 10, 25, 50}
	for _, pct := range cases {
		accepted := 0
		for i := uint64(1); i <= n; i++ {
			if SampleAccept(i, pct) {
				accepted++
			}
		}
		want := float64(pct) / 100 * n
		sigma := math.Sqrt(want * (1 - float64(pct)/100))
		tol := math.Max(want*0.02, sigma*4) // deterministic mixer: stay within 4-sigma
		if float64(accepted) < want-tol || float64(accepted) > want+tol {
			t.Fatalf("percent=%d accepted=%d want=%.0f (+/-%.0f)", pct, accepted, want, tol)
		}
	}
}
