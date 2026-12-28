package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestReplaceOSINTReportPersistsMetaAndPublishedAt(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	expires := now.Add(time.Hour).Format(time.RFC3339Nano)
	checkedAt := now.Format(time.RFC3339Nano)
	meta := OSINTReportMeta{
		Partial:        true,
		SourcesTotal:   3,
		SourcesChecked: 3,
		SourcesFailed:  1,
		CheckedAt:      checkedAt,
	}
	evidence := []OSINTEvidence{{
		Domain:       "report-meta.example",
		SourceURL:    "https://warning.example/a",
		SourceTitle:  "Cảnh báo",
		SourceType:   "official_warning",
		Confidence:   0.95,
		MatchedTerms: []string{"giả mạo"},
		RetrievedAt:  checkedAt,
		PublishedAt:  "2024-05-01T03:30:00Z",
		ExpiresAt:    expires,
	}}
	if err := db.ReplaceOSINTReport(ctx, "Report-Meta.Example", meta, evidence); err != nil {
		t.Fatal(err)
	}

	items, err := db.ListOSINTEvidence(ctx, "report-meta.example", now)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("evidence rows = %d, want 1", len(items))
	}
	if items[0].PublishedAt != "2024-05-01T03:30:00Z" {
		t.Fatalf("published_at = %q, want 2024-05-01T03:30:00Z", items[0].PublishedAt)
	}

	gotMeta, found, err := db.GetOSINTReportMeta(ctx, "report-meta.example")
	if err != nil {
		t.Fatal(err)
	}
	if !found || gotMeta != meta {
		t.Fatalf("report meta = %+v found=%v, want %+v", gotMeta, found, meta)
	}
	listedMeta, hasMeta, listedItems, err := db.ListOSINTReport(ctx, "report-meta.example", now)
	if err != nil {
		t.Fatal(err)
	}
	if !hasMeta || listedMeta != meta || len(listedItems) != 1 || listedItems[0].PublishedAt != "2024-05-01T03:30:00Z" {
		t.Fatalf("single-tx report read = meta:%+v hasMeta:%v items:%+v err:%v", listedMeta, hasMeta, listedItems, err)
	}

	if _, found, err := db.GetOSINTReportMeta(ctx, "missing-meta.example"); err != nil || found {
		t.Fatalf("missing meta: found=%v err=%v, want false nil", found, err)
	}

	// The older wrapper keeps working and resets report-level meta.
	if err := db.ReplaceOSINTEvidence(ctx, "report-meta.example", evidence); err != nil {
		t.Fatal(err)
	}
	gotMeta, found, err = db.GetOSINTReportMeta(ctx, "report-meta.example")
	if err != nil || !found {
		t.Fatalf("meta after wrapper replace: found=%v err=%v", found, err)
	}
	if gotMeta.Partial || gotMeta.SourcesTotal != 0 || gotMeta.SourcesFailed != 0 {
		t.Fatalf("wrapper replace meta = %+v, want zero meta", gotMeta)
	}
	items, err = db.ListOSINTEvidence(ctx, "report-meta.example", now)
	if err != nil || len(items) != 1 || items[0].PublishedAt != "2024-05-01T03:30:00Z" {
		t.Fatalf("wrapper replace evidence = %+v err=%v", items, err)
	}
}

func TestNewMigratesLegacyOSINTEvidenceSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-osint.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`
		CREATE TABLE osint_evidence (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			domain TEXT NOT NULL,
			source_url TEXT NOT NULL,
			source_title TEXT DEFAULT '',
			source_type TEXT NOT NULL,
			confidence REAL NOT NULL,
			matched_terms TEXT,
			retrieved_at TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			created_at TEXT NOT NULL DEFAULT (datetime('now')),
			UNIQUE(domain, source_url)
		);
		INSERT INTO osint_evidence (domain, source_url, source_type, confidence, matched_terms, retrieved_at, expires_at)
		VALUES ('legacy-osint.example', 'https://warning.example/legacy', 'official_warning', 0.9, '["giả mạo"]', '2026-12-27T00:00:00Z', '2027-01-27T00:00:00Z');
	`); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec("PRAGMA user_version = 1"); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := New(path, 30)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	items, err := db.ListOSINTEvidence(ctx, "legacy-osint.example", time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC))
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].PublishedAt != "" {
		_ = db.Close()
		t.Fatalf("legacy row after migration = %+v, want one row with empty published_at", items)
	}
	if err := db.ReplaceOSINTReport(ctx, "legacy-osint.example", OSINTReportMeta{Partial: true}, []OSINTEvidence{{
		Domain:      "legacy-osint.example",
		SourceURL:   "https://warning.example/new",
		SourceType:  "official_warning",
		Confidence:  0.9,
		RetrievedAt: "2026-12-28T00:00:00Z",
		PublishedAt: "2024-01-02T00:00:00Z",
		ExpiresAt:   "2027-01-27T00:00:00Z",
	}}); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	items, err = db.ListOSINTEvidence(ctx, "legacy-osint.example", time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC))
	if err != nil || len(items) != 1 || items[0].PublishedAt != "2024-01-02T00:00:00Z" {
		_ = db.Close()
		t.Fatalf("post-migration report = %+v err=%v", items, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	verify, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = verify.Close() }()
	var version int
	if err := verify.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != schemaVersion {
		t.Fatalf("user_version = %d, want %d", version, schemaVersion)
	}
}
