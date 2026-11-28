package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// TestNewWaitsForBriefWriterLock guards the startup path used by core-api and
// dns-resolver in the Compose stack: both open a fresh database at the same
// time, and the loser's PRAGMA journal_mode=WAL returned SQLITE_BUSY
// immediately instead of waiting. New must retry long enough for the winner
// to finish.
func TestNewWaitsForBriefWriterLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "busy.db")

	holder, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close() }()
	holder.SetMaxOpenConns(1)

	tx, err := holder.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("CREATE TABLE hold (id INTEGER)"); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}

	type result struct {
		db  *DB
		err error
	}
	done := make(chan result, 1)
	go func() {
		db, err := New(path, 30)
		done <- result{db: db, err: err}
	}()

	// Hold the writer lock long enough that an immediate BUSY failure is
	// deterministic, then release it well inside New's retry budget.
	time.Sleep(200 * time.Millisecond)
	if err := tx.Commit(); err != nil {
		t.Fatalf("release writer lock: %v", err)
	}

	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("New failed while the lock was briefly held: %v", got.err)
		}
		t.Cleanup(func() {
			if err := got.db.Close(); err != nil {
				t.Errorf("close db: %v", err)
			}
		})
	case <-time.After(10 * time.Second):
		t.Fatal("New did not return")
	}
}
