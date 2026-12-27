package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

// A database created or migrated by this binary is stamped with the
// schema version it can read, so a later downgrade is detectable.
func TestNewStampsSchemaUserVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "schema-version.db")
	db, err := New(path, 30)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	var version int
	if err := raw.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	if version != schemaVersion {
		t.Fatalf("user_version = %d, want %d", version, schemaVersion)
	}
}

// A database stamped by a newer binary must be refused before migrations
// run: an older build would otherwise mutate a schema it does not
// understand.
func TestNewRefusesDatabaseNewerThanBinary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "newer-schema.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("PRAGMA user_version = 99"); err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := New(path, 30)
	if err == nil {
		_ = db.Close()
		t.Fatal("opening a database stamped with a newer schema version must fail")
	}
	if !errors.Is(err, ErrSchemaNewer) {
		t.Fatalf("error must wrap ErrSchemaNewer, got %v", err)
	}
}
