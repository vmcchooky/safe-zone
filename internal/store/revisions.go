package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
)

const (
	brandsRevisionKey = "brands_revision"
	policyRevisionKey = "policy_revision"
)

type revisionQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func readRevision(ctx context.Context, q revisionQueryer, key string) (int64, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT value FROM system_config WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read %s: %w", key, err)
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	revision, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || revision < 0 {
		return 0, fmt.Errorf("parse stored %s %q", key, raw)
	}
	return revision, nil
}

func bumpRevision(ctx context.Context, tx *sql.Tx, key string) (int64, error) {
	current, err := readRevision(ctx, tx, key)
	if err != nil {
		return 0, err
	}
	next := current + 1
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO system_config (key, value, updated_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = CURRENT_TIMESTAMP
	`, key, strconv.FormatInt(next, 10)); err != nil {
		return 0, fmt.Errorf("bump %s: %w", key, err)
	}
	return next, nil
}

func bumpPolicyRevision(ctx context.Context, tx *sql.Tx) (int64, error) {
	return bumpRevision(ctx, tx, policyRevisionKey)
}

func hashSnapshotFields(h hash.Hash, fields ...string) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(fields)))
	_, _ = h.Write(size[:])
	for _, field := range fields {
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(field))
	}
}

func bumpBrandsRevision(ctx context.Context, tx *sql.Tx) (int64, error) {
	return bumpRevision(ctx, tx, brandsRevisionKey)
}

func (d *DB) GetPolicyRevision(ctx context.Context) (int64, error) {
	if !d.Enabled() {
		return 0, ErrDisabled
	}
	return readRevision(ctx, d.db, policyRevisionKey)
}

func (d *DB) GetBrandsRevision(ctx context.Context) (int64, error) {
	if !d.Enabled() {
		return 0, ErrDisabled
	}
	return readRevision(ctx, d.db, brandsRevisionKey)
}
