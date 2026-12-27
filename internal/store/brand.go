package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/cache"
)

const defaultBrandCacheKey = "safe-zone:analysis:trusted-brands"
const defaultBrandCacheTTL = 5 * time.Minute

// brandSnapshot is one immutable publication of the brand list. The slice
// is never mutated after publication: writers build a fresh slice and swap
// the pointer, so readers share without cloning and without locks. Callers
// MUST treat the returned slice as read-only.
type brandSnapshot struct {
	brands    []analysis.Brand
	detection []analysis.Brand
	suffixes  map[string]struct{}
	revision  int64
}

type brandCacheEntry struct {
	Revision int64            `json:"revision"`
	Brands   []analysis.Brand `json:"brands"`
}

type BrandsState struct {
	Revision int64
	Brands   []analysis.Brand
}

// BrandStore wraps SQLite with process memory and Redis caching for hot-path analysis reads.
type BrandStore struct {
	db           *DB
	redis        *cache.Redis
	redisTimeout time.Duration
	cacheKey     string
	cacheTTL     time.Duration

	snapshot atomic.Pointer[brandSnapshot]
	// checkedAt is when the durable revision last agreed with the
	// published snapshot. Reads before cacheTTL elapses serve the RAM
	// snapshot with no I/O; the reconciler re-verifies after that.
	checkedAt atomic.Int64
}

func NewBrandStore(db *DB, redis *cache.Redis, redisTimeout, cacheTTL time.Duration) *BrandStore {
	if cacheTTL <= 0 {
		cacheTTL = defaultBrandCacheTTL
	}
	if redisTimeout <= 0 {
		redisTimeout = 250 * time.Millisecond
	}
	return &BrandStore{
		db:           db,
		redis:        redis,
		redisTimeout: redisTimeout,
		cacheKey:     defaultBrandCacheKey,
		cacheTTL:     cacheTTL,
	}
}

func newBrandSnapshot(brands []analysis.Brand, revision int64) *brandSnapshot {
	cloned := cloneAnalysisBrands(brands)
	detection := analysis.DetectionBrands(cloned)
	return &brandSnapshot{
		brands:    cloned,
		detection: detection,
		suffixes:  analysis.TrustedSuffixSet(detection),
		revision:  revision,
	}
}

func (s *BrandStore) ListBrands(ctx context.Context) ([]analysis.Brand, error) {
	snap, err := s.loadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	return snap.brands, nil
}

func (s *BrandStore) markChecked() {
	s.checkedAt.Store(time.Now().UnixNano())
}

func (s *BrandStore) snapshotFresh() bool {
	last := s.checkedAt.Load()
	if last == 0 {
		return false
	}
	return time.Since(time.Unix(0, last)) < s.cacheTTL
}

func (s *BrandStore) loadSnapshot(ctx context.Context) (*brandSnapshot, error) {
	if s == nil {
		return newBrandSnapshot(analysis.DefaultTrustedBrands(), 0), nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if s.db != nil && s.db.Enabled() {
		return s.loadSnapshotFromStore(ctx)
	}
	if snap := s.snapshot.Load(); snap != nil && len(snap.brands) > 0 && s.snapshotFresh() {
		return snap, nil
	}
	if snap, ok := s.redisBrands(ctx, 0, false); ok {
		s.snapshot.Store(snap)
		s.markChecked()
		return snap, nil
	}
	if snap := s.snapshot.Load(); snap != nil && len(snap.brands) > 0 {
		s.markChecked()
		return snap, nil
	}
	snap := newBrandSnapshot(analysis.DefaultTrustedBrands(), 0)
	s.snapshot.Store(snap)
	s.markChecked()
	return snap, nil
}

// loadSnapshotFromStore serves the RAM snapshot without I/O inside the
// verification window, then re-checks the durable revision and reloads
// only when it moved. The revision and the rows are read in one
// transaction, so a snapshot can never carry a revision it was not built
// from. A failed read serves the last snapshot rather than dropping to
// package defaults: defaults would silently remove every operator brand.
func (s *BrandStore) loadSnapshotFromStore(ctx context.Context) (*brandSnapshot, error) {
	if snap := s.snapshot.Load(); snap != nil && len(snap.brands) > 0 && s.snapshotFresh() {
		return snap, nil
	}
	revision, err := s.db.GetBrandsRevision(ctx)
	if err != nil {
		if snap := s.snapshot.Load(); snap != nil && len(snap.brands) > 0 {
			return snap, nil
		}
		return nil, fmt.Errorf("read brands revision: %w", err)
	}
	if snap := s.snapshot.Load(); snap != nil && len(snap.brands) > 0 && snap.revision == revision {
		s.markChecked()
		return snap, nil
	}
	snap, err := s.reloadFromStore(ctx, revision)
	if err != nil {
		if prev := s.snapshot.Load(); prev != nil && len(prev.brands) > 0 {
			return prev, nil
		}
		return nil, err
	}
	s.snapshot.Store(snap)
	s.markChecked()
	s.setRedisBrands(ctx, snap.brands, snap.revision)
	return snap, nil
}

func (s *BrandStore) reloadFromStore(ctx context.Context, revision int64) (*brandSnapshot, error) {
	if snap, ok := s.redisBrands(ctx, revision, true); ok {
		return snap, nil
	}
	state, err := s.db.LoadBrandsState(ctx)
	if err != nil {
		return nil, err
	}
	brands := state.Brands
	if len(brands) == 0 {
		brands = analysis.DefaultTrustedBrands()
	}
	return newBrandSnapshot(brands, state.Revision), nil
}

// ReconcileBrands re-checks the durable brands revision and reloads the
// snapshot when it moved. core-api and dns-resolver share the SQLite file
// but not the RAM snapshot, so this is the path that applies a brand
// write made by the other process without a restart. Returns whether the
// snapshot was reloaded.
func (s *BrandStore) ReconcileBrands(ctx context.Context) (bool, error) {
	if s == nil || s.db == nil || !s.db.Enabled() {
		return false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	revision, err := s.db.GetBrandsRevision(ctx)
	if err != nil {
		return false, err
	}
	if snap := s.snapshot.Load(); snap != nil && len(snap.brands) > 0 && snap.revision == revision {
		s.markChecked()
		return false, nil
	}
	snap, err := s.reloadFromStore(ctx, revision)
	if err != nil {
		return false, err
	}
	s.snapshot.Store(snap)
	s.markChecked()
	s.setRedisBrands(ctx, snap.brands, snap.revision)
	return true, nil
}

// ListBrandsPage windows the cached brand list; the slice is read-only and
// never mutated after publication, so paging needs no extra store query.
func (s *BrandStore) ListBrandsPage(ctx context.Context, limit, offset int) ([]analysis.Brand, int64, error) {
	brands, err := s.ListBrands(ctx)
	if err != nil {
		return nil, 0, err
	}
	total := int64(len(brands))
	if offset >= len(brands) {
		return []analysis.Brand{}, total, nil
	}
	end := offset + limit
	if end > len(brands) {
		end = len(brands)
	}
	return brands[offset:end], total, nil
}

func (s *BrandStore) GetBrand(ctx context.Context, id int64) (analysis.Brand, error) {
	if s == nil || s.db == nil || !s.db.Enabled() {
		return analysis.Brand{}, ErrDisabled
	}
	return s.db.GetBrand(ctx, id)
}

func (s *BrandStore) CreateBrand(ctx context.Context, brand analysis.Brand) (analysis.Brand, error) {
	if s == nil || s.db == nil || !s.db.Enabled() {
		return analysis.Brand{}, ErrDisabled
	}
	created, err := s.db.CreateBrand(ctx, brand)
	if err != nil {
		return analysis.Brand{}, err
	}
	s.invalidate(ctx)
	return created, nil
}

func (s *BrandStore) UpdateBrand(ctx context.Context, id int64, brand analysis.Brand) (analysis.Brand, error) {
	if s == nil || s.db == nil || !s.db.Enabled() {
		return analysis.Brand{}, ErrDisabled
	}
	updated, err := s.db.UpdateBrand(ctx, id, brand)
	if err != nil {
		return analysis.Brand{}, err
	}
	s.invalidate(ctx)
	return updated, nil
}

func (s *BrandStore) DeleteBrand(ctx context.Context, id int64) error {
	if s == nil || s.db == nil || !s.db.Enabled() {
		return ErrDisabled
	}
	if err := s.db.DeleteBrand(ctx, id); err != nil {
		return err
	}
	s.invalidate(ctx)
	return nil
}

// DetectionSnapshot returns the precomputed detection brands and suffix
// set for the current snapshot, atomically paired. Nil when no valid
// snapshot is cached (callers fall back to ListBrands).
func (s *BrandStore) DetectionSnapshot() ([]analysis.Brand, map[string]struct{}) {
	return s.DetectionSnapshotContext(context.Background())
}

func (s *BrandStore) DetectionSnapshotContext(ctx context.Context) ([]analysis.Brand, map[string]struct{}) {
	snap, err := s.loadSnapshot(ctx)
	if err != nil || snap == nil || len(snap.detection) == 0 {
		return nil, nil
	}
	return snap.detection, snap.suffixes
}

func (s *BrandStore) redisBrands(parent context.Context, revision int64, verifyRevision bool) (*brandSnapshot, bool) {
	if s.redis == nil || !s.redis.Enabled() {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(parent, s.redisTimeout)
	defer cancel()
	var entry brandCacheEntry
	found, err := s.redis.GetJSON(ctx, s.cacheKey, &entry)
	if err != nil || !found || len(entry.Brands) == 0 {
		return nil, false
	}
	if verifyRevision && entry.Revision != revision {
		return nil, false
	}
	return newBrandSnapshot(entry.Brands, entry.Revision), true
}

func (s *BrandStore) setRedisBrands(parent context.Context, brands []analysis.Brand, revision int64) {
	if s.redis == nil || !s.redis.Enabled() {
		return
	}
	ctx, cancel := context.WithTimeout(parent, s.redisTimeout)
	defer cancel()
	_ = s.redis.SetJSON(ctx, s.cacheKey, brandCacheEntry{Revision: revision, Brands: brands}, s.cacheTTL)
}

func (s *BrandStore) invalidate(parent context.Context) {
	s.snapshot.Store(nil)
	if s.redis == nil || !s.redis.Enabled() {
		return
	}
	ctx, cancel := context.WithTimeout(parent, s.redisTimeout)
	defer cancel()
	_ = s.redis.Delete(ctx, s.cacheKey)
}

func (d *DB) LoadBrandsState(ctx context.Context) (BrandsState, error) {
	if !d.Enabled() {
		return BrandsState{}, ErrDisabled
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return BrandsState{}, fmt.Errorf("begin brands snapshot read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	revision, err := readRevision(ctx, tx, brandsRevisionKey)
	if err != nil {
		return BrandsState{}, err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT id, name, official_domain, COALESCE(alt_domains, '[]'), created_at, updated_at
		FROM trusted_brands ORDER BY name ASC`)
	if err != nil {
		return BrandsState{}, fmt.Errorf("list brands: %w", err)
	}
	var brands []analysis.Brand
	for rows.Next() {
		brand, err := scanBrand(rows)
		if err != nil {
			_ = rows.Close()
			return BrandsState{}, err
		}
		brands = append(brands, brand)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return BrandsState{}, fmt.Errorf("list brands: %w", err)
	}
	_ = rows.Close()
	if err := tx.Commit(); err != nil {
		return BrandsState{}, fmt.Errorf("commit brands snapshot read: %w", err)
	}
	return BrandsState{Revision: revision, Brands: brands}, nil
}

func (d *DB) SeedDefaultBrands(ctx context.Context) error {
	if !d.Enabled() {
		return ErrDisabled
	}
	// PR-08a/M2: insert-only. The seed runs on every DB open, so DO UPDATE
	// would clobber operator edits to default brands on each restart.
	// Missing names (fresh DBs, newly added defaults) are still inserted.
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin seed brands transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	inserted := 0
	for _, brand := range analysis.DefaultTrustedBrands() {
		brand = normalizeBrandForStore(brand)
		altJSON, _ := json.Marshal(brand.AltDomains)
		res, err := tx.ExecContext(ctx, `
			INSERT INTO trusted_brands (name, official_domain, alt_domains, updated_at)
			VALUES (?, ?, ?, datetime('now'))
			ON CONFLICT(name) DO NOTHING`,
			brand.Name, brand.OfficialDomain, string(altJSON))
		if err != nil {
			return fmt.Errorf("seed brand %q: %w", brand.Name, err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted++
		}
	}
	if inserted > 0 {
		if _, err := bumpBrandsRevision(ctx, tx); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit seed brands transaction: %w", err)
	}
	return nil
}

func (d *DB) ListBrands(ctx context.Context) ([]analysis.Brand, error) {
	if !d.Enabled() {
		// An empty list is indistinguishable from "no brands configured", so a
		// caller would cache that and keep serving it. Both detection paths
		// (analysis.trustedBrands and risk.trustedBrands) already treat a
		// non-nil error as "fall back to package defaults", so returning the
		// sentinel is behaviour-neutral there and informative everywhere else.
		return nil, ErrDisabled
	}
	rows, err := d.db.QueryContext(ctx, `
		SELECT id, name, official_domain, COALESCE(alt_domains, '[]'), created_at, updated_at
		FROM trusted_brands ORDER BY name ASC`)
	if err != nil {
		return nil, fmt.Errorf("list brands: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var brands []analysis.Brand
	for rows.Next() {
		brand, err := scanBrand(rows)
		if err != nil {
			return nil, err
		}
		brands = append(brands, brand)
	}
	return brands, rows.Err()
}

func (d *DB) GetBrand(ctx context.Context, id int64) (analysis.Brand, error) {
	if !d.Enabled() {
		return analysis.Brand{}, ErrDisabled
	}
	row := d.db.QueryRowContext(ctx, `
		SELECT id, name, official_domain, COALESCE(alt_domains, '[]'), created_at, updated_at
		FROM trusted_brands WHERE id = ?`, id)
	brand, err := scanBrand(row)
	if errors.Is(err, sql.ErrNoRows) {
		return analysis.Brand{}, fmt.Errorf("%w: id %d", ErrBrandNotFound, id)
	}
	return brand, err
}

func (d *DB) CreateBrand(ctx context.Context, brand analysis.Brand) (analysis.Brand, error) {
	if !d.Enabled() {
		return analysis.Brand{}, ErrDisabled
	}
	if err := validateBrand(brand); err != nil {
		return analysis.Brand{}, err
	}
	brand = normalizeBrandForStore(brand)
	altJSON, _ := json.Marshal(brand.AltDomains)
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return analysis.Brand{}, fmt.Errorf("begin create brand transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
		INSERT INTO trusted_brands (name, official_domain, alt_domains, updated_at)
		VALUES (?, ?, ?, datetime('now'))`,
		brand.Name, brand.OfficialDomain, string(altJSON))
	if err != nil {
		return analysis.Brand{}, fmt.Errorf("create brand %q: %w", brand.Name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return analysis.Brand{}, err
	}
	if _, err := bumpBrandsRevision(ctx, tx); err != nil {
		return analysis.Brand{}, err
	}
	if err := tx.Commit(); err != nil {
		return analysis.Brand{}, fmt.Errorf("commit create brand transaction: %w", err)
	}
	return d.GetBrand(ctx, id)
}

func (d *DB) UpdateBrand(ctx context.Context, id int64, brand analysis.Brand) (analysis.Brand, error) {
	if !d.Enabled() {
		return analysis.Brand{}, ErrDisabled
	}
	if err := validateBrand(brand); err != nil {
		return analysis.Brand{}, err
	}
	brand = normalizeBrandForStore(brand)
	altJSON, _ := json.Marshal(brand.AltDomains)
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return analysis.Brand{}, fmt.Errorf("begin update brand transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
		UPDATE trusted_brands
		SET name = ?, official_domain = ?, alt_domains = ?, updated_at = datetime('now')
		WHERE id = ?`,
		brand.Name, brand.OfficialDomain, string(altJSON), id)
	if err != nil {
		return analysis.Brand{}, fmt.Errorf("update brand id %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return analysis.Brand{}, fmt.Errorf("%w: id %d", ErrBrandNotFound, id)
	}
	if _, err := bumpBrandsRevision(ctx, tx); err != nil {
		return analysis.Brand{}, err
	}
	if err := tx.Commit(); err != nil {
		return analysis.Brand{}, fmt.Errorf("commit update brand transaction: %w", err)
	}
	return d.GetBrand(ctx, id)
}

func (d *DB) DeleteBrand(ctx context.Context, id int64) error {
	if !d.Enabled() {
		return ErrDisabled
	}
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin delete brand transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, "DELETE FROM trusted_brands WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete brand id %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: id %d", ErrBrandNotFound, id)
	}
	if _, err := bumpBrandsRevision(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit delete brand transaction: %w", err)
	}
	return nil
}

type brandScanner interface {
	Scan(dest ...any) error
}

func scanBrand(scanner brandScanner) (analysis.Brand, error) {
	var brand analysis.Brand
	var altJSON string
	if err := scanner.Scan(&brand.ID, &brand.Name, &brand.OfficialDomain, &altJSON, &brand.CreatedAt, &brand.UpdatedAt); err != nil {
		return analysis.Brand{}, err
	}
	_ = json.Unmarshal([]byte(altJSON), &brand.AltDomains)
	return brand, nil
}

func validateBrand(brand analysis.Brand) error {
	brand = normalizeBrandForStore(brand)
	if brand.Name == "" {
		return fmt.Errorf("%w: brand name is required", ErrInvalidBrand)
	}
	if brand.OfficialDomain == "" {
		return fmt.Errorf("%w: official_domain is required", ErrInvalidBrand)
	}
	if _, err := analysis.NormalizeDomain(brand.OfficialDomain); err != nil {
		return fmt.Errorf("%w: invalid official_domain: %w", ErrInvalidBrand, err)
	}
	for _, alt := range brand.AltDomains {
		if _, err := analysis.NormalizeDomain(alt); err != nil {
			return fmt.Errorf("%w: invalid alt_domain %q: %w", ErrInvalidBrand, alt, err)
		}
	}
	return nil
}

// canonicalStoredBrandDomain stores brand domains in the same ASCII
// canonical form NormalizeDomain produces for queries (punycode A-labels,
// no trailing dot), so persisted rows match regardless of the spelling
// the operator entered. Invalid spellings keep the lowercased raw form
// and are rejected later by validateBrand.
func canonicalStoredBrandDomain(s string) string {
	if canonical, err := analysis.NormalizeDomain(s); err == nil {
		return canonical
	}
	return s
}

func normalizeBrandForStore(brand analysis.Brand) analysis.Brand {
	brand.Name = strings.ToLower(strings.TrimSpace(brand.Name))
	brand.OfficialDomain = canonicalStoredBrandDomain(strings.ToLower(strings.TrimSpace(brand.OfficialDomain)))
	alts := make([]string, 0, len(brand.AltDomains))
	seen := make(map[string]struct{}, len(brand.AltDomains))
	for _, alt := range brand.AltDomains {
		alt = canonicalStoredBrandDomain(strings.ToLower(strings.TrimSpace(alt)))
		if alt == "" {
			continue
		}
		if _, ok := seen[alt]; ok {
			continue
		}
		seen[alt] = struct{}{}
		alts = append(alts, alt)
	}
	brand.AltDomains = alts
	return brand
}

func cloneAnalysisBrands(brands []analysis.Brand) []analysis.Brand {
	if len(brands) == 0 {
		return nil
	}
	cloned := make([]analysis.Brand, len(brands))
	for i, brand := range brands {
		brand.AltDomains = append([]string(nil), brand.AltDomains...)
		cloned[i] = brand
	}
	return cloned
}
