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
	expiresAt time.Time
}

// BrandStore wraps SQLite with process memory and Redis caching for hot-path analysis reads.
type BrandStore struct {
	db           *DB
	redis        *cache.Redis
	redisTimeout time.Duration
	cacheKey     string
	cacheTTL     time.Duration

	snapshot atomic.Pointer[brandSnapshot]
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

func (s *BrandStore) ListBrands(ctx context.Context) ([]analysis.Brand, error) {
	if s == nil {
		return analysis.DefaultTrustedBrands(), nil
	}
	if brands, ok := s.memoryBrands(); ok {
		return brands, nil
	}
	if brands, ok := s.redisBrands(ctx); ok {
		s.setMemoryBrands(brands)
		return brands, nil
	}
	if s.db == nil || !s.db.Enabled() {
		brands := analysis.DefaultTrustedBrands()
		s.setMemoryBrands(brands)
		return brands, nil
	}
	brands, err := s.db.ListBrands(ctx)
	if err != nil {
		return nil, err
	}
	if len(brands) == 0 {
		brands = analysis.DefaultTrustedBrands()
	}
	s.setMemoryBrands(brands)
	s.setRedisBrands(ctx, brands)
	// Freshly built above (DB rows or package defaults): exclusively owned,
	// safe to share without clone. setMemoryBrands cloned for storage.
	return brands, nil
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

func (s *BrandStore) memoryBrands() ([]analysis.Brand, bool) {
	snap := s.snapshot.Load()
	if snap == nil || len(snap.brands) == 0 || time.Now().After(snap.expiresAt) {
		return nil, false
	}
	return snap.brands, true
}

func (s *BrandStore) setMemoryBrands(brands []analysis.Brand) {
	cloned := cloneAnalysisBrands(brands)
	detection := analysis.DetectionBrands(cloned)
	s.snapshot.Store(&brandSnapshot{
		brands:    cloned,
		detection: detection,
		suffixes:  analysis.TrustedSuffixSet(detection),
		expiresAt: time.Now().Add(s.cacheTTL),
	})
}

// DetectionSnapshot returns the precomputed detection brands and suffix
// set for the current snapshot, atomically paired. Nil when no valid
// snapshot is cached (callers fall back to ListBrands).
func (s *BrandStore) DetectionSnapshot() ([]analysis.Brand, map[string]struct{}) {
	if s == nil {
		return nil, nil
	}
	snap := s.snapshot.Load()
	if snap == nil || len(snap.detection) == 0 || time.Now().After(snap.expiresAt) {
		return nil, nil
	}
	return snap.detection, snap.suffixes
}

func (s *BrandStore) redisBrands(parent context.Context) ([]analysis.Brand, bool) {
	if s.redis == nil || !s.redis.Enabled() {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(parent, s.redisTimeout)
	defer cancel()
	var brands []analysis.Brand
	found, err := s.redis.GetJSON(ctx, s.cacheKey, &brands)
	if err != nil || !found || len(brands) == 0 {
		return nil, false
	}
	// Freshly unmarshalled: exclusively owned, safe to share without clone.
	return brands, true
}

func (s *BrandStore) setRedisBrands(parent context.Context, brands []analysis.Brand) {
	if s.redis == nil || !s.redis.Enabled() {
		return
	}
	ctx, cancel := context.WithTimeout(parent, s.redisTimeout)
	defer cancel()
	_ = s.redis.SetJSON(ctx, s.cacheKey, brands, s.cacheTTL)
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

func (d *DB) SeedDefaultBrands(ctx context.Context) error {
	if !d.Enabled() {
		return ErrDisabled
	}
	// PR-08a/M2: insert-only. The seed runs on every DB open, so DO UPDATE
	// would clobber operator edits to default brands on each restart.
	// Missing names (fresh DBs, newly added defaults) are still inserted.
	for _, brand := range analysis.DefaultTrustedBrands() {
		brand = normalizeBrandForStore(brand)
		altJSON, _ := json.Marshal(brand.AltDomains)
		_, err := d.db.ExecContext(ctx, `
			INSERT INTO trusted_brands (name, official_domain, alt_domains, updated_at)
			VALUES (?, ?, ?, datetime('now'))
			ON CONFLICT(name) DO NOTHING`,
			brand.Name, brand.OfficialDomain, string(altJSON))
		if err != nil {
			return fmt.Errorf("seed brand %q: %w", brand.Name, err)
		}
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
	res, err := d.db.ExecContext(ctx, `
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
	res, err := d.db.ExecContext(ctx, `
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
	return d.GetBrand(ctx, id)
}

func (d *DB) DeleteBrand(ctx context.Context, id int64) error {
	if !d.Enabled() {
		return ErrDisabled
	}
	res, err := d.db.ExecContext(ctx, "DELETE FROM trusted_brands WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete brand id %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: id %d", ErrBrandNotFound, id)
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
