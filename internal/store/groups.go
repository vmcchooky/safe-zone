package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"safe-zone/internal/analysis"
	"safe-zone/internal/logjson"
)

// Multi-tenant policy groups, client mappings and group overrides live here.
// The sqlite.go breakup is complete: lifecycle/schema stay in sqlite.go;
// domains live in groups, telemetry, whitelist, reports, retention and
// overrides (same package, no API change).

// clientMappingsRevisionKey is the system_config row bumped in the same
// transaction as every successful client_mappings change. core-api and
// dns-resolver share the SQLite file but keep separate in-process CIDR
// indexes, so the revision is how the second process notices that its cache
// snapshot is stale (immediately via pub/sub, or on the poll reconciler).
const clientMappingsRevisionKey = "client_mappings_revision"

// ClientGroup represents a policy group for clients.
type ClientGroup struct {
	ID              int64    `json:"id"`
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	BlockCategories []string `json:"block_categories"` // stored as JSON array in SQLite
	StrictPhishing  bool     `json:"strict_phishing"`
	StrictMalware   bool     `json:"strict_malware"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
}

// ClientMapping represents a mapping of a client device to a policy group.
type ClientMapping struct {
	ID          int64  `json:"id"`
	MappingType string `json:"mapping_type"` // "ip", "cidr", "client_id"
	Value       string `json:"value"`
	GroupID     int64  `json:"group_id"`
	GroupName   string `json:"group_name,omitempty"` // populated during joins
	CreatedAt   string `json:"created_at"`
}

// GroupOverride represents a manual override rule specific to a policy group.
type GroupOverride struct {
	ID        int64  `json:"id"`
	GroupID   int64  `json:"group_id"`
	Domain    string `json:"domain"`
	Action    string `json:"action"` // "allow", "block"
	Reason    string `json:"reason"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type cidrMapping struct {
	groupID int64
	ipNet   *net.IPNet
}

type cidrSnapshot struct {
	mappings []cidrMapping
	revision int64
	checksum string
}

// --- Multi-Tenant CRUD and Dynamic Mapping Methods ---

// CreateDefaultGroups auto-initializes the core 'default' policy group.
func (d *DB) CreateDefaultGroups(ctx context.Context) error {
	if !d.Enabled() {
		return ErrDisabled
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin default group transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO client_groups (name, description, block_categories, strict_phishing, strict_malware)
		VALUES ('default', 'Default policy group', '[]', 0, 1)
		ON CONFLICT(name) DO NOTHING`)
	if err != nil {
		return fmt.Errorf("insert default group: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if _, err := bumpPolicyRevision(ctx, tx); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit default group transaction: %w", err)
		}
		logjson.Info("sqlite store initialized default policy group", map[string]any{
			"service": "store",
			"group":   "default",
		})
		return nil
	}
	return tx.Commit()
}

// CreateGroup creates a new client policy group.
// ErrGroupNotFound and ErrMappingNotFound let the API distinguish "no such row"
// (404) from "the store could not answer" (503). Returning one message for both
// made a disabled store indistinguishable from a mistyped id.
var (
	ErrGroupNotFound   = errors.New("group not found")
	ErrMappingNotFound = errors.New("mapping not found")
)

func (d *DB) CreateGroup(ctx context.Context, name, description string, blockCategories []string, strictPhishing, strictMalware bool) (int64, error) {
	if !d.Enabled() {
		return 0, ErrDisabled
	}

	blockCatsJSON, err := json.Marshal(blockCategories)
	if err != nil {
		return 0, fmt.Errorf("marshal block categories: %w", err)
	}

	sp := 0
	if strictPhishing {
		sp = 1
	}
	sm := 0
	if strictMalware {
		sm = 1
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin group create transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
		INSERT INTO client_groups (name, description, block_categories, strict_phishing, strict_malware)
		VALUES (?, ?, ?, ?, ?)`,
		name, description, string(blockCatsJSON), sp, sm)
	if err != nil {
		return 0, fmt.Errorf("insert group %q: %w", name, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if _, err := bumpPolicyRevision(ctx, tx); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit group create transaction: %w", err)
	}
	return id, nil
}

// UpdateGroup updates an existing client policy group.
func (d *DB) UpdateGroup(ctx context.Context, id int64, name, description string, blockCategories []string, strictPhishing, strictMalware bool) error {
	if !d.Enabled() {
		return ErrDisabled
	}

	// Protect default group name
	if id == 1 {
		name = "default" // Force name to remain 'default' for protection
	}

	blockCatsJSON, err := json.Marshal(blockCategories)
	if err != nil {
		return fmt.Errorf("marshal block categories: %w", err)
	}

	sp := 0
	if strictPhishing {
		sp = 1
	}
	sm := 0
	if strictMalware {
		sm = 1
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin group update transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `
		UPDATE client_groups
		SET name = ?, description = ?, block_categories = ?, strict_phishing = ?, strict_malware = ?, updated_at = datetime('now')
		WHERE id = ?`,
		name, description, string(blockCatsJSON), sp, sm, id)
	if err != nil {
		return fmt.Errorf("update group id %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		if _, err := bumpPolicyRevision(ctx, tx); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit group update transaction: %w", err)
	}
	return nil
}

// DeleteGroup deletes a client policy group.
func (d *DB) DeleteGroup(ctx context.Context, id int64) error {
	if !d.Enabled() {
		return ErrDisabled
	}

	if id == 1 {
		return fmt.Errorf("cannot delete default policy group")
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin group delete transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, "DELETE FROM client_groups WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete group id %d: %w", id, err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("group not found: id %d", id)
	}

	if _, err := bumpClientMappingsRevision(ctx, tx); err != nil {
		return err
	}
	if _, err := bumpPolicyRevision(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit group delete transaction: %w", err)
	}

	// client_mappings.group_id is ON DELETE CASCADE, so this delete also
	// removes the group's CIDR rows. Rebuild the in-memory index from the new
	// state; leaving the stale entry behind makes every client in the deleted
	// range resolve through a group that no longer exists.
	d.reloadCIDRCache("delete_group")
	return nil
}

type clientGroupScanner interface {
	Scan(dest ...any) error
}

func scanClientGroup(scanner clientGroupScanner) (*ClientGroup, error) {
	var g ClientGroup
	var blockCatsJSON string
	var sp, sm int
	if err := scanner.Scan(&g.ID, &g.Name, &g.Description, &blockCatsJSON, &sp, &sm, &g.CreatedAt, &g.UpdatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(blockCatsJSON), &g.BlockCategories)
	g.StrictPhishing = sp != 0
	g.StrictMalware = sm != 0
	return &g, nil
}

// GetGroup retrieves a policy group by its ID.
func (d *DB) GetGroup(ctx context.Context, id int64) (*ClientGroup, error) {
	if !d.Enabled() {
		return nil, ErrDisabled
	}

	g, err := scanClientGroup(d.db.QueryRowContext(ctx, `
		SELECT id, name, description, block_categories, strict_phishing, strict_malware, created_at, updated_at
		FROM client_groups WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("%w: id %d", ErrGroupNotFound, id)
	}
	if err != nil {
		return nil, fmt.Errorf("get group id %d: %w", id, err)
	}
	return g, nil
}

// GetGroupByName retrieves a policy group by its unique name.
func (d *DB) GetGroupByName(ctx context.Context, name string) (*ClientGroup, error) {
	if !d.Enabled() {
		return nil, ErrDisabled
	}

	g, err := scanClientGroup(d.db.QueryRowContext(ctx, `
		SELECT id, name, description, block_categories, strict_phishing, strict_malware, created_at, updated_at
		FROM client_groups WHERE name = ?`, name))
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("group not found: name %s", name)
	}
	if err != nil {
		return nil, fmt.Errorf("get group name %s: %w", name, err)
	}
	return g, nil
}

// ListGroups returns all defined client policy groups.
func (d *DB) ListGroups(ctx context.Context) ([]ClientGroup, error) {
	groups, _, err := d.listGroups(ctx, 0, 0, false)
	return groups, err
}

// ListGroupsPage returns one window of groups plus the total count.
func (d *DB) ListGroupsPage(ctx context.Context, limit, offset int) ([]ClientGroup, int64, error) {
	return d.listGroups(ctx, limit, offset, true)
}

func (d *DB) listGroups(ctx context.Context, limit, offset int, paged bool) ([]ClientGroup, int64, error) {
	if !d.Enabled() {
		return nil, 0, ErrDisabled
	}

	var total int64
	query := `
		SELECT id, name, description, block_categories, strict_phishing, strict_malware, created_at, updated_at
		FROM client_groups ORDER BY id ASC`
	args := []any{}
	if paged {
		if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM client_groups`).Scan(&total); err != nil {
			return nil, 0, fmt.Errorf("count groups: %w", err)
		}
		query += ` LIMIT ? OFFSET ?`
		args = append(args, limit, offset)
	}

	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list groups: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var groups []ClientGroup
	for rows.Next() {
		var g ClientGroup
		var blockCatsJSON string
		var sp, sm int
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &blockCatsJSON, &sp, &sm, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, 0, fmt.Errorf("scan group: %w", err)
		}
		_ = json.Unmarshal([]byte(blockCatsJSON), &g.BlockCategories)
		g.StrictPhishing = sp != 0
		g.StrictMalware = sm != 0
		groups = append(groups, g)
	}
	return groups, total, rows.Err()
}

// AddMapping maps a client identifier (IP, CIDR, or DoH Client ID) to a policy group.
func (d *DB) AddMapping(ctx context.Context, mappingType, value, groupID string) (int64, error) {
	// Group ID is actually an integer, parse it
	var groupIDInt int64
	_, err := fmt.Sscanf(groupID, "%d", &groupIDInt)
	if err != nil {
		// Try parsing from database fallback or direct call helper
		return 0, fmt.Errorf("invalid group id: %w", err)
	}
	return d.AddMappingInt(ctx, mappingType, value, groupIDInt)
}

// AddMappingInt maps a client with group ID integer.
func (d *DB) AddMappingInt(ctx context.Context, mappingType, value string, groupID int64) (int64, error) {
	if !d.Enabled() {
		return 0, ErrDisabled
	}

	mappingType = strings.TrimSpace(strings.ToLower(mappingType))
	if mappingType != "ip" && mappingType != "cidr" && mappingType != "client_id" {
		return 0, fmt.Errorf("invalid mapping type %q: must be 'ip', 'cidr', or 'client_id'", mappingType)
	}

	value = strings.TrimSpace(value)
	if value == "" {
		return 0, fmt.Errorf("mapping value cannot be empty")
	}

	// Validate IP or CIDR formats
	switch mappingType {
	case "ip":
		if net.ParseIP(value) == nil {
			return 0, fmt.Errorf("invalid IP address format: %s", value)
		}
	case "cidr":
		_, ipNet, err := net.ParseCIDR(value)
		if err != nil {
			return 0, fmt.Errorf("invalid CIDR format %q: %w", value, err)
		}
		value = normalizeCIDRForStorage(ipNet)
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin mapping transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO client_mappings (mapping_type, value, group_id)
		VALUES (?, ?, ?)`,
		mappingType, value, groupID)
	if err != nil {
		return 0, fmt.Errorf("insert mapping (%s, %s) -> group %d: %w", mappingType, value, groupID, err)
	}

	lastID, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}

	// Bump the durable revision in the same transaction as the row, so no
	// reader can observe one without the other.
	if _, err := bumpClientMappingsRevision(ctx, tx); err != nil {
		return 0, err
	}
	if _, err := bumpPolicyRevision(ctx, tx); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit mapping transaction: %w", err)
	}

	if mappingType == "cidr" {
		d.reloadCIDRCache("add_mapping")
	}

	return lastID, nil
}

// normalizeCIDRForStorage maps 4-in-6 CIDRs to their IPv4 form before
// persisting. net.ParseCIDR accepts "::ffff:10.0.0.0/104" but String()
// renders it as IPv4 ("::ffff:0:0/96" becomes the match-all "0.0.0.0/0"),
// so storing the raw parse silently turns an operator typo into a far
// broader rule than displayed. Normalizing here makes what-you-store match
// what-gets-matched; the longest-prefix sort then orders (bits, ones) on a
// single scale per family. (ParseCIDR masks host bits, so a parsed mapped
// address always carries ones >= 96; nothing else can reach the branch.)
func normalizeCIDRForStorage(ipNet *net.IPNet) string {
	if ipNet == nil {
		return ""
	}
	if ip4 := ipNet.IP.To4(); ip4 != nil && len(ipNet.IP) == net.IPv6len {
		if ones, _ := ipNet.Mask.Size(); ones >= 96 {
			return (&net.IPNet{IP: ip4, Mask: net.CIDRMask(ones-96, 32)}).String()
		}
	}
	return ipNet.String()
}

// DeleteMapping removes a client device mapping.
func (d *DB) DeleteMapping(ctx context.Context, id int64) error {
	if !d.Enabled() {
		return ErrDisabled
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin mapping delete transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, "DELETE FROM client_mappings WHERE id = ?", id)
	if err != nil {
		return fmt.Errorf("delete mapping id %d: %w", id, err)
	}

	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("%w: id %d", ErrMappingNotFound, id)
	}

	if _, err := bumpClientMappingsRevision(ctx, tx); err != nil {
		return err
	}
	if _, err := bumpPolicyRevision(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit mapping delete transaction: %w", err)
	}

	d.reloadCIDRCache("delete_mapping")
	return nil
}

// ListMappings returns all registered client mappings with group names.
func (d *DB) ListMappings(ctx context.Context) ([]ClientMapping, error) {
	mappings, _, err := d.listMappings(ctx, 0, 0, false)
	return mappings, err
}

// ListMappingsPage returns one window of mappings plus the total count.
func (d *DB) ListMappingsPage(ctx context.Context, limit, offset int) ([]ClientMapping, int64, error) {
	return d.listMappings(ctx, limit, offset, true)
}

func (d *DB) listMappings(ctx context.Context, limit, offset int, paged bool) ([]ClientMapping, int64, error) {
	if !d.Enabled() {
		return nil, 0, ErrDisabled
	}

	var total int64
	query := `
		SELECT m.id, m.mapping_type, m.value, m.group_id, g.name, m.created_at
		FROM client_mappings m
		JOIN client_groups g ON m.group_id = g.id
		ORDER BY m.id DESC`
	args := []any{}
	if paged {
		if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM client_mappings`).Scan(&total); err != nil {
			return nil, 0, fmt.Errorf("count mappings: %w", err)
		}
		query += ` LIMIT ? OFFSET ?`
		args = append(args, limit, offset)
	}

	rows, err := d.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list mappings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var mappings []ClientMapping
	for rows.Next() {
		var m ClientMapping
		if err := rows.Scan(&m.ID, &m.MappingType, &m.Value, &m.GroupID, &m.GroupName, &m.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("scan mapping: %w", err)
		}
		mappings = append(mappings, m)
	}
	return mappings, total, rows.Err()
}

// UpsertGroupOverride creates or updates a domain override rule specific to a policy group.
func (d *DB) UpsertGroupOverride(ctx context.Context, groupID int64, domain, action, reason string) error {
	if !d.Enabled() {
		return ErrDisabled
	}

	if action != "allow" && action != "block" {
		return fmt.Errorf("invalid action %q: must be 'allow' or 'block'", action)
	}

	domain = strings.TrimSuffix(strings.TrimSpace(strings.ToLower(domain)), ".")
	if domain == "" {
		return fmt.Errorf("override domain cannot be empty")
	}
	// Same public-suffix rule as UpsertOverride: a group override is matched
	// against parents too, and a group override takes precedence over the
	// global one.
	if !analysis.IsRegistrableDomain(domain) {
		return fmt.Errorf("override domain %q is a public suffix or has no registrable label; use a domain you control such as example.com", domain)
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin group override transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO group_overrides (group_id, domain, action, reason, updated_at)
		VALUES (?, ?, ?, ?, datetime('now'))
		ON CONFLICT(group_id, domain) DO UPDATE SET
			action = excluded.action,
			reason = excluded.reason,
			updated_at = datetime('now')`,
		groupID, domain, action, reason); err != nil {
		return fmt.Errorf("upsert group override (group %d, %s): %w", groupID, domain, err)
	}
	if _, err := bumpPolicyRevision(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit group override transaction: %w", err)
	}
	return nil
}

// DeleteGroupOverride removes a group-specific domain override.
func (d *DB) DeleteGroupOverride(ctx context.Context, groupID int64, domain string) error {
	if !d.Enabled() {
		return ErrDisabled
	}
	domain = strings.TrimSpace(strings.ToLower(domain))
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin group override delete transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, "DELETE FROM group_overrides WHERE group_id = ? AND domain = ?", groupID, domain)
	if err != nil {
		return fmt.Errorf("delete group override (group %d, %s): %w", groupID, domain, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("group override not found for group %d, domain %s", groupID, domain)
	}
	if _, err := bumpPolicyRevision(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit group override delete transaction: %w", err)
	}
	return nil
}

// ListGroupOverrides returns all override rules configured for a specific policy group.
func (d *DB) ListGroupOverrides(ctx context.Context, groupID int64) ([]GroupOverride, error) {
	if !d.Enabled() {
		return nil, ErrDisabled
	}

	rows, err := d.db.QueryContext(ctx, `
		SELECT id, group_id, domain, action, reason, created_at, updated_at
		FROM group_overrides WHERE group_id = ?
		ORDER BY updated_at DESC`, groupID)
	if err != nil {
		return nil, fmt.Errorf("list group overrides: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var overrides []GroupOverride
	for rows.Next() {
		var o GroupOverride
		if err := rows.Scan(&o.ID, &o.GroupID, &o.Domain, &o.Action, &o.Reason, &o.CreatedAt, &o.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan group override: %w", err)
		}
		overrides = append(overrides, o)
	}
	return overrides, rows.Err()
}

// GetGroupForClient dynamically resolves the policy group for a client request.
// It checks DoH ClientID mapping (only for authenticated identities), then exact
// IP, then CIDR ranges, and falls back to 'default'.
//
// clientIDTrusted must only be true when the caller has verified the client
// identity itself (mTLS client certificate, authenticated token, ...). A DoH
// client may freely choose its own client_id (query string or URL path), so an
// unverified client_id must never be allowed to select a policy group — policy
// then relies exclusively on the trusted client IP.
func (d *DB) GetGroupForClient(ctx context.Context, clientIP, clientID string, clientIDTrusted bool) (*ClientGroup, error) {
	if !d.Enabled() {
		return d.GetGroupByName(ctx, "default")
	}

	clientID = strings.TrimSpace(clientID)
	clientIP = strings.TrimSpace(clientIP)

	// 1. Check DoH Client ID mapping — authenticated identities only.
	if clientIDTrusted && clientID != "" {
		g, err := scanClientGroup(d.db.QueryRowContext(ctx, `
			SELECT g.id, g.name, g.description, g.block_categories, g.strict_phishing, g.strict_malware, g.created_at, g.updated_at
			FROM client_mappings m JOIN client_groups g ON g.id = m.group_id
			WHERE m.mapping_type = 'client_id' AND m.value = ? LIMIT 1`, clientID))
		if err == nil {
			return g, nil
		}
		// A plain miss means this client has no client_id mapping. Anything
		// else is an I/O failure, and continuing would resolve the client
		// under the default group as if the mapping did not exist — a silent
		// policy downgrade. Surface it so the caller can fail open loudly.
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("resolve client_id mapping: %w", err)
		}
	}

	// 2. Check exact IP mapping
	if clientIP != "" {
		g, err := scanClientGroup(d.db.QueryRowContext(ctx, `
			SELECT g.id, g.name, g.description, g.block_categories, g.strict_phishing, g.strict_malware, g.created_at, g.updated_at
			FROM client_mappings m JOIN client_groups g ON g.id = m.group_id
			WHERE m.mapping_type = 'ip' AND m.value = ? LIMIT 1`, clientIP))
		if err == nil {
			return g, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("resolve ip mapping: %w", err)
		}
	}

	// 3. Check CIDR mapping in high-performance RAM cache
	if clientIP != "" {
		ip := net.ParseIP(clientIP)
		if ip != nil {
			var matchedGroupID int64
			if snap := d.cidr.Load(); snap != nil {
				for _, entry := range snap.mappings {
					if entry.ipNet.Contains(ip) {
						matchedGroupID = entry.groupID
						break
					}
				}
			}
			if matchedGroupID > 0 {
				return d.GetGroup(ctx, matchedGroupID)
			}
		}
	}

	// 4. Fallback to default group
	return d.GetGroupByName(ctx, "default")
}

// overrideCandidates returns the suffixes to probe, most specific first,
// skipping at most floor labels. Substrings of domain (no Split/Join copies);
// equivalent to Join(Split(domain, ".")[i:]) for i in 0..floor.
func overrideCandidates(domain string, floor int) []string {
	candidates := make([]string, 0, floor+1)
	start := 0
	for label := 0; ; label++ {
		candidates = append(candidates, domain[start:])
		if label >= floor {
			break
		}
		dot := strings.IndexByte(domain[start:], '.')
		if dot < 0 {
			break
		}
		start += dot + 1
	}
	return candidates
}

// GetEffectiveOverride resolves allowed/blocked overrides specific to a policy group,
// falling back to Global local_overrides with intelligent subdomain inheritance.
//
// Deliberately the one store read that stays quiet when the store is disabled.
// Unlike the control-plane reads it sits on the DNS hot path, where its error
// feeds lookupEffectiveOverride — that logs and increments a counter on every
// failure, so returning ErrDisabled here would turn a local development run
// without a database into a warning per request. "No override is available" is
// both the correct and the quiet answer; genuine I/O failures still surface as
// errors and are still counted.
func (d *DB) GetEffectiveOverride(ctx context.Context, groupID int64, domain string) (*Override, error) {
	if !d.Enabled() {
		return nil, nil
	}

	domain = strings.TrimSpace(strings.ToLower(domain))

	// Traverse from specific to general, e.g. sub.example.com -> example.com,
	// but never past the registrable label (eTLD+1). Reaching "co.uk" or "com"
	// would let a row for a public suffix apply to an entire namespace, and
	// the decision pipeline consults overrides *before* the threat feed,
	// lexical scoring, ML, AI and OSINT, so an "allow" row there would disable
	// every one of those for all of .com.
	//
	// UpsertOverride rejects such rows, but a database written by an older
	// build can still contain them, so the lookup enforces the floor too.
	floor := analysis.RegistrableWalkFloor(domain)
	for _, candidate := range overrideCandidates(domain, floor) {

		// A. Check Group Override first (Group preference)
		var goid, ggroupID int64
		var gdomain, gaction, greason, gcreated, gupdated string
		err := d.db.QueryRowContext(ctx, `
			SELECT id, group_id, domain, action, reason, created_at, updated_at
			FROM group_overrides WHERE group_id = ? AND domain = ?`,
			groupID, candidate).
			Scan(&goid, &ggroupID, &gdomain, &gaction, &greason, &gcreated, &gupdated)
		if err == nil {
			return &Override{
				ID:        goid,
				Domain:    gdomain,
				Action:    gaction,
				Reason:    greason,
				CreatedAt: gcreated,
				UpdatedAt: gupdated,
			}, nil
		}
		if err != sql.ErrNoRows {
			d.noteIfBusy(err)
			return nil, fmt.Errorf("query group override candidate %s: %w", candidate, err)
		}

		// B. Check Global Override second (Global inheritance fallback)
		var o Override
		err = d.db.QueryRowContext(ctx, `
			SELECT id, domain, action, reason, created_at, updated_at
			FROM local_overrides WHERE domain = ?`, candidate).
			Scan(&o.ID, &o.Domain, &o.Action, &o.Reason, &o.CreatedAt, &o.UpdatedAt)
		if err == nil {
			return &o, nil
		}
		if err != sql.ErrNoRows {
			d.noteIfBusy(err)
			return nil, fmt.Errorf("query global override candidate %s: %w", candidate, err)
		}
	}

	return nil, nil
}

// bumpClientMappingsRevision increments the durable client_mappings revision
// inside the caller's transaction and returns the new value.
func bumpClientMappingsRevision(ctx context.Context, tx *sql.Tx) (int64, error) {
	return bumpRevision(ctx, tx, clientMappingsRevisionKey)
}

// GetClientMappingsRevision returns the durable client_mappings revision. A
// store that has never changed a mapping reports zero.
func (d *DB) GetClientMappingsRevision(ctx context.Context) (int64, error) {
	if !d.Enabled() {
		return 0, ErrDisabled
	}
	return readRevision(ctx, d.db, clientMappingsRevisionKey)
}

// CIDRMappingRevision returns the client_mappings revision the in-process
// CIDR index was built from.
func (d *DB) CIDRMappingRevision() int64 {
	if d == nil {
		return 0
	}
	if snap := d.cidr.Load(); snap != nil {
		return snap.revision
	}
	return 0
}

func (d *DB) CIDRMappingChecksum() string {
	if d == nil {
		return ""
	}
	if snap := d.cidr.Load(); snap != nil {
		return snap.checksum
	}
	return ""
}

// ReconcileCIDRMappings rebuilds the in-memory CIDR index when the durable
// revision differs from the one this process loaded. core-api and
// dns-resolver share the SQLite file but not the cache, so without this a
// mapping written through core-api only reached the resolver after a restart.
// Returns whether the cache was rebuilt.
func (d *DB) ReconcileCIDRMappings(ctx context.Context) (bool, error) {
	if !d.Enabled() {
		return false, ErrDisabled
	}
	revision, err := d.GetClientMappingsRevision(ctx)
	if err != nil {
		return false, err
	}
	current := d.CIDRMappingRevision()
	if revision == current && d.cidr.Load() != nil {
		return false, nil
	}
	if err := d.loadCIDRCache(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// reloadCIDRCache rebuilds the in-memory CIDR index after a mutation. The
// mutation has already committed, so a reload failure must not be reported as
// a failed write; it is logged loudly because the previous snapshot stays live
// and clients covered by the changed range keep the old group until the next
// successful reload or a process restart.
func (d *DB) reloadCIDRCache(operation string) {
	if !d.Enabled() {
		return
	}
	if _, err := d.ReconcileCIDRMappings(context.Background()); err != nil {
		logjson.Error("cidr mapping cache reload failed; keeping the previous snapshot", map[string]any{
			"service":     "store",
			"operation":   operation,
			"error":       err.Error(),
			"consequence": "CIDR client-to-group changes may not take effect until the next successful reload or restart",
		})
	}
}

func (d *DB) loadCIDRCache(ctx context.Context) error {
	if !d.Enabled() {
		return ErrDisabled
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := d.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("begin cidr snapshot read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	revision, err := readRevision(ctx, tx, clientMappingsRevisionKey)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT group_id, value FROM client_mappings
		WHERE mapping_type = 'cidr'
		ORDER BY group_id ASC, value ASC`)
	if err != nil {
		return fmt.Errorf("query cidr mappings: %w", err)
	}
	var cache []cidrMapping
	digest := sha256.New()
	for rows.Next() {
		var groupID int64
		var cidrVal string
		if err := rows.Scan(&groupID, &cidrVal); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan cidr mapping: %w", err)
		}
		hashSnapshotFields(digest, strconv.FormatInt(groupID, 10), cidrVal)
		_, ipNet, err := net.ParseCIDR(cidrVal)
		if err != nil {
			continue
		}
		// A persisted match-all (typically a v4-mapped typo stored
		// before ingest normalization existed) shadows every client
		// in its family. It is kept — an explicit allow-all may be
		// intentional — but it must be loud, or the shadowing that
		// motivated the sort fix stays invisible.
		if ones, bits := ipNet.Mask.Size(); ones == 0 && (bits == 32 || bits == 128) {
			logjson.Warn("client CIDR mapping covers the entire address space; every client in that family resolves to one group", map[string]any{
				"service":  "store",
				"group_id": groupID,
				"value":    cidrVal,
			})
		}
		cache = append(cache, cidrMapping{
			groupID: groupID,
			ipNet:   ipNet,
		})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit cidr snapshot read: %w", err)
	}

	sort.Slice(cache, func(i, j int) bool {
		bi, oi := cache[i].ipNet.Mask.Size()
		bj, oj := cache[j].ipNet.Mask.Size()
		if bi != bj {
			// Address families first: prefix lengths from a /32 space
			// and a /128 space are not on the same scale. Comparing
			// only ones let a v4-mapped /96 outrank every IPv4 rule
			// while matching every IPv4 client.
			return bi > bj
		}
		return oi > oj
	})

	d.cidr.Store(&cidrSnapshot{
		mappings: cache,
		revision: revision,
		checksum: hex.EncodeToString(digest.Sum(nil)),
	})
	return nil
}
