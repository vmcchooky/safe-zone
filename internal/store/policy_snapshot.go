package store

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"

	"safe-zone/internal/analysis"
)

// PolicySnapshot is one immutable in-memory publication of the policy
// groups, client mappings and overrides. Readers share it without locks;
// writers build a fresh snapshot and swap the pointer. It mirrors the
// precedence of GetGroupForClient and GetEffectiveOverride exactly.
type PolicySnapshot struct {
	groupsByID      map[int64]*ClientGroup
	groupsByName    map[string]*ClientGroup
	byClientID      map[string]int64
	byIP            map[string]int64
	cidr            []cidrMapping
	groupOverrides  map[int64]map[string]*Override
	globalOverrides map[string]*Override
}

// LoadPolicySnapshot reads the full group/mapping/override tables once.
// The tables are operator-scale, so a rebuild is a handful of small
// queries rather than per-request lookups.
func (d *DB) LoadPolicySnapshot(ctx context.Context) (*PolicySnapshot, error) {
	if !d.Enabled() {
		return nil, ErrDisabled
	}

	groups, err := d.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	snap := &PolicySnapshot{
		groupsByID:      make(map[int64]*ClientGroup, len(groups)),
		groupsByName:    make(map[string]*ClientGroup, len(groups)),
		byClientID:      make(map[string]int64),
		byIP:            make(map[string]int64),
		groupOverrides:  make(map[int64]map[string]*Override),
		globalOverrides: make(map[string]*Override),
	}
	for i := range groups {
		g := groups[i]
		snap.groupsByID[g.ID] = &g
		snap.groupsByName[g.Name] = &g
	}

	rows, err := d.db.QueryContext(ctx, "SELECT mapping_type, value, group_id FROM client_mappings")
	if err != nil {
		return nil, fmt.Errorf("load policy snapshot mappings: %w", err)
	}
	for rows.Next() {
		var mappingType, value string
		var groupID int64
		if err := rows.Scan(&mappingType, &value, &groupID); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("scan policy snapshot mapping: %w", err)
		}
		switch mappingType {
		case "client_id":
			snap.byClientID[value] = groupID
		case "ip":
			snap.byIP[value] = groupID
		case "cidr":
			if _, ipNet, err := net.ParseCIDR(value); err == nil {
				snap.cidr = append(snap.cidr, cidrMapping{groupID: groupID, ipNet: ipNet})
			}
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("load policy snapshot mappings: %w", err)
	}
	_ = rows.Close()

	// Mirror reloadCIDRCache: address-family bits first, then longest
	// prefix. GroupForClient returns the first containing CIDR, so this
	// ordering is the precedence rule for overlapping mappings.
	sort.Slice(snap.cidr, func(i, j int) bool {
		bi, oi := snap.cidr[i].ipNet.Mask.Size()
		bj, oj := snap.cidr[j].ipNet.Mask.Size()
		if bi != bj {
			return bi > bj
		}
		return oi > oj
	})

	groupRows, err := d.db.QueryContext(ctx, `
		SELECT id, group_id, domain, action, reason, created_at, updated_at FROM group_overrides`)
	if err != nil {
		return nil, fmt.Errorf("load policy snapshot group overrides: %w", err)
	}
	defer func() { _ = groupRows.Close() }()
	for groupRows.Next() {
		o := &Override{}
		var groupID int64
		if err := groupRows.Scan(&o.ID, &groupID, &o.Domain, &o.Action, &o.Reason, &o.CreatedAt, &o.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan policy snapshot group override: %w", err)
		}
		byDomain := snap.groupOverrides[groupID]
		if byDomain == nil {
			byDomain = make(map[string]*Override)
			snap.groupOverrides[groupID] = byDomain
		}
		byDomain[o.Domain] = o
	}
	if err := groupRows.Err(); err != nil {
		return nil, fmt.Errorf("load policy snapshot group overrides: %w", err)
	}

	globalRows, err := d.db.QueryContext(ctx, `
		SELECT id, domain, action, reason, created_at, updated_at FROM local_overrides`)
	if err != nil {
		return nil, fmt.Errorf("load policy snapshot global overrides: %w", err)
	}
	defer func() { _ = globalRows.Close() }()
	for globalRows.Next() {
		o := &Override{}
		if err := globalRows.Scan(&o.ID, &o.Domain, &o.Action, &o.Reason, &o.CreatedAt, &o.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan policy snapshot global override: %w", err)
		}
		snap.globalOverrides[o.Domain] = o
	}
	if err := globalRows.Err(); err != nil {
		return nil, fmt.Errorf("load policy snapshot global overrides: %w", err)
	}

	return snap, nil
}

// GroupForClient mirrors GetGroupForClient's trusted-client-ID -> exact-IP
// -> CIDR -> default precedence against the snapshot. found is false only
// when no default group exists (callers fall back to the DB path).
func (s *PolicySnapshot) GroupForClient(clientIP, clientID string, clientIDTrusted bool) (*ClientGroup, bool) {
	if s == nil {
		return nil, false
	}
	clientID = strings.TrimSpace(clientID)
	clientIP = strings.TrimSpace(clientIP)

	if clientIDTrusted && clientID != "" {
		if g, ok := s.groupByID(s.byClientID, clientID); ok {
			return g, true
		}
	}
	if clientIP != "" {
		if g, ok := s.groupByID(s.byIP, clientIP); ok {
			return g, true
		}
		if ip := net.ParseIP(clientIP); ip != nil {
			for _, entry := range s.cidr {
				if entry.ipNet.Contains(ip) {
					if g, ok := s.groupsByID[entry.groupID]; ok {
						return g, true
					}
					break
				}
			}
		}
	}
	g, ok := s.groupsByName["default"]
	return g, ok
}

func (s *PolicySnapshot) groupByID(index map[string]int64, key string) (*ClientGroup, bool) {
	groupID, ok := index[key]
	if !ok {
		return nil, false
	}
	g, ok := s.groupsByID[groupID]
	return g, ok
}

// EffectiveOverride mirrors GetEffectiveOverride: group override wins per
// candidate suffix, walking down to (never past) the registrable floor.
func (s *PolicySnapshot) EffectiveOverride(groupID int64, domain string) *Override {
	if s == nil {
		return nil
	}
	domain = strings.TrimSpace(strings.ToLower(domain))
	floor := analysis.RegistrableWalkFloor(domain)
	for _, candidate := range overrideCandidates(domain, floor) {
		if byDomain := s.groupOverrides[groupID]; byDomain != nil {
			if o, ok := byDomain[candidate]; ok {
				return o
			}
		}
		if o, ok := s.globalOverrides[candidate]; ok {
			return o
		}
	}
	return nil
}
