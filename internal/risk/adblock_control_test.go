package risk

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"safe-zone/internal/config"
	"safe-zone/internal/domaintrie"
	"safe-zone/internal/store"
)

// newAdblockControlService builds a service wired for control tests. Adblock
// sync is disabled so no network call happens; the tests drive the switches
// and the trie directly.
//
// The package TestMain pins SAFE_ZONE_ADBLOCK_ENABLED=false to keep every
// other test hermetic, so tests that assert the shipped default opt in
// explicitly. That is the point: the default is a product decision and it is
// asserted here rather than assumed.
func newAdblockControlService(t *testing.T) (*Service, *store.DB) {
	t.Helper()

	storeDB, err := store.New(filepath.Join(t.TempDir(), "control.db"), 30)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	t.Cleanup(func() { _ = storeDB.Close() })

	svc := NewService(Options{
		AnalysisConfig:     config.DefaultAnalysisConfig(),
		Store:              storeDB,
		AdblockFileRoot:    t.TempDir(),
		PolicySemantics:    PolicySemanticsSeparated,
		DisableAdblockSync: true,
	})
	t.Cleanup(func() { _ = svc.Close() })
	return svc, storeDB
}

func TestAdblockDefaultsToEnabled(t *testing.T) {
	// TestMain turns the flag off globally, so clear it to observe the
	// shipped default that a fresh deployment gets.
	t.Setenv(envAdblockEnabled, "")
	svc, _ := newAdblockControlService(t)

	if !svc.adblock.isAdblockEnabled() {
		t.Fatal("adblock must ship enabled by default")
	}
}

func TestSetAdblockEnabledTakesEffectWithoutResync(t *testing.T) {
	t.Setenv(envAdblockEnabled, "true")
	svc, storeDB := newAdblockControlService(t)
	ctx := context.Background()

	// A rule set is already loaded, as it would be in production.
	trie := domaintrie.NewTrie()
	if !trie.AddRule(domaintrie.Rule{
		Domain:   "ads.example",
		SourceID: domaintrie.CacheV2LegacySourceID,
		Category: domaintrie.DefaultRuleCategory,
		Scope:    domaintrie.RuleScopeSuffix,
	}) {
		t.Fatal("failed to seed the adblock trie")
	}
	svc.adblock.adblockTrie.Store(trie)

	if pol := svc.Policy(ctx, "ads.example", ClientInfo{}); pol.Decision == nil || pol.Decision.Action != "block" {
		t.Fatalf("expected the loaded rule to block, got %+v", pol.Decision)
	}

	if err := svc.adblock.SetAdblockEnabled(ctx, svc.store, false); err != nil {
		t.Fatalf("disable: %v", err)
	}

	// The whole point of the switch: no resync, no restart, next request only.
	if svc.adblock.isAdblockEnabled() {
		t.Fatal("expected adblock to be disabled immediately")
	}
	if pol := svc.Policy(ctx, "ads.example", ClientInfo{}); pol.Decision != nil && pol.Decision.Action == "block" {
		t.Fatalf("disabled adblock must not block, got %+v", pol.Decision)
	}

	// Turning it back on must restore the previous behaviour.
	if err := svc.adblock.SetAdblockEnabled(ctx, svc.store, true); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	if pol := svc.Policy(ctx, "ads.example", ClientInfo{}); pol.Decision == nil || pol.Decision.Action != "block" {
		t.Fatalf("re-enabled adblock must block again, got %+v", pol.Decision)
	}

	// The decision must be persisted, not just held in memory.
	saved, err := storeDB.GetSystemConfig(ctx, systemConfigAdblockEnabled)
	if err != nil {
		t.Fatalf("read persisted flag: %v", err)
	}
	if saved != "true" {
		t.Fatalf("persisted adblock_enabled = %q; want true", saved)
	}
}

func TestSetAdblockMatchModeRejectsUnknownValue(t *testing.T) {
	svc, _ := newAdblockControlService(t)
	ctx := context.Background()

	before := svc.adblock.currentAdblockMatchMode()
	err := svc.adblock.SetAdblockMatchMode(ctx, svc.store, "regex")
	if !errors.Is(err, ErrAdblockMatchModeInvalid) {
		t.Fatalf("expected ErrAdblockMatchModeInvalid, got %v", err)
	}
	// A rejected value must not silently fall back to the broader mode: that
	// would look like the change never applied.
	if got := svc.adblock.currentAdblockMatchMode(); got != before {
		t.Fatalf("invalid mode changed state: %q -> %q", before, got)
	}
}

func TestSetAdblockMatchModePersistsAndSurvivesRefresh(t *testing.T) {
	t.Setenv(envAdblockMatchMode, "suffix")
	svc, storeDB := newAdblockControlService(t)
	ctx := context.Background()

	if err := svc.adblock.SetAdblockMatchMode(ctx, svc.store, "exact"); err != nil {
		t.Fatalf("set exact: %v", err)
	}
	if got := svc.adblock.currentAdblockMatchMode(); got != "exact" {
		t.Fatalf("match mode = %q; want exact", got)
	}

	saved, err := storeDB.GetSystemConfig(ctx, systemConfigAdblockMatchMode)
	if err != nil {
		t.Fatalf("read persisted mode: %v", err)
	}
	if saved != "exact" {
		t.Fatalf("persisted match mode = %q; want exact", saved)
	}

	// Regression guard: the periodic refresh must not revert the operator's
	// choice back to the environment default.
	svc.adblock.refreshAdblockMatchMode(svc.store)
	if got := svc.adblock.currentAdblockMatchMode(); got != "exact" {
		t.Fatalf("refresh reverted operator choice: got %q, want exact", got)
	}
}

func TestRefreshAdblockMatchModeFallsBackToEnvironment(t *testing.T) {
	t.Setenv(envAdblockMatchMode, "exact")
	svc, _ := newAdblockControlService(t)

	// No persisted override: the environment seeds the mode.
	svc.adblock.refreshAdblockMatchMode(svc.store)
	if got := svc.adblock.currentAdblockMatchMode(); got != "exact" {
		t.Fatalf("match mode = %q; want exact from environment", got)
	}
}

// Regression: enabling adblock from a disabled state only flipped the
// atomic. A process that started disabled (or rebuilt while disabled)
// holds an EMPTY trie, and nothing requested a rebuild, so the layer
// stayed inert until the 12h ticker.
func TestSetAdblockEnabledTrueRequestsResync(t *testing.T) {
	svc, storeDB := newAdblockControlService(t)
	svc.adblock.adblockResync = make(chan struct{}, 1)

	if err := svc.adblock.SetAdblockEnabled(context.Background(), storeDB, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-svc.adblock.adblockResync:
		t.Fatal("disabling must not request a resync")
	case <-time.After(100 * time.Millisecond):
	}

	if err := svc.adblock.SetAdblockEnabled(context.Background(), storeDB, true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-svc.adblock.adblockResync:
	case <-time.After(2 * time.Second):
		t.Fatal("enabling adblock must request a resync so the trie is rebuilt")
	}
}

// The peer-process path: refreshAdblockEnabled observes the persisted
// flag flipping false->true on its 30s tick and must request the same
// rebuild the writer process got.
func TestRefreshAdblockEnabledFlipRequestsResync(t *testing.T) {
	svc, storeDB := newAdblockControlService(t)
	svc.adblock.adblockResync = make(chan struct{}, 1)
	svc.adblock.adblockEnabled.Store(false)

	if err := svc.adblock.SetAdblockEnabled(context.Background(), storeDB, true); err != nil {
		t.Fatal(err)
	}
	// Drain the writer-side request (covered by the sibling test), then
	// reset the atomic to simulate the peer that has not ticked yet.
	select {
	case <-svc.adblock.adblockResync:
	default:
	}
	svc.adblock.adblockEnabled.Store(false)

	svc.adblock.refreshAdblockEnabled(storeDB)
	select {
	case <-svc.adblock.adblockResync:
	case <-time.After(2 * time.Second):
		t.Fatal("false->true flip observed by refresh must request a resync")
	}
}

func TestRequestAdblockResyncCoalescesAndNeverBlocks(t *testing.T) {
	svc, _ := newAdblockControlService(t)

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Far more requests than the channel can hold must not deadlock.
		for i := 0; i < 100; i++ {
			svc.adblock.RequestAdblockResync()
		}
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RequestAdblockResync blocked the caller")
	}
}

func TestRequestAdblockResyncIsNoopWithoutChannel(t *testing.T) {
	// A service whose engine has no channel (never started sync); the call
	// must stay safe rather than panic or block.
	svc := &Service{adblock: &AdblockEngine{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.adblock.RequestAdblockResync()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("RequestAdblockResync blocked on a nil channel")
	}
}
