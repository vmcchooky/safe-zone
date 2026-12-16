package risk

import (
	"context"
	"testing"

	"safe-zone/internal/domaintrie"
)

// Regression (algorithm audit): the whitelist short-circuited Policy before
// adblock, feed AND group enforcement, so a globally whitelisted domain
// bypassed the client's group policy entirely — while a group *override*
// block on the same domain won. Group policy (block categories / strict
// modes) is an explicit operator decision for that client and must apply
// even when the domain is whitelisted; the whitelist still wins over
// adblock and over the bare verdict for clients whose group does not act.
func TestWhitelistDoesNotBypassGroupPolicy(t *testing.T) {
	ctx := context.Background()
	svc, db := newDecisionPathService(t)

	seedWhitelist := func(domains ...string) {
		t.Helper()
		if err := db.UpdateWhitelist(ctx, domains); err != nil {
			t.Fatalf("seed whitelist: %v", err)
		}
		if err := svc.Whitelist().LoadFromDB(); err != nil {
			t.Fatalf("load whitelist: %v", err)
		}
	}
	seedWhitelist("facebook.com", "google-verify.xyz")

	kidsID, err := db.CreateGroup(ctx, "kids", "test", []string{"social_media"}, false, false)
	if err != nil {
		t.Fatalf("create kids group: %v", err)
	}
	if _, err := db.AddMappingInt(ctx, "ip", "203.0.113.9", kidsID); err != nil {
		t.Fatalf("map kids client: %v", err)
	}
	if err := svc.RefreshPolicySnapshot(ctx); err != nil {
		t.Fatalf("refresh snapshot: %v", err)
	}

	kids := ClientInfo{IP: "203.0.113.9"}

	// Group category block applies despite the whitelist entry.
	if got := svc.Policy(ctx, "facebook.com", kids); got.Policy != "block" {
		t.Fatalf("kids facebook.com policy = %q (result %+v), want block", got.Policy, got.Result)
	}
	// Without the category rule the whitelist still allows.
	if got := svc.Policy(ctx, "facebook.com", ClientInfo{}); got.Policy != "allow" {
		t.Fatalf("default facebook.com policy = %q, want allow via whitelist", got.Policy)
	}
	// Strict-malware groups (the seeded default group has it on) block a
	// whitelisted domain whose own verdict is MALICIOUS; the whitelist
	// does not neutralize the group's explicit enforcement.
	if got := svc.Policy(ctx, "google-verify.xyz", ClientInfo{}); got.Policy != "block" {
		t.Fatalf("default google-verify.xyz policy = %q (result %+v), want block via strict-malware enforcement", got.Policy, got.Result)
	}
	// And the kids group (strict_malware off) still allows it via whitelist.
	if got := svc.Policy(ctx, "google-verify.xyz", kids); got.Policy != "allow" {
		t.Fatalf("kids google-verify.xyz policy = %q, want allow via whitelist", got.Policy)
	}
}

// Guard against overcorrection: whitelisted domains keep bypassing adblock
// exactly as before (pinned for the default client by the characterization
// scenarios; here for a grouped client with no blocking category).
func TestWhitelistStillBeatsAdblock(t *testing.T) {
	ctx := context.Background()
	svc, db := newDecisionPathService(t)

	trie := domaintrie.NewTrie()
	trie.Add("tracked.example")
	svc.adblock.AdblockTrieOverride(trie)
	if err := db.UpdateWhitelist(ctx, []string{"ads.tracked.example"}); err != nil {
		t.Fatalf("seed whitelist: %v", err)
	}
	if err := svc.Whitelist().LoadFromDB(); err != nil {
		t.Fatalf("load whitelist: %v", err)
	}

	if got := svc.Policy(ctx, "ads.tracked.example", ClientInfo{}); got.Policy != "allow" {
		t.Fatalf("whitelisted adblock domain policy = %q, want allow", got.Policy)
	}
}
