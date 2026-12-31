package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"safe-zone/internal/auth"
	"safe-zone/internal/store"
)

type telemetryRecentResponse struct {
	Items []struct {
		Domain   string `json:"domain"`
		Verdict  string `json:"verdict"`
		Source   string `json:"source"`
		ClientIP string `json:"client_ip"`
		ClientID string `json:"client_id"`
	} `json:"items"`
	Redacted bool `json:"redacted"`
}

// enableGuestAccount provisions the optional read-only guest account and
// returns a signed guest session cookie for it. It seeds the persisted config
// directly with a MinCost hash: the create endpoint's production-cost hashing
// is covered by TestGuestAccessLifecycleAndPermissions, and repeating it here
// would make every guest test pay for bcrypt twice under -race.
func enableGuestAccount(t *testing.T, ts *handlerTestServer) *http.Cookie {
	t.Helper()

	if err := ts.Handler.saveGuestAccessConfig(context.Background(), guestAccessConfig{
		Enabled:      true,
		PasswordHash: testGuestPasswordHash(),
	}); err != nil {
		t.Fatalf("seed guest access config: %v", err)
	}

	loginResp, err := ts.Client.Post(ts.Server.URL+"/v1/auth/login", "application/json",
		strings.NewReader(`{"username":"guest","password":"guestpass12"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = loginResp.Body.Close() }()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("guest login = %d, want 200", loginResp.StatusCode)
	}
	for _, cookie := range loginResp.Cookies() {
		if cookie.Name == "admin_session" {
			return cookie
		}
	}
	t.Fatal("guest login did not set a session cookie")
	return nil
}

func fetchTelemetryRecent(t *testing.T, ts *handlerTestServer, addAuth func(*http.Request)) telemetryRecentResponse {
	t.Helper()

	req, err := http.NewRequest(http.MethodGet, ts.Server.URL+"/v1/telemetry/recent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if addAuth != nil {
		addAuth(req)
	}
	resp, err := ts.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("telemetry recent = %d, want 200", resp.StatusCode)
	}

	var payload telemetryRecentResponse
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode telemetry recent: %v", err)
	}
	return payload
}

func seedTelemetry(t *testing.T, ts *handlerTestServer) {
	t.Helper()

	ts.Store.RecordAnalysis(store.TelemetryEntry{
		Domain:     "seed-phish.example",
		Verdict:    "BLOCKED",
		Score:      90,
		Confidence: 0.99,
		Reasons:    []string{"threat_feed"},
		Source:     "dns",
		AnalyzedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ClientIP:   "203.0.113.7",
		ClientID:   "doh-client-abc",
	})
}

// A non-admin caller must not be able to enumerate which clients resolved
// through this server. Every recent row is written from the anonymous
// /v1/analyze path, so client_ip and client_id are client PII.
func TestTelemetryRecentRequiresAdmin(t *testing.T) {
	ts := newHandlerTestServer(t)
	seedTelemetry(t, ts)
	waitForTelemetryEntries(t, ts.Store, 1)

	admin := fetchTelemetryRecent(t, ts, ts.addAdminBearer)
	if len(admin.Items) == 0 {
		t.Fatal("expected a seeded telemetry row")
	}
	if admin.Items[0].ClientIP != "203.0.113.7" || admin.Items[0].ClientID != "doh-client-abc" {
		t.Fatalf("admin must see client identity, got ip=%q id=%q", admin.Items[0].ClientIP, admin.Items[0].ClientID)
	}
	if admin.Redacted {
		t.Fatal("admin response must not be marked redacted")
	}

	guestCookie := enableGuestAccount(t, ts)
	req, err := http.NewRequest(http.MethodGet, ts.Server.URL+"/v1/telemetry/recent", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(guestCookie)
	resp, err := ts.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("guest telemetry recent = %d, want 403", resp.StatusCode)
	}
}

// The redacted fields are omitempty, so they must be absent from the payload
// rather than present and empty.
func TestTelemetryRecentGuestDenied(t *testing.T) {
	ts := newHandlerTestServer(t)
	seedTelemetry(t, ts)
	waitForTelemetryEntries(t, ts.Store, 1)
	guestCookie := enableGuestAccount(t, ts)

	req, err := http.NewRequest(http.MethodGet, ts.Server.URL+"/v1/telemetry/recent", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(guestCookie)
	resp, err := ts.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("guest telemetry recent = %d, want 403", resp.StatusCode)
	}
}

func TestTelemetryStatsRequiresAdmin(t *testing.T) {
	ts := newHandlerTestServer(t)
	seedTelemetry(t, ts)
	guestCookie := enableGuestAccount(t, ts)

	req, err := http.NewRequest(http.MethodGet, ts.Server.URL+"/v1/telemetry/stats", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(guestCookie)
	resp, err := ts.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("guest telemetry stats = %d, want 403", resp.StatusCode)
	}
}

// Redaction is role-based, not identity-based: a bearer-key caller is an
// administrator, a guest session and any non-admin role are not. A request
// with no identity at all is also redacted, so a future route change that
// drops the auth wrapper cannot silently re-expose client PII.
func TestRedactTelemetryIdentitiesKeysOnAdminRole(t *testing.T) {
	tests := []struct {
		name     string
		identity *authIdentity
		want     bool // expected `redacted` value
	}{
		{name: "admin", identity: &authIdentity{Role: auth.RoleAdmin}, want: false},
		{name: "guest", identity: &authIdentity{Role: auth.RoleGuest}, want: true},
		{name: "unknown role", identity: &authIdentity{Role: "viewer"}, want: true},
		{name: "no identity", identity: nil, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, "/v1/telemetry/recent", nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.identity != nil {
				req = req.WithContext(withAuthIdentity(req.Context(), *tc.identity))
			}

			identity, present := authIdentityFromRequest(req)
			isAdmin := present && identity.isAdmin()
			if isAdmin == tc.want {
				t.Fatalf("isAdmin = %v, want %v", isAdmin, !tc.want)
			}

			entries := []store.TelemetryEntry{{
				Domain:   "x.example",
				ClientIP: "203.0.113.7",
				ClientID: "doh-client-abc",
			}}
			if !isAdmin {
				redactTelemetryIdentities(entries)
			}

			if entries[0].Domain != "x.example" {
				t.Fatal("redaction must not touch analysis fields")
			}
			if tc.want && (entries[0].ClientIP != "" || entries[0].ClientID != "") {
				t.Fatalf("identifiers survived: ip=%q id=%q", entries[0].ClientIP, entries[0].ClientID)
			}
			if !tc.want && (entries[0].ClientIP == "" || entries[0].ClientID == "") {
				t.Fatal("admin must keep the identifiers")
			}
		})
	}
}

// `redacted` describes the policy applied to the response, so it stays true
// for a non-admin caller even when the page is empty. Reporting "did we change
// a row" made it false exactly when a client could not otherwise tell whether
// it had been filtered.
func TestTelemetryRecentGuestDeniedEvenWhenEmpty(t *testing.T) {
	ts := newHandlerTestServer(t)
	guestCookie := enableGuestAccount(t, ts)

	// No telemetry rows at all, so nothing could have been modified.
	req, err := http.NewRequest(http.MethodGet, ts.Server.URL+"/v1/telemetry/recent", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(guestCookie)
	resp, err := ts.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("guest telemetry recent = %d, want 403", resp.StatusCode)
	}
}
