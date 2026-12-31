package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"safe-zone/internal/auth"
	"safe-zone/internal/config"
	"safe-zone/internal/observability"
	"safe-zone/internal/risk"
	"safe-zone/internal/store"
)

func newGuestAuthTestServer(t *testing.T) (*Handler, *store.DB, *httptest.Server) {
	t.Helper()

	tempDir := t.TempDir()
	t.Setenv("SAFE_ZONE_ADBLOCK_ENABLED", "false")

	dbPath := filepath.Join(tempDir, "guest-auth.db")
	storeDB, err := store.New(dbPath, 30)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	if err := storeDB.SetSystemConfig(context.Background(), "adblock_enabled", "false"); err != nil {
		t.Fatalf("disable background adblock sync: %v", err)
	}

	service := risk.NewService(risk.Options{
		AnalysisConfig:  config.DefaultAnalysisConfig(),
		RedisTimeout:    10 * time.Millisecond,
		Store:           storeDB,
		AdblockFileRoot: tempDir,
	})
	t.Cleanup(func() {
		_ = service.Close()
	})

	handler := New(service, observability.NewRegistry(), Config{
		DeploymentTier:    "test",
		SessionSecret:     []byte("0123456789abcdef0123456789abcdef"),
		AdminPasswordHash: testAdminPasswordHash(),
		AdminAPIKey:       "adminkey123456789012345678",
		PublicHost:        "",
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/auth/login", handler.AuthLoginHandler)
	mux.HandleFunc("/v1/auth/logout", handler.AuthLogoutHandler)
	mux.HandleFunc("/v1/auth/session", handler.RequireAuthFunc(handler.AuthSessionHandler))
	mux.HandleFunc("/v1/settings/guest-access", handler.RequireAdminFunc(handler.GuestAccessHandler))
	mux.HandleFunc("/v1/settings/bundle", handler.RequireAdminFunc(handler.SettingsBundleHandler))
	mux.HandleFunc("/v1/overrides", handler.RequireAdminFunc(handler.OverridesHandler))
	mux.HandleFunc("/v1/settings", handler.RequireAdminFunc(handler.SettingsHandler))
	mux.HandleFunc("/v1/status", handler.RequireAdminFunc(handler.StatusHandler))
	mux.HandleFunc("/v1/analyze", handler.AttachAuthIdentityFunc(handler.AnalyzeHandler))
	mux.HandleFunc("/v1/analyze/raw", handler.RequireAdminFunc(handler.RawDataHandler))
	mux.HandleFunc("/v1/osint/evidence", handler.RequireAdminFunc(handler.OsintEvidenceHandler))
	mux.HandleFunc("/v1/url-ml/feedback", handler.RequireAdminFunc(handler.URLMLFeedbackHandler))
	mux.HandleFunc("/v1/telemetry/stats", handler.RequireAdminFunc(handler.TelemetryStatsHandler))
	mux.HandleFunc("/v1/agent/status", handler.RequireAdminFunc(handler.AgentStatusHandler(nil)))
	mux.HandleFunc("/v1/telemetry/recent", handler.RequireAdminFunc(handler.TelemetryRecentHandler))
	mux.HandleFunc("/v1/groups", handler.RequireAdminFunc(handler.GroupsHandler))

	testServer := httptest.NewServer(mux)
	t.Cleanup(testServer.Close)

	return handler, storeDB, testServer
}

func TestGuestAccessLifecycleAndPermissions(t *testing.T) {
	handler, storeDB, testServer := newGuestAuthTestServer(t)
	client := testServer.Client()

	createReq, err := http.NewRequest(http.MethodPost, testServer.URL+"/v1/settings/guest-access", strings.NewReader(`{"enabled":true,"password":"guestpass12"}`))
	if err != nil {
		t.Fatal(err)
	}
	createReq.Header.Set("Authorization", "Bearer "+handler.Config.AdminAPIKey)
	createReq.Header.Set("Content-Type", "application/json")

	createResp, err := client.Do(createReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = createResp.Body.Close() }()
	if createResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(createResp.Body)
		t.Fatalf("expected guest create 200, got %d: %s", createResp.StatusCode, body)
	}

	rawGuestConfig, err := storeDB.GetSystemConfig(context.Background(), guestAccessConfigKey)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawGuestConfig, "guestpass12") {
		t.Fatal("guest password must not be stored in plaintext")
	}

	loginResp, err := client.Post(testServer.URL+"/v1/auth/login", "application/json", strings.NewReader(`{"username":"guest","password":"guestpass12"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = loginResp.Body.Close() }()
	if loginResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(loginResp.Body)
		t.Fatalf("expected guest login 200, got %d: %s", loginResp.StatusCode, body)
	}

	var sessionCookie *http.Cookie
	for _, cookie := range loginResp.Cookies() {
		if cookie.Name == "admin_session" {
			sessionCookie = cookie
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected session cookie from guest login")
	}

	claims, err := auth.VerifySessionClaims(sessionCookie.Value, handler.Config.SessionSecret)
	if err != nil {
		t.Fatalf("verify guest session: %v", err)
	}
	if claims.Role != auth.RoleGuest {
		t.Fatalf("expected guest role in session claims, got %q", claims.Role)
	}

	// The guest cookie must reach an authenticated endpoint (the legacy
	// dashboard handler was removed; /v1/auth/session carries the check).
	sessionReq, err := http.NewRequest(http.MethodGet, testServer.URL+"/v1/auth/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	sessionReq.AddCookie(sessionCookie)
	sessionResp, err := client.Do(sessionReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sessionResp.Body.Close() }()
	if sessionResp.StatusCode != http.StatusOK {
		t.Fatalf("expected session endpoint 200 for guest, got %d", sessionResp.StatusCode)
	}

	var sessionInfo authSessionResponse
	if err := json.NewDecoder(sessionResp.Body).Decode(&sessionInfo); err != nil {
		t.Fatal(err)
	}
	if sessionInfo.Role != auth.RoleGuest || !sessionInfo.ReadOnly || sessionInfo.CanMutate || sessionInfo.CanViewSettings {
		t.Fatalf("unexpected guest session info: %+v", sessionInfo)
	}
	if sessionInfo.GuestMessage != guestReadOnlyMessage {
		t.Fatalf("expected guest banner message, got %q", sessionInfo.GuestMessage)
	}

	listReq, err := http.NewRequest(http.MethodGet, testServer.URL+"/v1/overrides", nil)
	if err != nil {
		t.Fatal(err)
	}
	listReq.AddCookie(sessionCookie)
	listResp, err := client.Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listResp.Body.Close() }()
	if listResp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(listResp.Body)
		t.Fatalf("expected guest overrides access 403, got %d: %s", listResp.StatusCode, body)
	}

	analyzeReq, err := http.NewRequest(http.MethodGet, testServer.URL+"/v1/analyze?domain=example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	analyzeReq.AddCookie(sessionCookie)
	analyzeResp, err := client.Do(analyzeReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = analyzeResp.Body.Close() }()
	if analyzeResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(analyzeResp.Body)
		t.Fatalf("expected guest analyze 200, got %d: %s", analyzeResp.StatusCode, body)
	}

	for _, path := range []string{"/v1/telemetry/recent", "/v1/telemetry/stats", "/v1/groups", "/v1/status", "/v1/analyze/raw?domain=example.com", "/v1/osint/evidence?domain=example.com", "/v1/agent/status"} {
		req, err := http.NewRequest(http.MethodGet, testServer.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(sessionCookie)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected guest %s 403, got %d: %s", path, resp.StatusCode, body)
		}
	}

	mutateReq, err := http.NewRequest(http.MethodPost, testServer.URL+"/v1/overrides", strings.NewReader(`{"domain":"guest-block.test","action":"block"}`))
	if err != nil {
		t.Fatal(err)
	}
	mutateReq.Header.Set("Content-Type", "application/json")
	mutateReq.Header.Set("Origin", testServer.URL)
	mutateReq.AddCookie(sessionCookie)
	mutateResp, err := client.Do(mutateReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mutateResp.Body.Close() }()
	if mutateResp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(mutateResp.Body)
		t.Fatalf("expected guest mutation to be blocked with 403, got %d: %s", mutateResp.StatusCode, body)
	}
	body, _ := io.ReadAll(mutateResp.Body)
	if !strings.Contains(string(body), guestReadOnlyMessage) {
		t.Fatalf("expected guest read-only error message, got %s", body)
	}

	settingsReq, err := http.NewRequest(http.MethodGet, testServer.URL+"/v1/settings", nil)
	if err != nil {
		t.Fatal(err)
	}
	settingsReq.AddCookie(sessionCookie)
	settingsResp, err := client.Do(settingsReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = settingsResp.Body.Close() }()
	if settingsResp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(settingsResp.Body)
		t.Fatalf("expected guest settings access 403, got %d: %s", settingsResp.StatusCode, body)
	}

	disableReq, err := http.NewRequest(http.MethodPut, testServer.URL+"/v1/settings/guest-access", strings.NewReader(`{"enabled":false}`))
	if err != nil {
		t.Fatal(err)
	}
	disableReq.Header.Set("Authorization", "Bearer "+handler.Config.AdminAPIKey)
	disableReq.Header.Set("Content-Type", "application/json")
	disableResp, err := client.Do(disableReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = disableResp.Body.Close() }()
	if disableResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(disableResp.Body)
		t.Fatalf("expected guest disable 200, got %d: %s", disableResp.StatusCode, body)
	}

	sessionAfterDisableReq, err := http.NewRequest(http.MethodGet, testServer.URL+"/v1/auth/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	sessionAfterDisableReq.AddCookie(sessionCookie)
	sessionAfterDisableResp, err := client.Do(sessionAfterDisableReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sessionAfterDisableResp.Body.Close() }()
	if sessionAfterDisableResp.StatusCode != http.StatusUnauthorized {
		body, _ := io.ReadAll(sessionAfterDisableResp.Body)
		t.Fatalf("expected disabled guest session to be rejected with 401, got %d: %s", sessionAfterDisableResp.StatusCode, body)
	}

	loginDisabledResp, err := client.Post(testServer.URL+"/v1/auth/login", "application/json", strings.NewReader(`{"username":"guest","password":"guestpass12"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = loginDisabledResp.Body.Close() }()
	if loginDisabledResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected disabled guest login to fail with 401, got %d", loginDisabledResp.StatusCode)
	}

	deleteReq, err := http.NewRequest(http.MethodDelete, testServer.URL+"/v1/settings/guest-access", nil)
	if err != nil {
		t.Fatal(err)
	}
	deleteReq.Header.Set("Authorization", "Bearer "+handler.Config.AdminAPIKey)
	deleteResp, err := client.Do(deleteReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = deleteResp.Body.Close() }()
	if deleteResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(deleteResp.Body)
		t.Fatalf("expected guest delete 200, got %d: %s", deleteResp.StatusCode, body)
	}

	statusReq, err := http.NewRequest(http.MethodGet, testServer.URL+"/v1/settings/guest-access", nil)
	if err != nil {
		t.Fatal(err)
	}
	statusReq.Header.Set("Authorization", "Bearer "+handler.Config.AdminAPIKey)
	statusResp, err := client.Do(statusReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = statusResp.Body.Close() }()
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("expected guest status 200, got %d", statusResp.StatusCode)
	}

	var guestStatus guestAccessStatusResponse
	if err := json.NewDecoder(statusResp.Body).Decode(&guestStatus); err != nil {
		t.Fatal(err)
	}
	if guestStatus.Exists || guestStatus.Enabled {
		t.Fatalf("expected guest account to be deleted, got %+v", guestStatus)
	}
}

func TestGuestPasswordRotationRevokesOutstandingCookies(t *testing.T) {
	handler, _, testServer := newGuestAuthTestServer(t)
	client := testServer.Client()

	createReq, err := http.NewRequest(http.MethodPost, testServer.URL+"/v1/settings/guest-access", strings.NewReader(`{"enabled":true,"password":"guestpass12"}`))
	if err != nil {
		t.Fatal(err)
	}
	createReq.Header.Set("Authorization", "Bearer "+handler.Config.AdminAPIKey)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := client.Do(createReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusOK {
		t.Fatalf("expected guest create 200, got %d", createResp.StatusCode)
	}

	loginResp, err := client.Post(testServer.URL+"/v1/auth/login", "application/json", strings.NewReader(`{"username":"guest","password":"guestpass12"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = loginResp.Body.Close() }()
	var sessionCookie *http.Cookie
	for _, cookie := range loginResp.Cookies() {
		if cookie.Name == "admin_session" {
			sessionCookie = cookie
			break
		}
	}
	if sessionCookie == nil {
		t.Fatal("expected session cookie from guest login")
	}

	rotateReq, err := http.NewRequest(http.MethodPut, testServer.URL+"/v1/settings/guest-access", strings.NewReader(`{"password":"guestpass99"}`))
	if err != nil {
		t.Fatal(err)
	}
	rotateReq.Header.Set("Authorization", "Bearer "+handler.Config.AdminAPIKey)
	rotateReq.Header.Set("Content-Type", "application/json")
	rotateResp, err := client.Do(rotateReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rotateResp.Body.Close() }()
	if rotateResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(rotateResp.Body)
		t.Fatalf("expected guest password rotation 200, got %d: %s", rotateResp.StatusCode, body)
	}

	staleReq, err := http.NewRequest(http.MethodGet, testServer.URL+"/v1/auth/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	staleReq.AddCookie(sessionCookie)
	staleResp, err := client.Do(staleReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = staleResp.Body.Close() }()
	if staleResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected rotated guest cookie to be rejected, got %d", staleResp.StatusCode)
	}
}

func TestSettingsBundleHandler(t *testing.T) {
	handler, storeDB, testServer := newGuestAuthTestServer(t)
	client := testServer.Client()

	if err := storeDB.SetSystemConfig(context.Background(), "gemini_api_key", "abcd-secret-key"); err != nil {
		t.Fatal(err)
	}
	if err := storeDB.SetSystemConfig(context.Background(), "agent_webhook_url", "https://hooks.example.test/endpoint"); err != nil {
		t.Fatal(err)
	}

	createReq, err := http.NewRequest(http.MethodPost, testServer.URL+"/v1/settings/guest-access", strings.NewReader(`{"enabled":true,"password":"guestpass12"}`))
	if err != nil {
		t.Fatal(err)
	}
	createReq.Header.Set("Authorization", "Bearer "+handler.Config.AdminAPIKey)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := client.Do(createReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = createResp.Body.Close() }()
	if createResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(createResp.Body)
		t.Fatalf("expected guest create 200, got %d: %s", createResp.StatusCode, body)
	}

	bundleReq, err := http.NewRequest(http.MethodGet, testServer.URL+"/v1/settings/bundle", nil)
	if err != nil {
		t.Fatal(err)
	}
	bundleReq.Header.Set("Authorization", "Bearer "+handler.Config.AdminAPIKey)
	bundleResp, err := client.Do(bundleReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bundleResp.Body.Close() }()
	if bundleResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(bundleResp.Body)
		t.Fatalf("expected settings bundle 200, got %d: %s", bundleResp.StatusCode, body)
	}

	var bundle settingsBundleResponse
	if err := json.NewDecoder(bundleResp.Body).Decode(&bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.Settings.GeminiAPIKey != "abcd***********" {
		t.Fatalf("expected masked gemini api key, got %q", bundle.Settings.GeminiAPIKey)
	}
	if bundle.Settings.AgentWebhookURL == "" || !strings.HasPrefix(bundle.Settings.AgentWebhookURL, "http") {
		t.Fatalf("expected masked webhook url to retain prefix, got %q", bundle.Settings.AgentWebhookURL)
	}
	if !bundle.GuestAccess.Exists || !bundle.GuestAccess.Enabled {
		t.Fatalf("expected enabled guest access in bundle, got %+v", bundle.GuestAccess)
	}
	if bundle.AnalysisConfig.LongDomainLength == 0 {
		t.Fatalf("expected analysis config in bundle, got %+v", bundle.AnalysisConfig)
	}
}
