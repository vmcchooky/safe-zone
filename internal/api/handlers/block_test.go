package handlers

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestBlockPageHandlerClipsOversizedQueryValues(t *testing.T) {
	ts := newHandlerTestServer(t)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/block?domain="+strings.Repeat("a", 400)+"&path=/"+strings.Repeat("b", 3000), nil)
	ts.Handler.BlockPageHandler(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recorder.Code)
	}
	body := recorder.Body.String()
	if strings.Contains(body, strings.Repeat("a", 254)) {
		t.Fatal("oversized block-page domain was not clipped")
	}
	if strings.Contains(body, strings.Repeat("b", 2049)) {
		t.Fatal("oversized block-page path was not clipped")
	}
}

func TestBlockPageHandlerRendersBlockedContext(t *testing.T) {
	ts := newHandlerTestServer(t)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/block?category=phishing&reason=Matched+Safe+Zone+policy", nil)
	request.Header.Set("X-Blocked-Domain", "login.example.com")
	request.Header.Set("X-Original-Path", "/signin")

	ts.Handler.BlockPageHandler(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recorder.Code)
	}

	body := recorder.Body.String()
	for _, fragment := range []string{"login.example.com", "/signin", "Trang web đã bị chặn", "Gửi yêu cầu xem xét"} {
		if !strings.Contains(body, fragment) {
			t.Fatalf("expected block page to contain %q, got: %s", fragment, body)
		}
	}
}

// Narrow viewports used to break "lừa đảo" between the two words, stranding a
// lone "đảo" on the next line. The pair now carries a nowrap wrapper so it wraps
// as a unit. This pins both halves: the wrapper is present, and the phrase
// still renders as contiguous text for screen readers and copy/paste.
func TestBlockPageKeepsFraudPhraseTogether(t *testing.T) {
	ts := newHandlerTestServer(t)

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/block", nil)
	request.Header.Set("X-Blocked-Domain", "login.example.com")

	ts.Handler.BlockPageHandler(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recorder.Code)
	}

	body := recorder.Body.String()
	if !strings.Contains(body, `<span class="keep-together">lừa đảo</span>`) {
		t.Fatalf("expected the fraud phrase wrapped in keep-together, got: %s", body)
	}
	// The words must stay adjacent inside the wrapper: a tag or comment
	// between them would make the pair break again in some layouts.
	if strings.Contains(body, "lừa</span> đảo") {
		t.Fatal("the two words must not be split across the wrapper boundary")
	}
}

func TestBlockReportHandlerStoresFalsePositiveReport(t *testing.T) {
	ts := newHandlerTestServer(t)

	form := url.Values{
		"domain":         {"maybe-blocked.example"},
		"requested_path": {"/login"},
		"contact":        {"ops@example.com"},
		"note":           {"Business login page. Please review."},
	}

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/block/report", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	ts.Handler.BlockReportHandler(recorder, request)

	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect, got %d", recorder.Code)
	}
	if location := recorder.Header().Get("Location"); !strings.Contains(location, "/block?reported=1") {
		t.Fatalf("expected redirect back to block page, got %q", location)
	}

	events, err := ts.Store.QueryAgentEvents(context.Background(), time.Now().Add(-1*time.Hour), []string{"false_positive_report"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 stored report event, got %d", len(events))
	}
	if events[0].Domain != "maybe-blocked.example" {
		t.Fatalf("expected stored report domain, got %q", events[0].Domain)
	}
	if !strings.Contains(events[0].Details, "Business login page") {
		t.Fatalf("expected report note in details, got %q", events[0].Details)
	}
	if !strings.Contains(events[0].Details, `"report_id":1`) {
		t.Fatalf("expected report ID correlation in audit details, got %q", events[0].Details)
	}

	req, err := http.NewRequest(http.MethodGet, ts.Server.URL+"/v1/reports?status=pending", nil)
	if err != nil {
		t.Fatal(err)
	}
	ts.addAdminBearer(req)

	resp, err := ts.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected reports endpoint 200, got %d: %s", resp.StatusCode, body)
	}
}

func TestBlockReportHandlerRejectsInvalidDomain(t *testing.T) {
	ts := newHandlerTestServer(t)
	form := url.Values{"domain": {"not a domain"}, "note": {"invalid submission"}}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/block/report", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	ts.Handler.BlockReportHandler(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("expected invalid domain to return 400, got %d", recorder.Code)
	}
	reports, err := ts.Store.ListBlockReports(context.Background(), "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 0 {
		t.Fatalf("invalid domain must not enter review queue, got %+v", reports)
	}
}
