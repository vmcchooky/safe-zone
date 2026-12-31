package handlers

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"safe-zone/internal/analysis"
	"safe-zone/internal/api/httputil"
	"safe-zone/internal/api/views"
	"safe-zone/internal/config"
	"safe-zone/internal/correlation"
	"safe-zone/internal/logjson"
	"safe-zone/internal/serve"
)

type blockPageData struct {
	Domain          string
	RequestedPath   string
	Category        string
	Reason          string
	SupportEmail    string
	ReportReceived  bool
	RequestID       string
	HTTPSLimitation bool
}

// Free-text bounds for user-submitted block reports. The 16KiB body cap
// alone still admits kilobytes of junk per row into a table that only
// shrinks through operator review and retention pruning.
const (
	maxReportContactLength = 256
	maxReportNoteLength    = 2000
	maxReportPathLength    = 2048
	maxBlockDomainLength   = 253
	maxBlockPathLength     = 2048
	maxBlockTextLength     = 256
)

func (h *Handler) BlockPageHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httputil.WriteError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	data := blockPageData{
		Domain:          blockedDomainFromRequest(r),
		RequestedPath:   blockedPathFromRequest(r),
		Category:        clipBlockText(firstNonEmpty(r.URL.Query().Get("category"), "policy block"), maxBlockTextLength),
		Reason:          clipBlockText(firstNonEmpty(r.URL.Query().Get("reason"), "This request was redirected because the requested domain matched a Safe Zone block policy."), maxBlockTextLength),
		SupportEmail:    strings.TrimSpace(config.String("SAFE_ZONE_BLOCK_PAGE_SUPPORT_EMAIL", "")),
		ReportReceived:  r.URL.Query().Get("reported") == "1",
		RequestID:       serve.RequestID(r.Context()),
		HTTPSLimitation: true,
	}
	if data.Domain == "" {
		data.Domain = "the requested domain"
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := views.ExecuteBlockPage(w, data); err != nil {
		logjson.Error("block page render failed", correlation.Fields(r.Context(), map[string]any{
			"service": "core-api",
			"error":   err.Error(),
		}))
	}
}

func (h *Handler) BlockReportHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httputil.WriteError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	defer func() { _ = r.Body.Close() }()
	if err := r.ParseForm(); err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid form body")
		return
	}

	domain := firstNonEmpty(
		strings.TrimSpace(r.Form.Get("domain")),
		blockedDomainFromRequest(r),
	)
	normalizedDomain, err := analysis.NormalizeDomain(domain)
	if err != nil {
		httputil.WriteError(w, http.StatusBadRequest, "invalid report domain")
		return
	}
	domain = normalizedDomain
	requestedPath := firstNonEmpty(strings.TrimSpace(r.Form.Get("requested_path")), blockedPathFromRequest(r))
	contact := strings.TrimSpace(r.Form.Get("contact"))
	note := strings.TrimSpace(r.Form.Get("note"))
	// Bound free-text fields: the body cap alone still admits kilobytes
	// of junk per row into an unbounded, unpruned-unless-reviewed table.
	if len(contact) > maxReportContactLength {
		httputil.WriteError(w, http.StatusBadRequest, "contact is too long")
		return
	}
	if len(note) > maxReportNoteLength {
		httputil.WriteError(w, http.StatusBadRequest, "note is too long")
		return
	}
	if len(requestedPath) > maxReportPathLength {
		httputil.WriteError(w, http.StatusBadRequest, "requested path is too long")
		return
	}
	reportDetails := map[string]any{
		"domain":         domain,
		"requested_path": requestedPath,
		"contact":        contact,
		"note":           note,
		"user_agent":     r.UserAgent(),
		"request_id":     serve.RequestID(r.Context()),
		"reported_at":    time.Now().UTC().Format(time.RFC3339Nano),
	}

	// The report has to be stored before the redirect claims it was. This
	// endpoint is unauthenticated and only rate limited, so it is the most
	// likely place to hit an unavailable store — and silently redirecting with
	// "reported=1" told the user their report was filed when it was dropped.
	db := h.Risk.StoreDB()
	if db == nil || !db.Enabled() {
		httputil.WriteError(w, http.StatusServiceUnavailable, "reporting is temporarily unavailable; the block itself is unaffected")
		return
	}
	if _, err := db.CreateBlockReportWithAudit(r.Context(), domain, contact, note, reportDetails); err != nil {
		httputil.WriteStoreError(w, r, err, "failed to record report")
		return
	}

	redirectTarget := "/block?reported=1"
	if domain != "" {
		redirectTarget += "&domain=" + url.QueryEscape(domain)
	}
	if requestedPath != "" {
		redirectTarget += "&path=" + url.QueryEscape(requestedPath)
	}
	http.Redirect(w, r, redirectTarget, http.StatusSeeOther)
}

func blockedDomainFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if value := normalizeBlockPageDomain(r.URL.Query().Get("domain")); value != "" {
		return value
	}
	if value := normalizeBlockPageDomain(r.Header.Get("X-Blocked-Domain")); value != "" {
		return value
	}
	return normalizeBlockPageDomain(r.Host)
}

func blockedPathFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if value := strings.TrimSpace(r.URL.Query().Get("path")); value != "" {
		return clipBlockText(value, maxBlockPathLength)
	}
	if value := strings.TrimSpace(r.Header.Get("X-Original-Path")); value != "" {
		return clipBlockText(value, maxBlockPathLength)
	}
	if r.URL.Path != "" && r.URL.Path != "/block" && r.URL.Path != "/block/report" {
		return clipBlockText(r.URL.Path, maxBlockPathLength)
	}
	return "/"
}

func normalizeBlockPageDomain(value string) string {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		value = host
	}
	value = strings.Trim(value, "[]")
	value = strings.TrimSuffix(value, ".")
	return clipBlockText(value, maxBlockDomainLength)
}

func clipBlockText(value string, limit int) string {
	if limit <= 0 || len(value) <= limit {
		return value
	}
	return value[:limit]
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			return value
		}
	}
	return ""
}
