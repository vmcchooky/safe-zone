package httputil

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"

	"safe-zone/internal/logjson"
)

// encodeFailureBody is served when a payload cannot be marshalled. It is a
// valid JSON document on purpose: a client that only knows how to parse JSON
// must not fall back to guessing at a truncated body.
const encodeFailureBody = `{"error":"failed to encode response"}`

// WriteJSON marshals payload and writes it with the given status.
//
// The body is encoded into a buffer before the status line is written.
// Streaming the encoder straight to the ResponseWriter put the header on the
// wire first, so a payload that fails to marshal was discovered too late: the
// client had already received HTTP 200 followed by a truncated body and had
// no way to tell the response was incomplete. A non-finite float anywhere in
// a payload triggers this — json cannot represent NaN or +Inf — and one such
// value was reachable through the URL-ML drift PSI on /v1/status.
//
// Large streaming responses (the log export) deliberately do not come through
// here; they write text/plain directly.
func WriteJSON(w http.ResponseWriter, statusCode int, payload any) {
	body, ok := marshalPayload(w, statusCode, payload)
	if !ok {
		return
	}
	writeBody(w, statusCode, body)
}

// WriteJSONConditional is WriteJSON for pollable GET endpoints: it stamps
// a strong ETag and answers If-None-Match revalidations with 304.
func WriteJSONConditional(w http.ResponseWriter, r *http.Request, statusCode int, payload any) {
	body, ok := marshalPayload(w, statusCode, payload)
	if !ok {
		return
	}
	sum := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "private, no-cache")
	if ifNoneMatch(r, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	writeBody(w, statusCode, body)
}

func ifNoneMatch(r *http.Request, etag string) bool {
	if r == nil {
		return false
	}
	for _, candidate := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		candidate = strings.TrimSpace(candidate)
		candidate = strings.TrimPrefix(candidate, "W/")
		if candidate == "*" || candidate == etag {
			return true
		}
	}
	return false
}

func marshalPayload(w http.ResponseWriter, statusCode int, payload any) ([]byte, bool) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(payload); err != nil {
		logjson.Error("encode response failed", map[string]any{
			"error":         err.Error(),
			"intended_code": statusCode,
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(encodeFailureBody))
		return nil, false
	}
	return buf.Bytes(), true
}

func writeBody(w http.ResponseWriter, statusCode int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	if _, err := w.Write(body); err != nil {
		logjson.Error("write response failed", map[string]any{
			"error": err.Error(),
		})
	}
}

func WriteError(w http.ResponseWriter, statusCode int, message string) {
	WriteJSON(w, statusCode, map[string]string{"error": message})
}
