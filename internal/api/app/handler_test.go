package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestNewHandlerServesPrecompressedVariants(t *testing.T) {
	handler := NewHandler(fstest.MapFS{
		"index.html":          &fstest.MapFile{Data: []byte("<html>spa</html>")},
		"assets/index.js":     &fstest.MapFile{Data: []byte("console.log('app')")},
		"assets/index.js.br":  &fstest.MapFile{Data: []byte("brotli-bytes")},
		"assets/index.js.gz":  &fstest.MapFile{Data: []byte("gzip-bytes")},
		"assets/index.css":    &fstest.MapFile{Data: []byte("body{}")},
		"assets/index.css.gz": &fstest.MapFile{Data: []byte("gzip-css")},
	})

	cases := []struct {
		name           string
		path           string
		acceptEncoding string
		wantBody       string
		wantEncoding   string
	}{
		{name: "brotli preferred", path: "/app/assets/index.js", acceptEncoding: "gzip, br", wantBody: "brotli-bytes", wantEncoding: "br"},
		{name: "gzip fallback", path: "/app/assets/index.js", acceptEncoding: "gzip", wantBody: "gzip-bytes", wantEncoding: "gzip"},
		{name: "css gzip from sibling", path: "/app/assets/index.css", acceptEncoding: "br, gzip", wantBody: "gzip-css", wantEncoding: "gzip"},
		{name: "no accept-encoding serves raw", path: "/app/assets/index.js", acceptEncoding: "", wantBody: "console.log('app')", wantEncoding: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.acceptEncoding != "" {
				req.Header.Set("Accept-Encoding", tc.acceptEncoding)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", rec.Code)
			}
			body, err := io.ReadAll(rec.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if string(body) != tc.wantBody {
				t.Fatalf("body = %q, want %q", body, tc.wantBody)
			}
			if got := rec.Header().Get("Content-Encoding"); got != tc.wantEncoding {
				t.Fatalf("Content-Encoding = %q, want %q", got, tc.wantEncoding)
			}
			if tc.wantEncoding != "" {
				if got := rec.Header().Get("Content-Type"); got == "" || got == "application/octet-stream" {
					t.Fatalf("compressed variant lost its Content-Type: %q", got)
				}
				if got := rec.Header().Get("Vary"); got != "Accept-Encoding" {
					t.Fatalf("Vary = %q, want Accept-Encoding", got)
				}
			}
		})
	}
}

func TestNewHandlerServesIndexForAppRoutes(t *testing.T) {
	handler := NewHandler(fstest.MapFS{
		"index.html":       &fstest.MapFile{Data: []byte("<html>spa</html>")},
		"assets/index.js":  &fstest.MapFile{Data: []byte("console.log('app')")},
		"assets/index.css": &fstest.MapFile{Data: []byte("body{}")},
	})

	for _, requestPath := range []string{"/app/", "/app/telemetry", "/app/settings/operators"} {
		req := httptest.NewRequest(http.MethodGet, requestPath, nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("%s: expected 200, got %d", requestPath, rec.Code)
		}

		body, err := io.ReadAll(rec.Body)
		if err != nil {
			t.Fatalf("%s: read body: %v", requestPath, err)
		}
		if string(body) != "<html>spa</html>" {
			t.Fatalf("%s: unexpected body %q", requestPath, body)
		}
	}
}

func TestNewHandlerServesStaticAssets(t *testing.T) {
	handler := NewHandler(fstest.MapFS{
		"index.html":      &fstest.MapFile{Data: []byte("<html>spa</html>")},
		"assets/index.js": &fstest.MapFile{Data: []byte("console.log('app')")},
	})

	req := httptest.NewRequest(http.MethodGet, "/app/assets/index.js", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "console.log('app')" {
		t.Fatalf("unexpected asset body %q", body)
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("unexpected asset cache policy %q", got)
	}
}

func TestNewHandlerServesFaviconAssetsWithMimeAndCacheHeaders(t *testing.T) {
	handler := NewHandler(fstest.MapFS{
		"index.html":           &fstest.MapFile{Data: []byte("<html>spa</html>")},
		"favicon.ico":          &fstest.MapFile{Data: []byte("ico")},
		"favicon-32.png":       &fstest.MapFile{Data: []byte("png")},
		"apple-touch-icon.png": &fstest.MapFile{Data: []byte("apple")},
	})

	tests := []struct {
		name        string
		contentType string
	}{
		{name: "favicon.ico", contentType: "image/x-icon"},
		{name: "favicon-32.png", contentType: "image/png"},
		{name: "apple-touch-icon.png", contentType: "image/png"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/app/"+tt.name+"?v=2", nil))

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d", rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != tt.contentType {
				t.Fatalf("unexpected content type %q, want %q", got, tt.contentType)
			}
			if got := rec.Header().Get("Cache-Control"); got != "public, max-age=86400" {
				t.Fatalf("unexpected cache policy %q", got)
			}
		})
	}
}

func TestNewHandlerReturnsNotFoundForMissingStaticAssets(t *testing.T) {
	handler := NewHandler(fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html>spa</html>")},
	})

	req := httptest.NewRequest(http.MethodGet, "/app/assets/missing.js", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
}

func TestRedirectPublicRootToApp(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/?domain=example.com", nil)
	rec := httptest.NewRecorder()

	RedirectPublicRoot(rec, req)

	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/app/?domain=example.com" {
		t.Fatalf("unexpected redirect location %q", got)
	}
}

func TestRedirectPublicRootRejectsNonGet(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	rec := httptest.NewRecorder()

	RedirectPublicRoot(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
	if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("unexpected Allow header %q", got)
	}
}

func TestRedirectRoot(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/app", nil)
	rec := httptest.NewRecorder()

	RedirectRoot(rec, req)

	if rec.Code != http.StatusTemporaryRedirect {
		t.Fatalf("expected 307, got %d", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/app/" {
		t.Fatalf("unexpected redirect location %q", got)
	}
}

func TestRedirectRootKeepsQueryWithinAppMount(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/app?next=https://attacker.example/landing", nil)
	rec := httptest.NewRecorder()

	RedirectRoot(rec, req)

	if got := rec.Header().Get("Location"); got != "/app/?next=https://attacker.example/landing" {
		t.Fatalf("unexpected redirect location %q", got)
	}
}

func TestRedirectLegacyDashboardToApp(t *testing.T) {
	for _, requestPath := range []string{
		"/dashboard",
		"/dashboard/",
		"/dashboard/legacy?tab=telemetry",
	} {
		req := httptest.NewRequest(http.MethodGet, requestPath, nil)
		rec := httptest.NewRecorder()

		RedirectLegacyDashboard(rec, req)

		if rec.Code != http.StatusTemporaryRedirect {
			t.Fatalf("%s: expected 307, got %d", requestPath, rec.Code)
		}

		want := "/app/"
		if requestPath == "/dashboard/legacy?tab=telemetry" {
			want += "?tab=telemetry"
		}
		if got := rec.Header().Get("Location"); got != want {
			t.Fatalf("%s: unexpected redirect location %q, want %q", requestPath, got, want)
		}
	}
}

func TestIndexUsesRevalidationSafeCachePolicy(t *testing.T) {
	handler := NewHandler(fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<html>spa</html>")},
	})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/app/analysis", nil))

	if got := rec.Header().Get("Cache-Control"); got != "no-cache, no-store, must-revalidate" {
		t.Fatalf("unexpected index cache policy %q", got)
	}
}

func TestLegacyBackgroundRedirectKeepsVersionQuery(t *testing.T) {
	rec := httptest.NewRecorder()
	RedirectLegacyBackground(rec, httptest.NewRequest(http.MethodGet, "/app-background.avif?v=1", nil))

	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("expected 308, got %d", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/app/app-background.avif?v=1" {
		t.Fatalf("unexpected redirect location %q", got)
	}
}

func TestRobotsDisallowsOperatorUIIndexing(t *testing.T) {
	rec := httptest.NewRecorder()
	Robots(rec, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))

	if rec.Code != http.StatusOK || rec.Body.String() != "User-agent: *\nDisallow: /\n" {
		t.Fatalf("unexpected robots response: status=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestFaviconRedirectsToBrandedIcon(t *testing.T) {
	rec := httptest.NewRecorder()
	RedirectFavicon(rec, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))

	if rec.Code != http.StatusPermanentRedirect {
		t.Fatalf("expected 308, got %d", rec.Code)
	}
	if got := rec.Header().Get("Location"); got != "/app/favicon.ico?v=2" {
		t.Fatalf("unexpected redirect location %q", got)
	}
}
