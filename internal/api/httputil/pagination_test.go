package httputil

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParsePagination(t *testing.T) {
	// No parameters: legacy unpaginated response.
	r := httptest.NewRequest(http.MethodGet, "/v1/overrides", nil)
	page, err := ParsePagination(r, 50, 100)
	if err != nil {
		t.Fatalf("ParsePagination() error = %v", err)
	}
	if page.Paginated {
		t.Fatal("request without parameters must not be paginated")
	}

	r = httptest.NewRequest(http.MethodGet, "/v1/overrides?limit=12&offset=24", nil)
	page, err = ParsePagination(r, 50, 100)
	if err != nil {
		t.Fatalf("ParsePagination() error = %v", err)
	}
	if !page.Paginated || page.Limit != 12 || page.Offset != 24 {
		t.Fatalf("page = %+v, want limit 12 offset 24 paginated", page)
	}

	// Only offset: default limit applies.
	r = httptest.NewRequest(http.MethodGet, "/v1/overrides?offset=5", nil)
	page, err = ParsePagination(r, 50, 100)
	if err != nil || page.Limit != 50 || page.Offset != 5 {
		t.Fatalf("page = %+v err = %v, want default limit 50", page, err)
	}

	// Oversized limit is capped, not rejected.
	r = httptest.NewRequest(http.MethodGet, "/v1/overrides?limit=100000", nil)
	page, err = ParsePagination(r, 50, 100)
	if err != nil || page.Limit != 100 {
		t.Fatalf("page = %+v err = %v, want capped limit 100", page, err)
	}

	for _, target := range []string{
		"/v1/overrides?limit=0",
		"/v1/overrides?limit=-3",
		"/v1/overrides?limit=abc",
		"/v1/overrides?offset=-1",
		"/v1/overrides?offset=1.5",
	} {
		r = httptest.NewRequest(http.MethodGet, target, nil)
		if _, err := ParsePagination(r, 50, 100); err == nil {
			t.Fatalf("%s: expected error, got nil", target)
		}
	}
}

func TestPageSlice(t *testing.T) {
	items := []int{1, 2, 3, 4, 5}
	if got := PageSlice(items, 2, 3); len(got) != 2 || got[0] != 4 {
		t.Fatalf("PageSlice middle = %v, want [4 5]", got)
	}
	if got := PageSlice(items, 2, 5); len(got) != 0 {
		t.Fatalf("PageSlice past end = %v, want empty", got)
	}
	if got := PageSlice(items, 10, 0); len(got) != 5 {
		t.Fatalf("PageSlice whole = %v, want all items", got)
	}
}
