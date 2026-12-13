package httputil

import (
	"fmt"
	"net/http"
	"strconv"
)

// Pagination is an opt-in limit/offset window. Requests that send neither
// parameter keep the legacy unpaginated response, so existing API clients
// (tools, scripts) are unaffected; only callers that ask for a window get
// one, together with the total count.
type Pagination struct {
	Limit     int
	Offset    int
	Paginated bool
}

// ParsePagination reads limit/offset from the query. defaultLimit applies
// when only offset is sent; limit is capped at maxLimit.
func ParsePagination(r *http.Request, defaultLimit, maxLimit int) (Pagination, error) {
	q := r.URL.Query()
	rawLimit, hasLimit := q["limit"]
	rawOffset, hasOffset := q["offset"]
	if !hasLimit && !hasOffset {
		return Pagination{}, nil
	}

	limit := defaultLimit
	if hasLimit {
		n, err := strconv.Atoi(rawLimit[0])
		if err != nil || n <= 0 {
			return Pagination{}, fmt.Errorf("limit must be a positive integer")
		}
		limit = n
	}
	if maxLimit > 0 && limit > maxLimit {
		limit = maxLimit
	}

	offset := 0
	if hasOffset {
		n, err := strconv.Atoi(rawOffset[0])
		if err != nil || n < 0 {
			return Pagination{}, fmt.Errorf("offset must be a non-negative integer")
		}
		offset = n
	}

	return Pagination{Limit: limit, Offset: offset, Paginated: true}, nil
}

// PageSlice returns the [offset, offset+limit) window of a full slice for
// handlers backed by an in-memory list.
func PageSlice[T any](items []T, limit, offset int) []T {
	if offset >= len(items) {
		return []T{}
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end]
}
