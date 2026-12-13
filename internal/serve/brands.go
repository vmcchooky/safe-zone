package serve

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"safe-zone/internal/analysis"
	"safe-zone/internal/logjson"
	"safe-zone/internal/store"
)

type BrandManager interface {
	ListBrands(ctx context.Context) ([]analysis.Brand, error)
	GetBrand(ctx context.Context, id int64) (analysis.Brand, error)
	CreateBrand(ctx context.Context, brand analysis.Brand) (analysis.Brand, error)
	UpdateBrand(ctx context.Context, id int64, brand analysis.Brand) (analysis.Brand, error)
	DeleteBrand(ctx context.Context, id int64) error
}

// writeBrandStoreError maps a brand store failure to a status and a message.
//
// The mapping is sentinel-driven rather than message-driven. Before, every
// failure was interpolated into the response body, so a disabled store answered
// "sqlite store disabled" with a 404 on GET and a 400 on POST — telling the
// client its brand did not exist when the database had never been consulted.
//
// Only ErrInvalidBrand reaches the client verbatim. It describes the request the
// caller just sent, so echoing it leaks nothing and saves a log lookup. Anything
// else is logged with the request id and answered generically.
func writeBrandStoreError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case err == nil:
		writeServeError(w, http.StatusInternalServerError, "brand operation failed")

	case errors.Is(err, store.ErrDisabled):
		logjson.Warn("brand store unavailable while serving request", map[string]any{
			"service":    "api",
			"path":       r.URL.Path,
			"method":     r.Method,
			"error":      err.Error(),
			"request_id": RequestID(r.Context()),
		})
		writeServeError(w, http.StatusServiceUnavailable, "database not available")

	case errors.Is(err, store.ErrBrandNotFound):
		writeServeError(w, http.StatusNotFound, "brand not found")

	case errors.Is(err, store.ErrInvalidBrand):
		writeServeError(w, http.StatusBadRequest, err.Error())

	default:
		logjson.Error("brand store operation failed while serving request", map[string]any{
			"service":    "api",
			"path":       r.URL.Path,
			"method":     r.Method,
			"error":      err.Error(),
			"request_id": RequestID(r.Context()),
		})
		writeServeError(w, http.StatusInternalServerError, "brand operation failed")
	}
}

func BrandHandler(manager BrandManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if manager == nil {
			writeServeError(w, http.StatusServiceUnavailable, "brand store not configured")
			return
		}

		switch r.Method {
		case http.MethodGet:
			id, ok := brandIDFromQuery(w, r, false)
			if !ok {
				return
			}
			if id > 0 {
				brand, err := manager.GetBrand(r.Context(), id)
				if err != nil {
					writeBrandStoreError(w, r, err)
					return
				}
				writeServeJSON(w, http.StatusOK, brand)
				return
			}
			// Optional window: only callers that send limit/offset get a
			// paged response; tools reading the full list stay unpaginated.
			page, proceed := brandPageFromQuery(w, r)
			if !proceed {
				return
			}
			if page != nil {
				brands, total, err := listBrandsWindow(r, manager, page)
				if err != nil {
					writeBrandStoreError(w, r, err)
					return
				}
				if brands == nil {
					brands = []analysis.Brand{}
				}
				writeServeJSON(w, http.StatusOK, map[string]any{
					"items": brands, "total": total, "limit": page.limit, "offset": page.offset,
				})
				return
			}
			brands, err := manager.ListBrands(r.Context())
			if err != nil {
				writeBrandStoreError(w, r, err)
				return
			}
			if brands == nil {
				brands = []analysis.Brand{}
			}
			writeServeJSON(w, http.StatusOK, map[string]any{"items": brands})

		case http.MethodPost:
			brand, ok := decodeBrandRequest(w, r)
			if !ok {
				return
			}
			created, err := manager.CreateBrand(r.Context(), brand)
			if err != nil {
				writeBrandStoreError(w, r, err)
				return
			}
			writeServeJSON(w, http.StatusCreated, created)

		case http.MethodPut:
			id, ok := brandIDFromQuery(w, r, true)
			if !ok {
				return
			}
			brand, ok := decodeBrandRequest(w, r)
			if !ok {
				return
			}
			updated, err := manager.UpdateBrand(r.Context(), id, brand)
			if err != nil {
				writeBrandStoreError(w, r, err)
				return
			}
			writeServeJSON(w, http.StatusOK, updated)

		case http.MethodDelete:
			id, ok := brandIDFromQuery(w, r, true)
			if !ok {
				return
			}
			if err := manager.DeleteBrand(r.Context(), id); err != nil {
				writeBrandStoreError(w, r, err)
				return
			}
			writeServeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "id": id})

		default:
			writeServeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	}
}

type brandPageWindow struct {
	limit  int
	offset int
}

// brandPaginator is implemented by managers that can window server-side;
// the BrandManager interface itself stays unchanged for existing implementers.
type brandPaginator interface {
	ListBrandsPage(ctx context.Context, limit, offset int) ([]analysis.Brand, int64, error)
}

func listBrandsWindow(r *http.Request, manager BrandManager, page *brandPageWindow) ([]analysis.Brand, int64, error) {
	if paged, ok := manager.(brandPaginator); ok {
		return paged.ListBrandsPage(r.Context(), page.limit, page.offset)
	}
	brands, err := manager.ListBrands(r.Context())
	if err != nil {
		return nil, 0, err
	}
	total := int64(len(brands))
	if page.offset >= len(brands) {
		return []analysis.Brand{}, total, nil
	}
	end := page.offset + page.limit
	if end > len(brands) {
		end = len(brands)
	}
	return brands[page.offset:end], total, nil
}

// brandPageFromQuery mirrors httputil.ParsePagination for this package:
// no limit/offset means unpaginated (nil window); invalid values are a 400.
func brandPageFromQuery(w http.ResponseWriter, r *http.Request) (*brandPageWindow, bool) {
	q := r.URL.Query()
	rawLimit, hasLimit := q["limit"]
	rawOffset, hasOffset := q["offset"]
	if !hasLimit && !hasOffset {
		return nil, true
	}
	limit := 50
	if hasLimit {
		n, err := strconv.Atoi(rawLimit[0])
		if err != nil || n <= 0 {
			writeServeError(w, http.StatusBadRequest, "limit must be a positive integer")
			return nil, false
		}
		limit = n
		if limit > 100 {
			limit = 100
		}
	}
	offset := 0
	if hasOffset {
		n, err := strconv.Atoi(rawOffset[0])
		if err != nil || n < 0 {
			writeServeError(w, http.StatusBadRequest, "offset must be a non-negative integer")
			return nil, false
		}
		offset = n
	}
	return &brandPageWindow{limit: limit, offset: offset}, true
}

func decodeBrandRequest(w http.ResponseWriter, r *http.Request) (analysis.Brand, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 32768)
	defer func() { _ = r.Body.Close() }()
	var brand analysis.Brand
	if err := json.NewDecoder(r.Body).Decode(&brand); err != nil {
		writeServeError(w, http.StatusBadRequest, "invalid JSON body")
		return analysis.Brand{}, false
	}
	return brand, true
}

func brandIDFromQuery(w http.ResponseWriter, r *http.Request, required bool) (int64, bool) {
	value := r.URL.Query().Get("id")
	if value == "" {
		if required {
			writeServeError(w, http.StatusBadRequest, "id query parameter is required")
			return 0, false
		}
		return 0, true
	}
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id <= 0 {
		writeServeError(w, http.StatusBadRequest, "invalid brand id")
		return 0, false
	}
	return id, true
}

func writeServeJSON(w http.ResponseWriter, statusCode int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeServeError(w http.ResponseWriter, statusCode int, message string) {
	writeServeJSON(w, statusCode, map[string]string{"error": message})
}
