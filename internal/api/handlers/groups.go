package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"safe-zone/internal/api/httputil"
	"safe-zone/internal/store"
)

type groupRequest struct {
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	BlockCategories []string `json:"block_categories"`
	StrictPhishing  bool     `json:"strict_phishing"`
	StrictMalware   bool     `json:"strict_malware"`
}

func (h *Handler) GroupsHandler(w http.ResponseWriter, r *http.Request) {
	db := h.Risk.StoreDB()
	// Enabled() as well as nil: StoreDB returns the handle without checking it,
	// so a store that was closed passed this guard and then surfaced as a 500
	// from every call below.
	if db == nil || !db.Enabled() {
		httputil.WriteError(w, http.StatusServiceUnavailable, "store is unavailable")
		return
	}

	switch r.Method {
	case http.MethodGet:
		id := r.URL.Query().Get("id")
		if id != "" {
			var gid int64
			if _, err := fmt.Sscanf(id, "%d", &gid); err != nil {
				httputil.WriteError(w, http.StatusBadRequest, "invalid group id")
				return
			}
			g, err := db.GetGroup(r.Context(), gid)
			if err != nil {
				if errors.Is(err, store.ErrGroupNotFound) {
					httputil.WriteError(w, http.StatusNotFound, "group not found")
				} else {
					httputil.WriteStoreError(w, r, err, "failed to load group")
				}
				return
			}
			httputil.WriteJSON(w, http.StatusOK, g)
			return
		}
		page, err := httputil.ParsePagination(r, 100, 100)
		if err != nil {
			httputil.WriteError(w, http.StatusBadRequest, err.Error())
			return
		}
		if page.Paginated {
			groups, total, err := db.ListGroupsPage(r.Context(), page.Limit, page.Offset)
			if err != nil {
				httputil.WriteStoreError(w, r, err, "failed to list groups")
				return
			}
			if groups == nil {
				groups = []store.ClientGroup{}
			}
			httputil.WriteJSON(w, http.StatusOK, map[string]any{
				"items": groups, "total": total, "limit": page.Limit, "offset": page.Offset,
			})
			return
		}
		groups, err := db.ListGroups(r.Context())
		if err != nil {
			httputil.WriteStoreError(w, r, err, "failed to list groups")
			return
		}
		if groups == nil {
			groups = []store.ClientGroup{}
		}
		httputil.WriteJSON(w, http.StatusOK, map[string]any{"items": groups})

	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 65536)
		defer func() { _ = r.Body.Close() }()
		var req groupRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httputil.WriteError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if req.Name == "" {
			httputil.WriteError(w, http.StatusBadRequest, "name is required")
			return
		}
		id, err := db.CreateGroup(r.Context(), req.Name, req.Description, req.BlockCategories, req.StrictPhishing, req.StrictMalware)
		if err != nil {
			httputil.WriteStoreError(w, r, err, "failed to create group")
			return
		}
		h.refreshPolicySnapshotAfterWrite(r.Context())
		httputil.WriteJSON(w, http.StatusCreated, map[string]any{"id": id, "status": "created"})

	case http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, 65536)
		defer func() { _ = r.Body.Close() }()
		id := r.URL.Query().Get("id")
		if id == "" {
			httputil.WriteError(w, http.StatusBadRequest, "id is required")
			return
		}
		var gid int64
		if _, err := fmt.Sscanf(id, "%d", &gid); err != nil {
			httputil.WriteError(w, http.StatusBadRequest, "invalid group id")
			return
		}
		var req groupRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			httputil.WriteError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		if err := db.UpdateGroup(r.Context(), gid, req.Name, req.Description, req.BlockCategories, req.StrictPhishing, req.StrictMalware); err != nil {
			httputil.WriteStoreError(w, r, err, "failed to create group")
			return
		}
		h.refreshPolicySnapshotAfterWrite(r.Context())
		httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "updated"})

	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			httputil.WriteError(w, http.StatusBadRequest, "id is required")
			return
		}
		var gid int64
		if _, err := fmt.Sscanf(id, "%d", &gid); err != nil {
			httputil.WriteError(w, http.StatusBadRequest, "invalid group id")
			return
		}
		if err := db.DeleteGroup(r.Context(), gid); err != nil {
			httputil.WriteStoreError(w, r, err, "failed to delete group")
			return
		}
		h.refreshPolicySnapshotAfterWrite(r.Context())
		// The cascade removed the group's CIDR rows; tell dns-resolver to
		// rebuild so the range stops resolving through a deleted group.
		publishClientMappingsReload(r.Context(), h, db)
		httputil.WriteJSON(w, http.StatusOK, map[string]string{"status": "deleted"})

	default:
		httputil.WriteError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}
