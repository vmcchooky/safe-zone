package handlers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"safe-zone/internal/risk"
)

func doSnapshotAdmin(t *testing.T, ts *handlerTestServer, method, target, body string) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, ts.Server.URL+target, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	ts.addAdminBearer(req)
	resp, err := ts.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func decodeID(t *testing.T, data []byte) int64 {
	t.Helper()
	var payload struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("decode response %s: %v", data, err)
	}
	return payload.ID
}

// Regression: group and mapping handlers persisted rows but never refreshed
// the RAM policy snapshot, so Policy kept deciding with the pre-write
// snapshot until the 10s poll reconciler (or indefinitely while snapshot
// loads failed).
func TestGroupAndMappingHandlersRefreshPolicySnapshot(t *testing.T) {
	ts := newHandlerTestServer(t)
	ctx := context.Background()
	client := risk.ClientInfo{IP: "203.0.113.9"}

	policy := func(step string) string {
		t.Helper()
		return ts.Handler.Risk.Policy(ctx, "facebook.com", client).Policy
	}
	if got := policy("baseline"); got != "allow" {
		t.Fatalf("baseline policy = %q, want allow", got)
	}

	code, data := doSnapshotAdmin(t, ts, http.MethodPost, "/v1/groups",
		`{"name":"kids","description":"test","block_categories":["social_media"],"strict_phishing":false,"strict_malware":false}`)
	if code != http.StatusCreated {
		t.Fatalf("create group = %d: %s", code, data)
	}
	groupID := decodeID(t, data)

	mappingBody := `{"mapping_type":"ip","value":"203.0.113.9","group_id":` + strconv.FormatInt(groupID, 10) + `}`
	code, data = doSnapshotAdmin(t, ts, http.MethodPost, "/v1/mappings", mappingBody)
	if code != http.StatusCreated {
		t.Fatalf("create mapping = %d: %s", code, data)
	}
	mappingID := decodeID(t, data)

	if got := policy("after mapping"); got != "block" {
		t.Fatalf("after group+mapping writes policy = %q, want block (snapshot not refreshed?)", got)
	}

	// Group update removing the category must take effect immediately.
	code, data = doSnapshotAdmin(t, ts, http.MethodPut, "/v1/groups?id="+strconv.FormatInt(groupID, 10),
		`{"name":"kids","description":"test","block_categories":[],"strict_phishing":false,"strict_malware":false}`)
	if code != http.StatusOK {
		t.Fatalf("update group = %d: %s", code, data)
	}
	if got := policy("after group update"); got != "allow" {
		t.Fatalf("after group update policy = %q, want allow", got)
	}

	// Restoring the category blocks again, then deleting the mapping
	// (group still exists) releases the client back to the default group.
	code, data = doSnapshotAdmin(t, ts, http.MethodPut, "/v1/groups?id="+strconv.FormatInt(groupID, 10),
		`{"name":"kids","description":"test","block_categories":["social_media"],"strict_phishing":false,"strict_malware":false}`)
	if code != http.StatusOK {
		t.Fatalf("restore group = %d: %s", code, data)
	}
	if got := policy("after group restore"); got != "block" {
		t.Fatalf("after group restore policy = %q, want block", got)
	}

	code, data = doSnapshotAdmin(t, ts, http.MethodDelete, "/v1/mappings?id="+strconv.FormatInt(mappingID, 10), "")
	if code != http.StatusOK {
		t.Fatalf("delete mapping = %d: %s", code, data)
	}
	if got := policy("after mapping delete"); got != "allow" {
		t.Fatalf("after mapping delete policy = %q, want allow", got)
	}

	// Group deletion (with a fresh mapping so the cascade has a row to
	// remove) must also be visible immediately.
	code, data = doSnapshotAdmin(t, ts, http.MethodPost, "/v1/mappings", mappingBody)
	if code != http.StatusCreated {
		t.Fatalf("recreate mapping = %d: %s", code, data)
	}
	if got := policy("after mapping recreate"); got != "block" {
		t.Fatalf("after mapping recreate policy = %q, want block", got)
	}
	code, data = doSnapshotAdmin(t, ts, http.MethodDelete, "/v1/groups?id="+strconv.FormatInt(groupID, 10), "")
	if code != http.StatusOK {
		t.Fatalf("delete group = %d: %s", code, data)
	}
	if got := policy("after group delete"); got != "allow" {
		t.Fatalf("after group delete policy = %q, want allow", got)
	}
}

// Regression: approving an agent proposal writes the block override inside
// the store transaction, but the handler never refreshed the policy
// snapshot, so the new block only applied after the 10s poll.
func TestProposalApprovalRefreshesPolicySnapshot(t *testing.T) {
	ts := newHandlerTestServer(t)
	ctx := context.Background()
	id := seedProposal(t, ts, "proposal-snapshot.test")

	if got := ts.Handler.Risk.Policy(ctx, "proposal-snapshot.test", risk.ClientInfo{}).Policy; got != "allow" {
		t.Fatalf("baseline policy = %q, want allow", got)
	}

	code, data := doProposalAdmin(t, ts, http.MethodPost, "/v1/agent/proposals",
		`{"id":`+strconv.FormatInt(id, 10)+`,"decision":"approve","reason":"confirmed kit"}`)
	if code != http.StatusOK {
		t.Fatalf("approve proposal = %d: %s", code, data)
	}

	if got := ts.Handler.Risk.Policy(ctx, "proposal-snapshot.test", risk.ClientInfo{}).Policy; got != "block" {
		t.Fatalf("policy immediately after approval = %q, want block (snapshot not refreshed?)", got)
	}
}
