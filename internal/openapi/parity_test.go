// Package openapi guards the contract between the registered HTTP routes and
// docs/openapi/safe-zone.yaml. The route tables in internal/api/server and
// internal/dns/server are the source of truth for what the services serve;
// this test diffs them against the spec in both directions and checks that
// each operation's security declaration matches the route's auth label.
package openapi

import (
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"safe-zone/internal/analysis"
	apiser "safe-zone/internal/api/server"
	"safe-zone/internal/buildinfo"
	dnser "safe-zone/internal/dns/server"
	"safe-zone/internal/risk"
)

const specPath = "../../docs/openapi/safe-zone.yaml"

// isOperationKey reports whether a path-item key is an OpenAPI operation.
func isOperationKey(key string) bool {
	switch strings.ToLower(key) {
	case "get", "post", "put", "delete", "patch", "head", "options", "trace":
		return true
	}
	return false
}

type specOperation struct {
	method   string
	secured  bool
	optional bool
}

func loadSpec(t *testing.T) map[string][]specOperation {
	t.Helper()

	data, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}

	var doc struct {
		Paths map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	if len(doc.Paths) == 0 {
		t.Fatalf("spec at %s declares no paths", specPath)
	}

	operations := map[string][]specOperation{}
	for path, node := range doc.Paths {
		if node.Kind != yaml.MappingNode {
			t.Fatalf("spec path %s is not a mapping", path)
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i].Value
			if !isOperationKey(key) {
				continue
			}
			op := node.Content[i+1]
			secured := false
			optional := false
			for j := 0; j+1 < len(op.Content); j += 2 {
				if op.Content[j].Value != "security" {
					continue
				}
				// `security` is a sequence of requirement objects; an empty
				// requirement (`security: [{}]`) marks authentication as
				// optional rather than required.
				sec := op.Content[j+1]
				if sec.Kind != yaml.SequenceNode {
					t.Fatalf("security on %s %s is not a sequence", strings.ToLower(key), path)
				}
				for _, requirement := range sec.Content {
					if len(requirement.Content) == 0 {
						optional = true
						continue
					}
					secured = true
				}
			}
			operations[path] = append(operations[path], specOperation{
				method:   strings.ToLower(key),
				secured:  secured,
				optional: optional,
			})
		}
	}
	return operations
}

type tableRoute struct {
	path string
	auth string
}

func routeTable(t *testing.T) []tableRoute {
	t.Helper()

	out := make([]tableRoute, 0, 64)
	for _, r := range apiser.SpecRoutes() {
		out = append(out, tableRoute{path: r.Path, auth: string(r.Auth)})
	}
	for _, r := range dnser.SpecRoutes() {
		out = append(out, tableRoute{path: r.Path, auth: string(r.Auth)})
	}
	return out
}

func TestOpenAPIMatchesRegisteredRoutes(t *testing.T) {
	spec := loadSpec(t)
	table := routeTable(t)

	// Both services serve some shared paths (/healthz, /readyz, /v1/version,
	// /metrics), and /metrics is admin-gated on core-api but bearer-gated on
	// dns-resolver, so auth labels are collected per path and every label
	// must be satisfied by the spec operations.
	authByPath := map[string][]string{}
	for i, r := range table {
		for j, prev := range table {
			if i != j && r.path == prev.path && r.auth != prev.auth &&
				(r.auth == "public" || prev.auth == "public") {
				t.Fatalf("path %s mixes public and credentialled auth (%s, %s)", r.path, r.auth, prev.auth)
			}
		}
		authByPath[r.path] = append(authByPath[r.path], r.auth)
	}

	// Every registered route must be documented, including its auth label.
	for _, path := range sortedAuthPaths(authByPath) {
		ops, ok := spec[path]
		if !ok {
			t.Errorf("route %s (%s) has no entry in %s", path, strings.Join(authByPath[path], ","), specPath)
			continue
		}
		if len(ops) == 0 {
			t.Errorf("spec path %s declares no operations", path)
			continue
		}
		for _, auth := range authByPath[path] {
			switch auth {
			case "auth", "admin", "admin-mutation", "bearer-admin":
				for _, op := range ops {
					if !op.secured {
						t.Errorf("%s %s is %s but its spec operation declares no security", op.method, path, auth)
					}
				}
			case "public", "attach-identity":
				for _, op := range ops {
					if op.secured && !op.optional {
						t.Errorf("%s %s is %s but its spec operation requires credentials", op.method, path, auth)
					}
				}
			default:
				t.Errorf("unknown auth label %q on route %s", auth, path)
			}
		}
	}

	// Every documented path must exist in a route table. The tables cover
	// all API routes on both services, so the spec may not document anything
	// the routers do not serve.
	specPaths := make([]string, 0, len(spec))
	for path := range spec {
		specPaths = append(specPaths, path)
	}
	sort.Strings(specPaths)
	for _, path := range specPaths {
		if _, ok := authByPath[path]; !ok {
			t.Errorf("spec documents %s but no router registers it", path)
		}
	}
}

// The snapshot endpoints (/readyz, /v1/version, /v1/policy) are the public
// contract operators and the block page code against, so their specs pin
// the exact wire shape, not just the path: each operation's 200 response
// must reference the schema whose properties equal the serialized struct's
// JSON fields. A field added to the struct without updating the spec (or
// dropped from the spec) fails here instead of drifting silently.
func TestEndpointSnapshotSchemasMatchWireStructs(t *testing.T) {
	schemas := specSchemaNodes(t)

	assertSet := func(label string, got, want map[string]bool) {
		t.Helper()
		for field := range want {
			if !got[field] {
				t.Errorf("%s is missing wire field %q", label, field)
			}
		}
		for field := range got {
			if !want[field] {
				t.Errorf("%s declares %q but the wire struct never emits it", label, field)
			}
		}
	}
	assertSchemaSets := func(name string, wantAll, wantRequired map[string]bool) {
		t.Helper()
		node, ok := schemas[name]
		if !ok {
			t.Fatalf("spec declares no component schema %s", name)
		}
		assertSet(name+" properties", schemaProperties(node), wantAll)
		assertSet(name+" required", schemaRequired(node), wantRequired)
	}
	assertSchema := func(name string, instance any) {
		t.Helper()
		wantAll, wantRequired := structJSONFieldSets(instance)
		assertSchemaSets(name, wantAll, wantRequired)
	}

	assertSchema("VersionInfo", buildinfo.Metadata{})

	policyAll, policyRequired := structJSONFieldSets(risk.Policy{})
	policyAll["service"] = true // resolver wrapper field, not part of risk.Policy
	policyAll["meta"] = true    // resolver wrapper field, not part of risk.Policy
	policyRequired["service"] = true
	assertSchemaSets("PolicyResponse", policyAll, policyRequired)

	assertSchema("Assessment", risk.Assessment{})
	assertSchema("FeedScope", risk.FeedScope{})

	// The nested result object must track analysis.Result the same way.
	policyNode := schemas["PolicyResponse"]
	resultNode := nodeMapGet(t, nodeMapGet(t, policyNode, "properties"), "result")
	resultAll, resultRequired := structJSONFieldSets(analysis.Result{})
	assertSet("PolicyResponse.result properties", schemaProperties(resultNode), resultAll)
	assertSet("PolicyResponse.result required", schemaRequired(resultNode), resultRequired)

	// serve.ReadinessHandler builds the payload as a map (service, status,
	// time, optional checks) rather than marshaling ReadinessReport, whose
	// unexported failures never reach the wire — so the expected sets are
	// the handler's key sets, pinned literally (checks is present only when
	// at least one dependency check is registered, hence not required).
	assertSchemaSets("ReadinessReport",
		map[string]bool{"service": true, "status": true, "time": true, "checks": true},
		map[string]bool{"service": true, "status": true, "time": true})

	// Cross-references must keep pointing at the schemas they claim to.
	assertPropRef(t, "PolicyResponse", "assessment", "#/components/schemas/Assessment")
	assertPropRef(t, "Assessment", "feed_scope", "#/components/schemas/FeedScope")

	assertResponseRef(t, "/readyz", "200", "#/components/schemas/ReadinessReport")
	assertResponseRef(t, "/readyz", "503", "#/components/schemas/ReadinessReport")
	assertResponseRef(t, "/v1/version", "200", "#/components/schemas/VersionInfo")
	assertResponseRef(t, "/v1/policy", "200", "#/components/schemas/PolicyResponse")
}

func assertPropRef(t *testing.T, schema, property, wantRef string) {
	t.Helper()
	root := loadSpecDocument(t)
	schemas := nodeMapGet(t, nodeMapGet(t, root, "components"), "schemas")
	node := nodeMapGet(t, schemas, schema)
	prop := nodeMapGet(t, nodeMapGet(t, node, "properties"), property)
	if ref := nodeMapGet(t, prop, "$ref").Value; ref != wantRef {
		t.Errorf("schema %s property %s $ref = %q, want %q", schema, property, ref, wantRef)
	}
}

// structJSONFieldSets returns the JSON field names a struct emits and the
// subset that is always present (tag without omitempty). Untagged fields
// fall back to the Go field name, matching encoding/json.
func structJSONFieldSets(instance any) (all, required map[string]bool) {
	all = map[string]bool{}
	required = map[string]bool{}
	rt := reflect.TypeOf(instance)
	for i := 0; i < rt.NumField(); i++ {
		field := rt.Field(i)
		if field.PkgPath != "" {
			continue
		}
		tag := field.Tag.Get("json")
		name, opts, _ := strings.Cut(tag, ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = field.Name
		}
		all[name] = true
		if !strings.Contains(opts, "omitempty") {
			required[name] = true
		}
	}
	return all, required
}

func specSchemaNodes(t *testing.T) map[string]*yaml.Node {
	t.Helper()
	root := loadSpecDocument(t)
	schemas := nodeMapGet(t, nodeMapGet(t, root, "components"), "schemas")
	out := map[string]*yaml.Node{}
	for i := 0; i+1 < len(schemas.Content); i += 2 {
		out[schemas.Content[i].Value] = schemas.Content[i+1]
	}
	return out
}

func schemaProperties(node *yaml.Node) map[string]bool {
	set := map[string]bool{}
	props := nodeMapPeek(node, "properties")
	if props == nil {
		return set
	}
	for j := 0; j+1 < len(props.Content); j += 2 {
		set[props.Content[j].Value] = true
	}
	return set
}

func schemaRequired(node *yaml.Node) map[string]bool {
	set := map[string]bool{}
	req := nodeMapPeek(node, "required")
	if req == nil {
		return set
	}
	for _, item := range req.Content {
		set[item.Value] = true
	}
	return set
}

func nodeMapPeek(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func assertResponseRef(t *testing.T, path, code, wantRef string) {
	t.Helper()
	root := loadSpecDocument(t)
	op := nodeMapGet(t, nodeMapGet(t, root, "paths"), path)
	getOp := nodeMapGet(t, op, "get")
	response := nodeMapGet(t, nodeMapGet(t, getOp, "responses"), code)
	schema := nodeMapGet(t, nodeMapGet(t, nodeMapGet(t, response, "content"), "application/json"), "schema")
	ref := nodeMapGet(t, schema, "$ref").Value
	if ref != wantRef {
		t.Errorf("%s %s response schema = %q, want %q", path, code, ref, wantRef)
	}
}

func loadSpecDocument(t *testing.T) *yaml.Node {
	t.Helper()
	data, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	if len(doc.Content) == 0 {
		t.Fatalf("spec at %s is empty", specPath)
	}
	return doc.Content[0]
}

func nodeMapGet(t *testing.T, node *yaml.Node, key string) *yaml.Node {
	t.Helper()
	if node == nil || node.Kind != yaml.MappingNode {
		t.Fatalf("expected a mapping while looking up %q", key)
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	t.Fatalf("spec node has no key %q", key)
	return nil
}

func sortedAuthPaths(authByPath map[string][]string) []string {
	paths := make([]string, 0, len(authByPath))
	for path := range authByPath {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}
