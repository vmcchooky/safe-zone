// Package crossreplay replays one corpus through the real HTTP surfaces of
// both binaries: core-api GET /v1/analyze, dns-resolver GET /v1/policy and
// dns-resolver GET /dns-query (RFC 8484). The two services are separate
// risk.Service instances over separate handles on one shared SQLite file —
// the same shape as the two processes in production, minus the network
// between them. The contract pinned here is cross-surface agreement: the
// security verdict core-api reports, the verdict embedded in the resolver
// policy answer, and the wire answer a DoH client receives must never
// disagree for the same domain.
package crossreplay

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"safe-zone/internal/api/handlers"
	apiserver "safe-zone/internal/api/server"
	"safe-zone/internal/config"
	"safe-zone/internal/dns/doh"
	"safe-zone/internal/dns/resolver"
	dnser "safe-zone/internal/dns/server"
	"safe-zone/internal/observability"
	"safe-zone/internal/risk"
	"safe-zone/internal/store"
)

const (
	forwardedIP    = "93.184.216.34"
	blockPageIP    = "127.0.0.1"
	adminKey       = "crossreplay-admin-key"
	operatorDomain = "override-probe.example.com"
)

// symmetricUpstream answers every A query with forwardedIP, standing in for
// the public DoH upstream the resolver forwards allowed domains to.
func symmetricUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, err := io.ReadAll(io.LimitReader(r.Body, doh.MaxDNSMessageSize))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		query := new(dns.Msg)
		if err := query.Unpack(wire); err != nil || len(query.Question) == 0 {
			http.Error(w, "invalid dns message", http.StatusBadRequest)
			return
		}
		response := new(dns.Msg)
		response.SetReply(query)
		response.Answer = append(response.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.ParseIP(forwardedIP),
		})
		respWire, err := response.Pack()
		if err != nil {
			http.Error(w, "pack upstream response", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", doh.ContentTypeDNSMessage)
		_, _ = w.Write(respWire)
	}))
}

// publicUpstreamURL rewrites the loopback httptest address to a public
// documentation IP so the resolver's outbound validation passes, while the
// transport still dials the real loopback listener.
func publicUpstreamURL(t *testing.T, srv *httptest.Server) (string, *http.Client) {
	t.Helper()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("split upstream host: %v", err)
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, dialPort, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				var dialer net.Dialer
				return dialer.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", dialPort))
			},
		},
	}
	return "http://" + net.JoinHostPort("198.51.100.10", port), client
}

type surfaces struct {
	core       *httptest.Server
	resolver   *httptest.Server
	resolverS  *risk.Service
	httpClient *http.Client
}

func newSurfaces(t *testing.T) surfaces {
	t.Helper()
	t.Setenv("SAFE_ZONE_ADBLOCK_ENABLED", "false")
	t.Setenv("SAFE_ZONE_WHITELIST_MIN_ENTRIES", "0")
	t.Setenv("SAFE_ZONE_WHITELIST_MIN_PERCENT", "0")

	path := filepath.Join(t.TempDir(), "shared.db")
	coreDB, err := store.New(path, 30)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = coreDB.Close() })
	resolverDB, err := store.New(path, 30)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resolverDB.Close() })

	newService := func(db *store.DB) *risk.Service {
		svc := risk.NewService(risk.Options{
			AnalysisConfig:     config.DefaultAnalysisConfig(),
			RedisTimeout:       10 * time.Millisecond,
			Store:              db,
			DisableAdblockSync: true,
		})
		t.Cleanup(func() { _ = svc.Close() })
		return svc
	}
	coreSvc := newService(coreDB)
	resolverSvc := newService(resolverDB)

	handler := handlers.New(coreSvc, observability.NewRegistry(), handlers.Config{
		DeploymentTier: "test",
		SessionSecret:  []byte("0123456789abcdef0123456789abcdef"),
		AdminAPIKey:    adminKey,
	})
	core := httptest.NewServer(apiserver.NewRouter(handler, nil, nil, nil))
	t.Cleanup(core.Close)

	upstream := symmetricUpstream(t)
	t.Cleanup(upstream.Close)
	upstreamURL, upstreamClient := publicUpstreamURL(t, upstream)
	res := resolver.New(resolverSvc, observability.NewRegistry(),
		doh.NewUpstreamResolver(upstreamURL, upstreamClient), resolver.Config{
			BlockPageIP:     blockPageIP,
			BlockStrategy:   resolver.BlockStrategySinkhole,
			DNSTTL:          60,
			DeploymentTier:  "test",
			DNSCacheEntries: 64,
		}, nil)
	resolverSrv := httptest.NewServer(dnser.NewRouter(res, ""))
	t.Cleanup(resolverSrv.Close)

	return surfaces{
		core:      core,
		resolver:  resolverSrv,
		resolverS: resolverSvc,
		// Proxy nil pins the client to direct loopback dials regardless of
		// any proxy environment the test runner inherits.
		httpClient: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}},
	}
}

func (s surfaces) analyze(t *testing.T, domain string) risk.Analysis {
	t.Helper()
	resp, err := s.httpClient.Get(s.core.URL + "/v1/analyze?domain=" + url.QueryEscape(domain))
	if err != nil {
		t.Fatalf("analyze %s: %v", domain, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("analyze %s = %d: %s", domain, resp.StatusCode, body)
	}
	var out risk.Analysis
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode analyze %s: %v", domain, err)
	}
	return out
}

type policyAnswer struct {
	risk.Policy
	Meta map[string]string `json:"meta,omitempty"`
}

func (s surfaces) policy(t *testing.T, domain string) policyAnswer {
	t.Helper()
	resp, err := s.httpClient.Get(s.resolver.URL + "/v1/policy?domain=" + url.QueryEscape(domain))
	if err != nil {
		t.Fatalf("policy %s: %v", domain, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("policy %s = %d: %s", domain, resp.StatusCode, body)
	}
	var out policyAnswer
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode policy %s: %v", domain, err)
	}
	return out
}

// dohOutcome classifies a DoH GET answer: forwarded (the upstream address
// reached the client) or sinkholed (the block-page address did).
func (s surfaces) dohOutcome(t *testing.T, domain string) string {
	t.Helper()
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	wire, err := query.Pack()
	if err != nil {
		t.Fatalf("pack query %s: %v", domain, err)
	}
	target := s.resolver.URL + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(wire)
	resp, err := s.httpClient.Get(target)
	if err != nil {
		t.Fatalf("doh %s: %v", domain, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("doh %s = %d: %s", domain, resp.StatusCode, body)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, doh.MaxDNSMessageSize))
	if err != nil {
		t.Fatalf("read doh %s: %v", domain, err)
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(body); err != nil {
		t.Fatalf("unpack doh %s: %v", domain, err)
	}
	for _, answer := range msg.Answer {
		rec, ok := answer.(*dns.A)
		if !ok {
			continue
		}
		switch rec.A.String() {
		case forwardedIP:
			return "forwarded"
		case blockPageIP:
			return "sinkholed"
		}
	}
	return fmt.Sprintf("unexpected answers %v (rcode %d)", msg.Answer, msg.Rcode)
}

// agree asserts the three surfaces tell one story about one domain: the
// analyze verdict equals the policy verdict, and the DoH wire answer is
// sinkholed exactly when the policy action is block.
func (s surfaces) agree(t *testing.T, domain string) (analysisVerdict, policyAction, outcome string) {
	t.Helper()
	analyzed := s.analyze(t, domain)
	pol := s.policy(t, domain)
	outcome = s.dohOutcome(t, domain)

	if string(analyzed.Verdict) != string(pol.Result.Verdict) {
		t.Errorf("%s: analyze verdict %s != policy verdict %s", domain, analyzed.Verdict, pol.Result.Verdict)
	}
	wantOutcome := "forwarded"
	if pol.Policy.Policy == "block" {
		wantOutcome = "sinkholed"
	}
	if outcome != wantOutcome {
		t.Errorf("%s: policy=%s but DoH outcome=%s", domain, pol.Policy.Policy, outcome)
	}
	return string(analyzed.Verdict), pol.Policy.Policy, outcome
}

func TestCrossSurfaceAgreementOnFrozenCorpus(t *testing.T) {
	s := newSurfaces(t)

	cases := []struct {
		domain      string
		wantVerdict string
		wantPolicy  string
		wantOutcome string
	}{
		{"example.com", "SAFE", "allow", "forwarded"},
		{"secure-login-wallet-example.com", "MALICIOUS", "block", "sinkholed"},
		{"secure-login-example.com", "SUSPICIOUS", "allow", "forwarded"},
	}
	for _, tc := range cases {
		verdict, action, outcome := s.agree(t, tc.domain)
		if verdict != tc.wantVerdict || action != tc.wantPolicy || outcome != tc.wantOutcome {
			t.Errorf("%s: got (%s, %s, %s), want (%s, %s, %s)",
				tc.domain, verdict, action, outcome, tc.wantVerdict, tc.wantPolicy, tc.wantOutcome)
		}
	}
}

// An operator block written through core-api's HTTP admin surface must
// reach the resolver's policy and DoH answers once the resolver applies
// the shared-store update the 10s reconciler would deliver (the tick is
// driven directly here, the way the reconciler tests do).
func TestCrossSurfaceAgreementAfterAdminOverrideWrite(t *testing.T) {
	s := newSurfaces(t)
	ctx := context.Background()

	if verdict, action, outcome := s.agree(t, operatorDomain); verdict == "" {
		t.Fatalf("baseline probe failed: %q %q %q", verdict, action, outcome)
	} else if action != "allow" || outcome != "forwarded" {
		t.Fatalf("baseline %s: got (%s, %s), want allow/forwarded before the override", operatorDomain, action, outcome)
	}

	body := strings.NewReader(`{"domain":"` + operatorDomain + `","action":"block","reason":"crossreplay probe"}`)
	req, err := http.NewRequest(http.MethodPost, s.core.URL+"/v1/overrides", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+adminKey)
	resp, err := s.httpClient.Do(req)
	if err != nil {
		t.Fatalf("post override: %v", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		t.Fatalf("post override = %d: %s", resp.StatusCode, respBody)
	}

	if err := s.resolverS.RefreshPolicySnapshot(ctx); err != nil {
		t.Fatalf("resolver snapshot refresh: %v", err)
	}

	verdict, action, outcome := s.agree(t, operatorDomain)
	if verdict != "MALICIOUS" || action != "block" || outcome != "sinkholed" {
		t.Errorf("after admin block %s: got (%s, %s, %s), want MALICIOUS/block/sinkholed", operatorDomain, verdict, action, outcome)
	}
}
