package resolver

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestPutClampedReturnsClampedCopy(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cache := newResponseCache(4, 300, func() time.Time { return now })
	query := cacheTestQuery(1, "clamp.example")
	response := cacheTestAResponse(query, 3600)

	clamped, stored, _ := cache.PutClamped(query, response)
	if !stored || clamped == nil {
		t.Fatal("expected clamped copy to be stored")
	}
	if got := clamped.Answer[0].Header().Ttl; got != 300 {
		t.Fatalf("clamped TTL = %d, want 300", got)
	}
	if got := response.Answer[0].Header().Ttl; got != 3600 {
		t.Fatalf("caller response mutated: TTL = %d, want 3600", got)
	}
}

func TestNegativeWithoutSOANotCached(t *testing.T) {
	cache := NewResponseCache(4)
	query := cacheTestQuery(1, "missing.example")

	nxdomain := new(dns.Msg)
	nxdomain.SetRcode(query, dns.RcodeNameError)
	if stored, _ := cache.Put(query, nxdomain); stored {
		t.Fatal("NXDOMAIN without SOA must not be cached")
	}

	nodata := new(dns.Msg)
	nodata.SetReply(query)
	nodata.Ns = []dns.RR{&dns.NS{
		Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300},
		Ns:  "ns.example.",
	}}
	if stored, _ := cache.Put(query, nodata); stored {
		t.Fatal("NODATA without SOA must not be cached")
	}

	withSOA := new(dns.Msg)
	withSOA.SetRcode(query, dns.RcodeNameError)
	withSOA.Ns = []dns.RR{&dns.SOA{
		Hdr:     dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns:      "ns.example.",
		Mbox:    "hostmaster.example.",
		Serial:  1,
		Refresh: 7200,
		Retry:   3600,
		Expire:  1209600,
		Minttl:  60,
	}}
	if stored, _ := cache.Put(query, withSOA); !stored {
		t.Fatal("NXDOMAIN with SOA must be cached")
	}
}
