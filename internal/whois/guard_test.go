package whois

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"safe-zone/internal/netguard"
)

// The WHOIS port on an internal host is still an internal service: a
// registry hostname rebound to loopback, RFC1918, link-local or CGNAT space
// must never be dialed.
func TestGuardedWhoisDialRefusesNonRoutableLiterals(t *testing.T) {
	for _, address := range []string{
		"127.0.0.1:43",
		"192.168.1.1:43",
		"10.0.0.1:43",
		"169.254.169.254:43",
		"100.64.0.1:43",
		"[::1]:43",
		"localhost:43",
	} {
		_, err := guardedWhoisDial(context.Background(), "tcp", address)
		if !errors.Is(err, netguard.ErrBlockedAddress) {
			t.Errorf("dial %s: error = %v, want ErrBlockedAddress", address, err)
		}
	}
}

// The query is a single line on a line-oriented protocol. A domain carrying
// CR/LF must fail open before any connection is opened, at both the public
// boundary (normalization) and the write site (query).
func TestLookupRejectsCRLFWithoutDialing(t *testing.T) {
	var calls int
	originalDial := whoisDialContext
	whoisDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		calls++
		return nil, fmt.Errorf("dial must not be reached")
	}
	t.Cleanup(func() { whoisDialContext = originalDial })

	result := LookupWithCache(context.Background(), "example.com\r\ninjected.example", nil, time.Hour)
	if result.Found || result.Score != 0 {
		t.Fatalf("CRLF domain must fail open with a zero result, got %+v", result)
	}
	if calls != 0 {
		t.Fatalf("CRLF domain reached the dialer %d times", calls)
	}

	if _, err := query(context.Background(), "whois.example", "a.example\r\nB"); err == nil || !strings.Contains(err.Error(), "CR/LF") {
		t.Fatalf("query error = %v, want a CR/LF rejection", err)
	}
	if calls != 0 {
		t.Fatalf("query with CR/LF reached the dialer %d times", calls)
	}
}

// Internationalized names are queried in A-label form: raw Unicode bytes on
// the WHOIS wire match nothing server-side, so www.münchen.com must go out
// as xn--mnchen-3ya.com.
func TestLookupQueriesIDNAsALabel(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})

	var queryLine string
	go func() {
		defer func() { _ = serverConn.Close() }()
		scanner := bufio.NewScanner(serverConn)
		if scanner.Scan() {
			queryLine = scanner.Text()
		}
		_, _ = fmt.Fprint(serverConn, "Creation Date: 2024-01-01T00:00:00Z\nRegistrar: IDN Test\n")
	}()

	originalDial := whoisDialContext
	whoisDialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return clientConn, nil
	}
	t.Cleanup(func() { whoisDialContext = originalDial })

	result := LookupWithCache(context.Background(), "www.münchen.com", nil, time.Hour)
	if !result.Found {
		t.Fatalf("expected a found result for the IDN lookup, got %+v", result)
	}
	if queryLine != "xn--mnchen-3ya.com" {
		t.Fatalf("query line = %q, want A-label xn--mnchen-3ya.com", queryLine)
	}
}
