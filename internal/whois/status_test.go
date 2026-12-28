package whois

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"safe-zone/internal/probe"
)

// A WHOIS network failure is marked timeout/unavailable instead of looking
// like a zero-scoring response; a completed query (data or not) and an
// unsupported TLD are definitive and leave the status OK.
func TestLookupMarksProbeStatus(t *testing.T) {
	originalDial := whoisDialContext
	t.Cleanup(func() { whoisDialContext = originalDial })

	t.Run("timeout", func(t *testing.T) {
		whoisDialContext = func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("dial: %w", context.DeadlineExceeded)
		}
		result := LookupWithCache(context.Background(), "probe-timeout.example.com", nil, time.Hour)
		if result.Status != probe.StatusTimeout {
			t.Fatalf("status = %q, want timeout", result.Status)
		}
	})

	t.Run("unavailable", func(t *testing.T) {
		whoisDialContext = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		}
		result := LookupWithCache(context.Background(), "probe-unavailable.example.com", nil, time.Hour)
		if result.Status != probe.StatusUnavailable {
			t.Fatalf("status = %q, want unavailable", result.Status)
		}
	})

	t.Run("invalid domain", func(t *testing.T) {
		whoisDialContext = func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial must not be reached")
		}
		result := LookupWithCache(context.Background(), "bad\r\ndomain.example.com", nil, time.Hour)
		if result.Status != probe.StatusUnavailable {
			t.Fatalf("status = %q, want unavailable", result.Status)
		}
	})

	t.Run("unsupported tld is definitive", func(t *testing.T) {
		result := LookupWithCache(context.Background(), "probe.example.invalidtld", nil, time.Hour)
		if !result.Status.Complete() {
			t.Fatalf("status = %q, want complete", result.Status)
		}
	})

	t.Run("completed query", func(t *testing.T) {
		clientConn, serverConn := net.Pipe()
		t.Cleanup(func() {
			_ = clientConn.Close()
			_ = serverConn.Close()
		})
		go func() {
			defer func() { _ = serverConn.Close() }()
			scanner := bufio.NewScanner(serverConn)
			if scanner.Scan() {
				_, _ = fmt.Fprint(serverConn, "Creation Date: 2024-01-01T00:00:00Z\nRegistrar: Probe Test\n")
			}
		}()
		whoisDialContext = func(context.Context, string, string) (net.Conn, error) {
			return clientConn, nil
		}
		result := LookupWithCache(context.Background(), "probe-complete.example.com", nil, time.Hour)
		if !result.Found || !result.Status.Complete() {
			t.Fatalf("result = %+v, want found and complete", result)
		}
	})
}
