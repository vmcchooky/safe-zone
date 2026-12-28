package tlsinspect

import (
	"context"
	"errors"
	"net"
	"testing"

	"safe-zone/internal/probe"
)

// Failure paths are marked with a tri-state status instead of looking like a
// zero-scoring success: resolution timeouts are timeouts, everything else
// that prevented the handshake is unavailable, and a scored certificate is OK.
func TestInspectMarksProbeStatusOnFailurePaths(t *testing.T) {
	original := lookupIPAddr
	t.Cleanup(func() { lookupIPAddr = original })

	cases := map[string]struct {
		lookup func(context.Context, string) ([]net.IPAddr, error)
		want   probe.Status
	}{
		"resolve timeout": {
			lookup: func(context.Context, string) ([]net.IPAddr, error) {
				return nil, context.DeadlineExceeded
			},
			want: probe.StatusTimeout,
		},
		"resolve error": {
			lookup: func(context.Context, string) ([]net.IPAddr, error) {
				return nil, errors.New("smtp: server misbehaving")
			},
			want: probe.StatusUnavailable,
		},
		"no addresses": {
			lookup: func(context.Context, string) ([]net.IPAddr, error) {
				return nil, nil
			},
			want: probe.StatusUnavailable,
		},
		"blocked address": {
			lookup: func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP("10.0.0.1")}}, nil
			},
			want: probe.StatusUnavailable,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			lookupIPAddr = tc.lookup
			result := Inspect(context.Background(), "probe.example")
			if result.Status != tc.want {
				t.Fatalf("status = %q, want %q", result.Status, tc.want)
			}
			if result.Status.Complete() {
				t.Fatal("failed probe must not report a complete status")
			}
		})
	}
}

// Fixtures and successful handshakes leave the status unset; the zero value
// must be the complete (OK) state.
func TestZeroStatusIsComplete(t *testing.T) {
	result := Result{}
	if !result.Status.Complete() {
		t.Fatalf("zero-value status = %q, want complete", result.Status)
	}
}
