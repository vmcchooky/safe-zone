package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := map[string]struct {
		err  error
		want Status
	}{
		"nil":              {nil, StatusOK},
		"deadline":         {context.DeadlineExceeded, StatusTimeout},
		"wrapped deadline": {fmt.Errorf("dial: %w", context.DeadlineExceeded), StatusTimeout},
		"net timeout":      {&net.DNSError{Err: "i/o timeout", IsTimeout: true}, StatusTimeout},
		"generic":          {errors.New("connection refused"), StatusUnavailable},
		"canceled":         {context.Canceled, StatusUnavailable},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := Classify(tc.err); got != tc.want {
				t.Fatalf("Classify(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestStatusCompleteAndString(t *testing.T) {
	if !StatusOK.Complete() || StatusOK.String() != "ok" {
		t.Fatalf("zero status must be complete (ok): complete=%v string=%q", StatusOK.Complete(), StatusOK.String())
	}
	if StatusTimeout.Complete() || StatusTimeout.String() != "timeout" {
		t.Fatalf("timeout status: complete=%v string=%q", StatusTimeout.Complete(), StatusTimeout.String())
	}
	if StatusUnavailable.Complete() || StatusUnavailable.String() != "unavailable" {
		t.Fatalf("unavailable status: complete=%v string=%q", StatusUnavailable.Complete(), StatusUnavailable.String())
	}
}
