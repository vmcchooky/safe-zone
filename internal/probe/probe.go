// Package probe defines the tri-state outcome of an outbound enrichment
// probe. The zero value is OK: a probe that completed with a definitive
// answer (found or not) leaves the status unset, so only timeouts and
// unavailable failures are marked.
package probe

import (
	"context"
	"errors"
	"net"
	"os"
)

type Status string

const (
	StatusOK          Status = ""
	StatusTimeout     Status = "timeout"
	StatusUnavailable Status = "unavailable"
)

func (s Status) Complete() bool {
	return s == StatusOK
}

func (s Status) String() string {
	if s == StatusOK {
		return "ok"
	}
	return string(s)
}

// Classify maps a probe error to the tri-state status. Deadline and network
// timeouts are timeouts; everything else is unavailable.
func Classify(err error) Status {
	if err == nil {
		return StatusOK
	}
	if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
		return StatusTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return StatusTimeout
	}
	return StatusUnavailable
}
