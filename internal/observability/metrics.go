package observability

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxRequestSeries             = 256
	maxMetricPathBytes           = 256
	overflowRequestSeriesKey     = "OTHER /:overflow"
	requestSeriesOverflowCounter = "observability_request_series_overflow_total"
)

type Registry struct {
	startedAt time.Time
	// Hit path is lock-free per series; requestsMu only guards creation (cap).
	requests    sync.Map // map[string]*requestSeries
	requestsMu  sync.Mutex
	seriesCount int // guarded by requestsMu
	// counters is a lock-free map of monotonically increasing counters. The
	// DNS hot path increments several counters per query; a single registry
	// mutex serialized every resolver goroutine behind the same lock.
	counters sync.Map // map[string]*atomic.Int64
}

// requestSeries is the mutable atomic state behind one RequestSummary.
type requestSeries struct {
	count       atomic.Int64
	bytes       atomic.Int64
	totalMillis atomic.Int64
	maxMillis   atomic.Int64
	lastStatus  atomic.Int64
}

func (s *requestSeries) record(statusCode int, bytesWritten int, durationMillis int64) {
	s.count.Add(1)
	s.bytes.Add(int64(bytesWritten))
	s.totalMillis.Add(durationMillis)
	for {
		current := s.maxMillis.Load()
		if durationMillis <= current || s.maxMillis.CompareAndSwap(current, durationMillis) {
			break
		}
	}
	s.lastStatus.Store(int64(statusCode))
}

func (s *requestSeries) snapshot() RequestSummary {
	return RequestSummary{
		Count:               s.count.Load(),
		Bytes:               s.bytes.Load(),
		TotalDurationMillis: s.totalMillis.Load(),
		MaxDurationMillis:   s.maxMillis.Load(),
		LastStatus:          int(s.lastStatus.Load()),
	}
}

type RequestSummary struct {
	Count               int64 `json:"count"`
	Bytes               int64 `json:"bytes"`
	TotalDurationMillis int64 `json:"total_duration_ms"`
	MaxDurationMillis   int64 `json:"max_duration_ms"`
	LastStatus          int   `json:"last_status"`
}

type Snapshot struct {
	StartedAt      string                    `json:"started_at"`
	UptimeSeconds  int64                     `json:"uptime_seconds"`
	RequestSummary map[string]RequestSummary `json:"request_summary"`
	Counters       map[string]int64          `json:"counters,omitempty"`
}

func NewRegistry() *Registry {
	return &Registry{startedAt: time.Now().UTC()}
}

func (r *Registry) Observe(method, path string, statusCode int, bytesWritten int, duration time.Duration) {
	if r == nil {
		return
	}

	method = normalizeMetricMethod(method)
	path = normalizeMetricPath(path, statusCode)
	key := method + " " + path + " " + strconv.Itoa(statusCode)
	durationMillis := duration.Milliseconds()

	if value, ok := r.requests.Load(key); ok {
		value.(*requestSeries).record(statusCode, bytesWritten, durationMillis)
		return
	}

	r.requestsMu.Lock()
	if value, ok := r.requests.Load(key); ok {
		r.requestsMu.Unlock()
		value.(*requestSeries).record(statusCode, bytesWritten, durationMillis)
		return
	}
	if r.seriesCount >= maxRequestSeries-1 {
		key = overflowRequestSeriesKey
		r.IncCounter(requestSeriesOverflowCounter)
		if value, ok := r.requests.Load(key); ok {
			r.requestsMu.Unlock()
			value.(*requestSeries).record(statusCode, bytesWritten, durationMillis)
			return
		}
	}
	series := &requestSeries{}
	r.requests.Store(key, series)
	r.seriesCount++
	r.requestsMu.Unlock()

	series.record(statusCode, bytesWritten, durationMillis)
}

func normalizeMetricMethod(method string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

func normalizeMetricPath(path string, statusCode int) string {
	if path == "" {
		path = "/"
	}
	if len(path) > maxMetricPathBytes {
		return "/:oversized"
	}

	// Internet scanners generate an unbounded set of missing paths. Preserve a
	// dedicated SPA-asset series because it can reveal a stale deployment, but
	// collapse other 404s so attacker-controlled input cannot grow the registry.
	if statusCode == http.StatusNotFound {
		switch {
		case strings.HasPrefix(path, "/app/assets/"):
			return "/app/assets/:missing"
		case strings.HasPrefix(path, "/assets/"):
			return "/assets/:missing"
		default:
			return "/:not-found"
		}
	}

	return path
}

// Snapshot loads each series field atomically; concurrent Observe calls
// can interleave, so a tuple may be slightly inconsistent.
func (r *Registry) Snapshot() Snapshot {
	if r == nil {
		return Snapshot{}
	}

	requestSummary := make(map[string]RequestSummary, 64)
	r.requests.Range(func(key, value any) bool {
		requestSummary[key.(string)] = value.(*requestSeries).snapshot()
		return true
	})

	counters := make(map[string]int64)
	r.counters.Range(func(key, value any) bool {
		counters[key.(string)] = value.(*atomic.Int64).Load()
		return true
	})

	return Snapshot{
		StartedAt:      r.startedAt.Format(time.RFC3339Nano),
		UptimeSeconds:  int64(time.Since(r.startedAt).Seconds()),
		RequestSummary: requestSummary,
		Counters:       counters,
	}
}

func (r *Registry) IncCounter(name string) {
	if r == nil || name == "" {
		return
	}
	r.counter(name).Add(1)
}

// Counter returns one counter without copying the whole registry. Status
// handlers use it on request paths where a full Snapshot would be wasteful.
func (r *Registry) Counter(name string) int64 {
	if r == nil || name == "" {
		return 0
	}
	if value, ok := r.counters.Load(name); ok {
		return value.(*atomic.Int64).Load()
	}
	return 0
}

func (r *Registry) counter(name string) *atomic.Int64 {
	if value, ok := r.counters.Load(name); ok {
		return value.(*atomic.Int64)
	}
	value, _ := r.counters.LoadOrStore(name, new(atomic.Int64))
	return value.(*atomic.Int64)
}
