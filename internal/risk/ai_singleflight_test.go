package risk

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"safe-zone/internal/ai"
	"safe-zone/internal/analysis"
)

// Regression (algorithm audit): every concurrent analysis of the same
// suspicious domain fired its own provider call — no coalescing on the
// LOOKUP→ML→AI path, so a hot domain multiplied Gemini/Ollama spend by
// concurrency. Concurrent identical refinements share one provider call.
func TestRefineWithAICoalescesConcurrentCalls(t *testing.T) {
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(300 * time.Millisecond)
		resp := map[string]any{
			"candidates": []map[string]any{
				{"content": map[string]any{
					"parts": []map[string]any{{"text": `{"verdict":"SAFE","confidence":0.9}`}},
				}},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	svc := &Service{}
	svc.ai = ai.NewClient(ai.Config{
		Provider:      "gemini",
		GeminiBaseURL: server.URL,
		GeminiAPIKey:  "test-key",
		GeminiTimeout: 5 * time.Second,
	})

	current := analysis.Result{
		Domain:     "coalesce-ai.test",
		Verdict:    analysis.VerdictSuspicious,
		Score:      50,
		Confidence: 0.6,
		Reasons:    []string{"test"},
	}

	const goroutines = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_ = svc.refineWithAI(context.Background(), current)
		}()
	}
	close(start)
	wg.Wait()

	if got := hits.Load(); got != 1 {
		t.Fatalf("provider calls = %d, want 1 coalesced call", got)
	}
}
