package osint

import (
	"testing"
)

// M2: the evidence cache key must scope the producer configuration, so a
// source/trust-list change cannot reuse reports fetched under another one.
func TestEvidenceCacheKeyScopesConfig(t *testing.T) {
	a := NewService(Options{Enabled: true, Sources: []string{"https://a.test/warn"}})
	b := NewService(Options{Enabled: true, Sources: []string{"https://b.test/warn"}})
	c := NewService(Options{Enabled: true, Sources: []string{"https://a.test/warn"}})

	if a.evidenceCacheKey("evil.example") == b.evidenceCacheKey("evil.example") {
		t.Fatal("different source sets must produce different cache keys")
	}
	if a.evidenceCacheKey("evil.example") != c.evidenceCacheKey("evil.example") {
		t.Fatal("identical configs must produce identical cache keys")
	}
	if a.evidenceCacheKey("evil.example") == a.evidenceCacheKey("other.example") {
		t.Fatal("different domains must produce different cache keys")
	}
}

// Regression (algorithm audit): the key scoped sources+trusted combined,
// so Sources=[a],Trusted=[b] collided with Sources=[b],Trusted=[a]; and
// the role classifier — which decides the 0.6x confidence cut and victim
// suppression — was not scoped at all, so enabling/disabling AI role
// classification reused evidence computed under the other regime.
func TestEvidenceCacheKeyScopesSectionsAndRoleClassifier(t *testing.T) {
	// Same material, different section assignment: A treats "shared.test"
	// as a source only, B as trusted only — the combined-hash collision.
	swapA := NewService(Options{Enabled: true, Sources: []string{"shared.test"}, TrustedDomains: []string{"other.test"}})
	swapB := NewService(Options{Enabled: true, Sources: []string{"other.test"}, TrustedDomains: []string{"shared.test"}})
	if swapA.evidenceCacheKey("evil.example") == swapB.evidenceCacheKey("evil.example") {
		t.Fatal("sources/trusted section swap must produce different cache keys")
	}

	noClassifier := NewService(Options{Enabled: true, Sources: []string{"https://a.test/warn"}})
	withClassifier := NewService(Options{Enabled: true, Sources: []string{"https://a.test/warn"}, RoleClassifier: &stubRoleClassifier{enabled: true}})
	if noClassifier.evidenceCacheKey("evil.example") == withClassifier.evidenceCacheKey("evil.example") {
		t.Fatal("enabling a role classifier must change the cache key")
	}

	disabledClassifier := NewService(Options{Enabled: true, Sources: []string{"https://a.test/warn"}, RoleClassifier: &stubRoleClassifier{enabled: false}})
	if noClassifier.evidenceCacheKey("evil.example") != disabledClassifier.evidenceCacheKey("evil.example") {
		t.Fatal("a disabled classifier is heuristic-only like nil and must share the key")
	}

	privateOK := NewService(Options{Enabled: true, Sources: []string{"https://a.test/warn"}, AllowPrivateSources: true})
	if noClassifier.evidenceCacheKey("evil.example") == privateOK.evidenceCacheKey("evil.example") {
		t.Fatal("AllowPrivateSources must change the cache key")
	}
}
