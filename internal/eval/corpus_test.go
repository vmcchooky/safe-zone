package eval

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCorpusValidation(t *testing.T) {
	valid := Corpus{
		SchemaVersion: 1, Name: "t", Kind: CorpusTruth,
		Cases: []Case{
			{ID: "a", Domain: "example.com", Stratum: "benign", Security: LabelSafe, Confidence: ConfidenceHigh, Policy: PolicyAllow},
			{ID: "b", Domain: "evil.example", Stratum: "malware_phishing", Security: LabelMalicious, Confidence: ConfidenceMedium, Policy: PolicyBlock, Evidence: []string{"community blacklist snapshot 2026-09-01"}},
		},
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid corpus rejected: %v", err)
	}

	duplicate := valid
	duplicate.Cases = append(duplicate.Cases, duplicate.Cases[0])
	if err := duplicate.Validate(); err == nil {
		t.Fatal("duplicate ids must be rejected")
	}

	unproven := valid
	unproven.Cases[1] = Case{ID: "b", Domain: "evil.example", Stratum: "malware_phishing",
		Security: LabelMalicious, Confidence: ConfidenceHigh, Policy: PolicyBlock}
	if err := unproven.Validate(); err == nil {
		t.Fatal("high-confidence malicious without evidence/reviewer/date must be rejected")
	}

	badStratum := valid
	badStratum.Cases[0].Stratum = "nope"
	if err := badStratum.Validate(); err == nil {
		t.Fatal("unknown stratum must be rejected")
	}

	contract := Corpus{
		SchemaVersion: 1, Name: "c", Kind: CorpusContract,
		Cases: []Case{
			{ID: "g", Domain: "gap.test", Stratum: "adversarial", Security: LabelUnknown, Confidence: ConfidenceLow, Policy: PolicyAny, Intent: IntentKnownGap},
		},
	}
	if err := contract.Validate(); err == nil {
		t.Fatal("known_gap without a note must be rejected")
	}
}

func TestGatedExcludesUnknown(t *testing.T) {
	corpus := Corpus{
		SchemaVersion: 1, Name: "t", Kind: CorpusTruth,
		Cases: []Case{
			{ID: "a", Domain: "example.com", Stratum: "benign", Security: LabelSafe, Confidence: ConfidenceHigh, Policy: PolicyAllow},
			{ID: "b", Domain: "mystery.test", Stratum: "malware_phishing", Security: LabelUnknown, Confidence: ConfidenceLow, Policy: PolicyAny},
			{ID: "c", Domain: "soft.test", Stratum: "benign", Security: LabelSafe, Confidence: ConfidenceLow, Policy: PolicyAllow},
		},
	}
	gated := corpus.Gated()
	if len(gated) != 1 || gated[0].ID != "a" {
		t.Fatalf("gated set must hold only high/medium non-unknown, got %+v", gated)
	}
}

// Every corpus must be gated by mise+CI or allowlisted below.
func TestCorpusFilesAreGatedOrAllowlisted(t *testing.T) {
	gated := map[string]bool{
		"corpus.v2.json":           true,
		"corpus.v3.json":           true,
		"corpus-fpguard.v1.json":   true,
		"contract.v1.json":         true,
		"contract-fpguard.v1.json": true,
	}
	allowlisted := map[string]string{
		"corpus.v1.json": "superseded by corpus.v2.json; historical reference only",
	}

	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatalf("read testdata: %v", err)
	}
	seen := make(map[string]bool)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, "expected") {
			continue
		}
		if !strings.HasPrefix(name, "corpus") && !strings.HasPrefix(name, "contract") {
			continue
		}
		seen[name] = true
		if gated[name] {
			continue
		}
		if _, ok := allowlisted[name]; ok {
			continue
		}
		t.Errorf("corpus %s is neither gated (mise/CI) nor allowlisted; wire it into eval:decision or record why it is historical", name)
	}
	for name := range gated {
		if !seen[name] {
			t.Errorf("gated corpus %s is missing from testdata", name)
		}
	}

	for _, gateFile := range []string{"../../mise.toml", "../../.github/workflows/ci.yml"} {
		content, err := os.ReadFile(gateFile)
		if err != nil {
			t.Fatalf("read %s: %v", gateFile, err)
		}
		for name := range gated {
			if !strings.Contains(string(content), "testdata/"+name) {
				t.Errorf("%s does not reference gated corpus %s", gateFile, name)
			}
		}
	}
}

func TestExpectedRequiresReviewSignature(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "expected.json")
	content := `{"schema_version":1,"corpus":"x","corpus_sha256":"y","cases":{}}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadExpected(dir, "expected.json"); err == nil {
		t.Fatal("unsigned expected file must be refused")
	}
}
