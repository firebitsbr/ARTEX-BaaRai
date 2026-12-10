package qaiqrt

import (
	"strings"
	"testing"
)

func TestCBOMFromFindings(t *testing.T) {
	f := sampleFinding()
	NormalizeFinding(&f)
	f.Asset.Algorithm = "ML-KEM-768"
	f.Asset.Family = "hybrid"
	f.Asset.Function = "key_exchange"
	f.Asset.Parameters = "768"
	NormalizeFinding(&f)
	bom := BuildCBOMFromFindings([]Finding{f}, "test system")
	if bom["bomFormat"] != "CycloneDX" || bom["specVersion"] != "1.6" {
		t.Fatalf("wrong BOM header: %v", bom["bomFormat"])
	}
	components, ok := bom["components"].([]any)
	if !ok || len(components) != 1 {
		t.Fatalf("components = %v", bom["components"])
	}
	comp := components[0].(map[string]any)
	props := comp["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
	if props["nistQuantumSecurityLevel"] != 3 || props["primitive"] != "key-agreement" {
		t.Fatalf("wrong crypto properties: %+v", props)
	}
	occ := comp["evidence"].(map[string]any)["occurrences"].([]any)
	if len(occ) != 1 || !strings.Contains(occ[0].(map[string]any)["location"].(string), "src/crypto.py:12") {
		t.Fatalf("occurrences = %+v", occ)
	}
}

func TestCBOMSkipsUnconfirmedFindings(t *testing.T) {
	f := sampleFinding()
	f.Verdict = "needs_validation"
	NormalizeFinding(&f)
	bom := BuildCBOMFromFindings([]Finding{f}, "test")
	components := bom["components"].([]any)
	if len(components) != 0 {
		t.Fatalf("unconfirmed finding exported: %+v", components)
	}
}

func TestReportSections(t *testing.T) {
	f := sampleFinding()
	f.Verdict = "needs_validation"
	f.ValidationPlan = []ValidationStep{{Check: "Test the live endpoint", Owner: "platform"}}
	NormalizeFinding(&f)
	out := MarkdownReportWithFindings(nil, nil, []Finding{f}, []CoverageUnit{{CoverageID: "repo/app", Name: "app", Status: "reviewed"}})
	for _, want := range []string{"## Needs validation", "Test the live endpoint", "## Remediation plan", "## Coverage", "app"} {
		if !strings.Contains(out, want) {
			t.Fatalf("report missing %q:\n%s", want, out)
		}
	}
}
