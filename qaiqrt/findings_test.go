package qaiqrt

import "testing"

func sampleFinding() Finding {
	return Finding{
		Verdict: "confirmed", Title: "RSA key wrapping in the deployment path",
		Scope:         FindingScope{Kind: "repository", Name: "app"},
		Asset:         FindingAsset{Family: "rsa", Algorithm: "RSA-2048", Function: "key_wrap"},
		Evidence:      []FindingEvidence{{Kind: "code", Ref: "src/crypto.py", Line: 12}},
		EvidenceLevel: "code", Severity: FindingSeverity{Band: "high", Rationale: "default-path confidentiality"},
	}
}

func TestFingerprintStableAcrossCopies(t *testing.T) {
	a, b := sampleFinding(), sampleFinding()
	NormalizeFinding(&a)
	NormalizeFinding(&b)
	if a.Fingerprint == "" || a.Fingerprint != b.Fingerprint {
		t.Fatalf("fingerprints differ: %q vs %q", a.Fingerprint, b.Fingerprint)
	}
	b.Scope.Name = "other"
	b.Fingerprint = ""
	NormalizeFinding(&b)
	if a.Fingerprint == b.Fingerprint {
		t.Fatal("scope change must change the fingerprint")
	}
}

func TestValidateFindingsRejectsBadRecords(t *testing.T) {
	f := sampleFinding()
	NormalizeFinding(&f)
	if errs := ValidateFindings([]Finding{f}); len(errs) != 0 {
		t.Fatalf("valid finding rejected: %v", errs)
	}
	bad := f
	bad.Description = "-----BEGIN RSA PRIVATE KEY-----"
	if errs := ValidateFindings([]Finding{bad}); len(errs) == 0 {
		t.Fatal("key material must be rejected")
	}
	dup := f
	if errs := ValidateFindings([]Finding{f, dup}); len(errs) == 0 {
		t.Fatal("duplicate fingerprint must be rejected")
	}
}

func TestMergeFindingsDeduplicatesAndReportsConflicts(t *testing.T) {
	a, b := sampleFinding(), sampleFinding()
	NormalizeFinding(&a)
	NormalizeFinding(&b)
	b.Evidence = append(b.Evidence, FindingEvidence{Kind: "code", Ref: "deploy/nginx.conf", Line: 4})
	merged, conflicts := MergeFindings([][]Finding{{a}, {b}}, nil)
	if len(merged) != 1 || len(merged[0].Evidence) != 2 || len(conflicts) != 0 {
		t.Fatalf("merge = %d findings, %d evidence, %d conflicts", len(merged), len(merged[0].Evidence), len(conflicts))
	}
	c := sampleFinding()
	c.Asset.Function = "signature"
	NormalizeFinding(&c)
	c.Fingerprint = a.Fingerprint // same fact ID, disagreeing classification
	_, conflicts = MergeFindings([][]Finding{{a}, {c}}, nil)
	if len(conflicts) != 1 {
		t.Fatalf("disagreement must become a conflict, got %d", len(conflicts))
	}
}

func TestThreatProfileHarvestFirst(t *testing.T) {
	f := sampleFinding()
	f.Asset.Function = "signature"
	NormalizeFinding(&f)
	list := []Finding{f}
	ApplyThreatProfile(list, "harvest-first")
	if list[0].Severity.Band != "medium" || !list[0].Severity.AdjustedByProfile || list[0].Severity.BaseLevel != "high" {
		t.Fatalf("profile not applied: %+v", list[0].Severity)
	}
}

func TestCoverageLedgerValidation(t *testing.T) {
	ledger := []CoverageUnit{{CoverageID: "repo/app", Status: "reviewed", WorkerID: "w1"}}
	if errs := ValidateCoverageLedger(ledger); len(errs) != 0 {
		t.Fatalf("valid ledger rejected: %v", errs)
	}
	ledger = append(ledger, CoverageUnit{CoverageID: "repo/app", Status: "pending", WorkerID: "w2"})
	if errs := ValidateCoverageLedger(ledger); len(errs) == 0 {
		t.Fatal("two workers on one unit must be rejected")
	}
}
