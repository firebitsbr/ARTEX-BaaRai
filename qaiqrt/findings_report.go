package qaiqrt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// BuildCBOMFromFindings exports confirmed records as a CycloneDX
// cryptographic bill of materials. One component represents one distinct
// algorithm/function pair; every place it was seen is kept as an occurrence.
func BuildCBOMFromFindings(findings []Finding, name string) map[string]any {
	components := []any{}
	services := []any{}
	byKey := map[string]map[string]any{}
	serviceRefs := map[string]bool{}
	for _, f := range findings {
		if f.Verdict != "confirmed" {
			continue
		}
		if f.Scope.Kind == "vendor" {
			ref := "vendor/" + slugForCBOM(f.Scope.Name)
			if !serviceRefs[ref] {
				serviceRefs[ref] = true
				services = append(services, map[string]any{
					"bom-ref": ref, "name": f.Scope.Name,
					"properties": cbomProperties(map[string]string{
						"qrt.evidence_level": f.EvidenceLevel,
						"qrt.control":        f.Control,
					}),
				})
			}
		}
		key := strings.ToLower(strings.Join([]string{f.Asset.Family, f.Asset.Algorithm, f.Asset.Parameters, f.Asset.Function}, "|"))
		comp, ok := byKey[key]
		if !ok {
			props := map[string]any{
				"primitive":       findingPrimitive(f.Asset),
				"cryptoFunctions": findingCryptoFunctions(f.Asset.Function),
			}
			if f.Asset.Parameters != "" {
				props["parameterSetIdentifier"] = f.Asset.Parameters
			}
			if level, ok := nistQuantumLevel(f.Asset.Algorithm + " " + f.Asset.Parameters); ok {
				props["nistQuantumSecurityLevel"] = level
			}
			comp = map[string]any{
				"type":        "cryptographic-asset",
				"bom-ref":     "crypto/algorithm/" + slugForCBOM(key),
				"name":        f.Asset.Algorithm,
				"description": f.Title,
				"cryptoProperties": map[string]any{
					"assetType": "algorithm", "algorithmProperties": props,
				},
				"evidence":   map[string]any{"occurrences": []any{}},
				"properties": []any{},
			}
			byKey[key] = comp
		}
		occurrences := comp["evidence"].(map[string]any)["occurrences"].([]any)
		for _, e := range f.Evidence {
			loc := e.Ref
			if e.Line > 0 {
				loc = fmt.Sprintf("%s:%d", e.Ref, e.Line)
			}
			if f.Scope.Kind == "repository" && e.Kind != "live" {
				loc = f.Scope.Name + ":" + loc
			}
			occurrences = append(occurrences, map[string]any{
				"location": loc, "kind": e.Kind, "fingerprint": f.Fingerprint,
			})
		}
		comp["evidence"].(map[string]any)["occurrences"] = occurrences
		comp["properties"] = append(comp["properties"].([]any), cbomProperties(map[string]string{
			"qrt.fingerprint":    f.Fingerprint,
			"qrt.evidence_level": f.EvidenceLevel,
			"qrt.blast_radius":   f.BlastRadius.Reach,
			"qrt.control":        f.Control,
			"qrt.severity":       f.Severity.Band,
		})...)
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		components = append(components, byKey[k])
	}
	h := sha256.Sum256([]byte(strings.Join(keys, "\x00")))
	suffix := hex.EncodeToString(h[:])
	if name == "" {
		name = "inventoried system"
	}
	bom := map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"serialNumber": "urn:uuid:" + suffix[0:8] + "-" + suffix[8:12] + "-" + suffix[12:16] + "-" + suffix[16:20] + "-" + suffix[20:32],
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools": []any{map[string]any{
				"vendor": "ARTEX", "name": "QUARTEX finding inventory", "version": "1",
			}},
			"component": map[string]any{"type": "application", "bom-ref": "qrt:inventory", "name": name},
		},
		"components": components,
	}
	if len(services) > 0 {
		bom["services"] = services
	}
	return bom
}

func findingPrimitive(a FindingAsset) string {
	hay := strings.ToLower(a.Function + " " + a.Family)
	switch {
	case strings.Contains(hay, "key_exchange"), strings.Contains(hay, "agreement"):
		return "key-agreement"
	case strings.Contains(hay, "wrap"), strings.Contains(hay, "encapsulat"):
		return "key-encapsulation"
	case strings.Contains(hay, "signature"), strings.Contains(hay, "sign"):
		return "signature"
	case strings.Contains(hay, "hash"):
		return "hash"
	case strings.Contains(hay, "encrypt"), strings.Contains(hay, "confidential"):
		return "block-cipher"
	default:
		return "other"
	}
}

func findingCryptoFunctions(function string) []string {
	switch strings.ToLower(function) {
	case "key_exchange", "key_agreement":
		return []string{"keyExchange"}
	case "key_wrap", "key_encapsulation":
		return []string{"keyWrapping", "keyEncapsulation"}
	case "signature":
		return []string{"signature", "verification"}
	case "hash":
		return []string{"hash"}
	case "encryption_at_rest", "encryption":
		return []string{"encryption", "decryption"}
	default:
		return []string{"unknown"}
	}
}

func nistQuantumLevel(text string) (int, bool) {
	t := strings.ToLower(text)
	for _, pair := range [][]any{
		{"ml-kem-512", 1}, {"mlkem512", 1}, {"ml-kem-768", 3}, {"mlkem768", 3},
		{"ml-kem-1024", 5}, {"mlkem1024", 5}, {"ml-dsa-44", 2}, {"mldsa44", 2},
		{"ml-dsa-65", 3}, {"mldsa65", 3}, {"ml-dsa-87", 5}, {"mldsa87", 5},
		{"aes-128", 1}, {"aes128", 1}, {"aes-256", 5}, {"aes256", 5},
	} {
		if strings.Contains(t, pair[0].(string)) {
			return pair[1].(int), true
		}
	}
	return 0, false
}

func slugForCBOM(text string) string {
	text = strings.ToLower(text)
	var b strings.Builder
	dash := false
	for _, r := range text {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
			continue
		}
		if !dash && b.Len() > 0 {
			b.WriteRune('-')
			dash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// RenderNeedsValidation lists facts that could not be established, with the
// exact check that would settle each one.
func RenderNeedsValidation(findings []Finding) string {
	var pending []Finding
	for _, f := range findings {
		if f.Verdict == "needs_validation" {
			pending = append(pending, f)
		}
	}
	if len(pending) == 0 {
		return "## Needs validation\n\nNo unresolved facts.\n\n"
	}
	var b strings.Builder
	b.WriteString("## Needs validation\n\n")
	b.WriteString("| Fact | Location | Check | Owner |\n|---|---|---|---|\n")
	for _, f := range pending {
		checks, owner := "-", "-"
		if len(f.ValidationPlan) > 0 {
			checks = strings.ReplaceAll(f.ValidationPlan[0].Check, "|", "\\|")
			owner = f.ValidationPlan[0].Owner
			if owner == "" {
				owner = "-"
			}
		}
		loc := f.Scope.Name
		if len(f.Evidence) > 0 {
			loc += ":" + f.Evidence[0].Ref
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s |\n",
			mdCell(f.Title), mdCell(loc), checks, mdCell(owner)))
	}
	b.WriteString("\n")
	return b.String()
}

// RenderRemediationPlan lists work items with verification and rollback. It
// never includes key material or credentials.
func RenderRemediationPlan(findings []Finding) string {
	var b strings.Builder
	b.WriteString("## Remediation plan\n\n")
	b.WriteString("| Item | Target | Status | Steps | Verification |\n|---|---|---|---|---|\n")
	any := false
	for _, f := range findings {
		if f.Verdict == "rejected" || f.RemediationStatus == "remediated" {
			continue
		}
		any = true
		steps := strings.Join(f.Migration.Steps, "; ")
		if steps == "" {
			steps = "-"
		}
		verification := "Review the change and confirm the affected readers still accept old data."
		if f.Migration.Stopgap != "" {
			verification += " Stopgap: " + mdCell(f.Migration.Stopgap) + "."
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s |\n",
			mdCell(f.Title), mdCell(f.Migration.Target), mdCell(f.RemediationStatus),
			mdCell(steps), verification))
	}
	if !any {
		b.WriteString("| - | - | - | No open work items | - |\n")
	}
	b.WriteString("\n")
	return b.String()
}

// RenderCoverageLedger records what was examined and what was not.
func RenderCoverageLedger(ledger []CoverageUnit) string {
	var b strings.Builder
	b.WriteString("## Coverage\n\n")
	b.WriteString("| Unit | Status | Worker | Unresolved |\n|---|---|---|---|\n")
	for _, u := range ledger {
		worker := u.WorkerID
		if worker == "" {
			worker = "-"
		}
		unresolved := strings.Join(u.Unresolved, "; ")
		if unresolved == "" {
			unresolved = "-"
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s |\n",
			mdCell(u.Name), mdCell(u.Status), mdCell(worker), mdCell(unresolved)))
	}
	b.WriteString("\n")
	return b.String()
}

// MarkdownReportWithFindings adds validation, remediation and coverage
// sections to the standard report.
func MarkdownReportWithFindings(g *Graph, run *RunResult, findings []Finding, ledger []CoverageUnit) string {
	out := MarkdownReport(g, run)
	if len(findings) > 0 {
		out += "\n" + RenderNeedsValidation(findings) + "\n" + RenderRemediationPlan(findings)
	}
	if len(ledger) > 0 {
		out += "\n" + RenderCoverageLedger(ledger)
	}
	return out
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	if s == "" {
		return "-"
	}
	return s
}
