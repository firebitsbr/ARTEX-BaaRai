package qaiqrt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Finding is one verified or reviewable fact about a cryptographic use. A
// fingerprint identifies the fact across runs, workers and reports; evidence
// levels distinguish what was observed from what was read or merely stated.
type Finding struct {
	Fingerprint       string            `json:"fingerprint"`
	Verdict           string            `json:"verdict"`
	Title             string            `json:"title"`
	Description       string            `json:"description,omitempty"`
	Scope             FindingScope      `json:"scope"`
	Asset             FindingAsset      `json:"asset"`
	Evidence          []FindingEvidence `json:"evidence,omitempty"`
	EvidenceLevel     string            `json:"evidence_level"`
	OnByDefault       bool              `json:"on_by_default,omitempty"`
	BlastRadius       FindingBlast      `json:"blast_radius,omitempty"`
	Exposure          string            `json:"exposure,omitempty"`
	Control           string            `json:"control,omitempty"`
	Severity          FindingSeverity   `json:"severity"`
	Migration         FindingMigration  `json:"migration,omitempty"`
	RemediationStatus string            `json:"remediation_status"`
	ValidationPlan    []ValidationStep  `json:"validation_plan,omitempty"`
	Related           []string          `json:"related,omitempty"`
	Blockers          []string          `json:"blockers,omitempty"`
	Confidence        string            `json:"confidence,omitempty"`
}

type FindingScope struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Unit string `json:"unit,omitempty"`
}

type FindingAsset struct {
	Family     string `json:"family,omitempty"`
	Algorithm  string `json:"algorithm,omitempty"`
	Function   string `json:"function,omitempty"`
	Parameters string `json:"parameters,omitempty"`
	KeyBits    int    `json:"key_bits,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
}

type FindingEvidence struct {
	Kind   string `json:"kind"`
	Ref    string `json:"ref"`
	Line   int    `json:"line,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type FindingBlast struct {
	Reach       string `json:"reach,omitempty"`
	Description string `json:"description,omitempty"`
}

type FindingSeverity struct {
	Band                string `json:"band"`
	Rationale           string `json:"rationale,omitempty"`
	BaseLevel           string `json:"base_level,omitempty"`
	AdjustedByProfile   bool   `json:"adjusted_by_profile,omitempty"`
	RaisedByBlastRadius bool   `json:"raised_by_blast_radius,omitempty"`
}

type FindingMigration struct {
	Target  string   `json:"target,omitempty"`
	Steps   []string `json:"steps,omitempty"`
	Stopgap string   `json:"stopgap,omitempty"`
}

type ValidationStep struct {
	Check string `json:"check"`
	Owner string `json:"owner,omitempty"`
}

type MergeConflict struct {
	Fingerprint string   `json:"fingerprint"`
	Reason      string   `json:"reason"`
	Sources     []string `json:"sources,omitempty"`
}

type CoverageUnit struct {
	CoverageID string   `json:"coverage_id"`
	Name       string   `json:"name"`
	Status     string   `json:"status"`
	WorkerID   string   `json:"worker_id,omitempty"`
	Reviewed   []string `json:"reviewed,omitempty"`
	Checks     []string `json:"checks,omitempty"`
	Unresolved []string `json:"unresolved,omitempty"`
}

var (
	verdicts        = map[string]bool{"confirmed": true, "needs_validation": true, "rejected": true}
	evidenceLevels  = map[string]bool{"live": true, "code": true, "stated": true, "declared": true}
	remediationOpts = map[string]bool{"open": true, "planned": true, "approved": true, "in_progress": true, "remediated": true, "accepted_risk": true, "blocked": true}
	bands           = map[string]int{"high": 3, "medium": 2, "low": 1}
)

// FingerprintFor builds a stable identifier from the fact itself, never from
// the worker that found it or the order of a run.
func FingerprintFor(scope FindingScope, asset FindingAsset, primary FindingEvidence) string {
	h := sha256.New()
	for _, part := range []string{
		strings.ToLower(scope.Kind), scope.Name, scope.Unit,
		strings.ToLower(asset.Family), strings.ToLower(asset.Algorithm),
		strings.ToLower(asset.Function), asset.Parameters,
		primary.Ref, fmt.Sprint(primary.Line),
	} {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Normalize fills defaults, computes the fingerprint and keeps the record
// inside the documented vocabularies.
func NormalizeFinding(f *Finding) {
	if f.Verdict == "" {
		f.Verdict = "needs_validation"
	}
	if f.EvidenceLevel == "" {
		f.EvidenceLevel = "stated"
	}
	if f.RemediationStatus == "" {
		f.RemediationStatus = "open"
	}
	if f.Confidence == "" {
		f.Confidence = "medium"
	}
	if f.Severity.Band == "" {
		f.Severity.Band = "low"
	}
	if f.Control == "" {
		f.Control = "unknown"
	}
	if f.Fingerprint == "" {
		primary := FindingEvidence{}
		if len(f.Evidence) > 0 {
			primary = f.Evidence[0]
		}
		f.Fingerprint = FingerprintFor(f.Scope, f.Asset, primary)
	}
	sort.SliceStable(f.Evidence, func(i, j int) bool {
		if f.Evidence[i].Ref != f.Evidence[j].Ref {
			return f.Evidence[i].Ref < f.Evidence[j].Ref
		}
		return f.Evidence[i].Line < f.Evidence[j].Line
	})
	if f.Verdict == "needs_validation" && len(f.ValidationPlan) == 0 && f.Title != "" {
		f.ValidationPlan = append(f.ValidationPlan, ValidationStep{Check: "Confirm " + f.Title + " on the running system or with the owning team"})
	}
}

// ValidateFindings returns human-readable errors. It rejects private-key
// material in any text field, duplicate fingerprints and invalid vocabularies.
func ValidateFindings(list []Finding) []string {
	var errs []string
	seen := map[string]bool{}
	for i := range list {
		f := list[i]
		if f.Fingerprint == "" || seen[f.Fingerprint] {
			errs = append(errs, fmt.Sprintf("finding %d: missing or duplicate fingerprint", i))
		}
		seen[f.Fingerprint] = true
		if !verdicts[f.Verdict] {
			errs = append(errs, fmt.Sprintf("finding %s: invalid verdict %q", f.Fingerprint, f.Verdict))
		}
		if !evidenceLevels[f.EvidenceLevel] {
			errs = append(errs, fmt.Sprintf("finding %s: invalid evidence level %q", f.Fingerprint, f.EvidenceLevel))
		}
		if !remediationOpts[f.RemediationStatus] {
			errs = append(errs, fmt.Sprintf("finding %s: invalid remediation status %q", f.Fingerprint, f.RemediationStatus))
		}
		if bands[f.Severity.Band] == 0 && f.Verdict == "confirmed" {
			errs = append(errs, fmt.Sprintf("finding %s: invalid severity band %q", f.Fingerprint, f.Severity.Band))
		}
		if strings.TrimSpace(f.Title) == "" {
			errs = append(errs, fmt.Sprintf("finding %s: empty title", f.Fingerprint))
		}
		for _, text := range []string{f.Description, f.Severity.Rationale, f.Migration.Stopgap} {
			if strings.Contains(strings.ToUpper(text), "PRIVATE KEY") {
				errs = append(errs, fmt.Sprintf("finding %s: key material must not be stored", f.Fingerprint))
			}
		}
		for _, e := range f.Evidence {
			if strings.Contains(strings.ToUpper(e.Detail), "PRIVATE KEY") {
				errs = append(errs, fmt.Sprintf("finding %s: key material must not be stored", f.Fingerprint))
			}
		}
	}
	return errs
}

// MergeFindings folds results from several workers into one list. The same
// fact becomes one record with every evidence location; disagreeing
// classifications become conflicts for a fresh verifier instead of being
// silently dropped.
func MergeFindings(groups [][]Finding, prior []Finding) ([]Finding, []MergeConflict) {
	byID := map[string]*Finding{}
	order := []string{}
	conflicts := []MergeConflict{}
	add := func(f Finding, source string) {
		NormalizeFinding(&f)
		if existing, ok := byID[f.Fingerprint]; ok {
			if existing.Verdict != f.Verdict || existing.Asset.Family != f.Asset.Family ||
				existing.Asset.Function != f.Asset.Function {
				conflicts = append(conflicts, MergeConflict{
					Fingerprint: f.Fingerprint, Reason: "disagreeing verdict or classification",
					Sources: []string{source},
				})
				return
			}
			seen := map[string]bool{}
			for _, e := range existing.Evidence {
				seen[fmt.Sprint(e.Kind, e.Ref, e.Line)] = true
			}
			for _, e := range f.Evidence {
				k := fmt.Sprint(e.Kind, e.Ref, e.Line)
				if !seen[k] {
					existing.Evidence = append(existing.Evidence, e)
					seen[k] = true
				}
			}
			for _, rel := range f.Related {
				if !contains(existing.Related, rel) {
					existing.Related = append(existing.Related, rel)
				}
			}
			return
		}
		cp := f
		byID[cp.Fingerprint] = &cp
		order = append(order, cp.Fingerprint)
	}
	for _, f := range prior {
		add(f, "prior")
	}
	for gi, group := range groups {
		for _, f := range group {
			add(f, fmt.Sprintf("worker-%d", gi))
		}
	}
	out := make([]Finding, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	sortFindings(out)
	sort.SliceStable(conflicts, func(i, j int) bool { return conflicts[i].Fingerprint < conflicts[j].Fingerprint })
	return out, conflicts
}

func contains(list []string, value string) bool {
	for _, v := range list {
		if v == value {
			return true
		}
	}
	return false
}

func sortFindings(list []Finding) {
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Verdict != list[j].Verdict {
			return list[i].Verdict == "confirmed"
		}
		if bands[list[i].Severity.Band] != bands[list[j].Severity.Band] {
			return bands[list[i].Severity.Band] > bands[list[j].Severity.Band]
		}
		return list[i].Fingerprint < list[j].Fingerprint
	})
}

// ValidateCoverageLedger checks that every unit has a state and that no unit is
// assigned to two workers.
func ValidateCoverageLedger(ledger []CoverageUnit) []string {
	var errs []string
	assigned := map[string]string{}
	for _, u := range ledger {
		if u.CoverageID == "" {
			errs = append(errs, "coverage unit without id")
		}
		if u.Status == "" {
			errs = append(errs, "coverage unit "+u.CoverageID+" without status")
		}
		if u.WorkerID != "" {
			if prev, ok := assigned[u.CoverageID]; ok && prev != u.WorkerID {
				errs = append(errs, "coverage unit "+u.CoverageID+" assigned to two workers")
			}
			assigned[u.CoverageID] = u.WorkerID
		}
	}
	return errs
}

// ApplyThreatProfile adjusts severity ordering without changing the facts.
// The harvest-first profile lowers signature urgency; accelerated keeps the
// baseline bands.
func ApplyThreatProfile(list []Finding, profile string) {
	if profile != "harvest-first" {
		return
	}
	for i := range list {
		f := &list[i]
		if f.Verdict != "confirmed" || f.Asset.Function != "signature" || f.Severity.Band != "high" {
			continue
		}
		if f.Severity.BaseLevel == "" {
			f.Severity.BaseLevel = "high"
		}
		f.Severity.Band = "medium"
		f.Severity.AdjustedByProfile = true
	}
	sortFindings(list)
}
