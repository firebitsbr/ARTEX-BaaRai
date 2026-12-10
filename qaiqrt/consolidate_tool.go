package qaiqrt

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
)

// toolConsolidate merges findings from several workers into one inventory and
// renders the CBOM and report. It is read-only with respect to stored tasks:
// nothing is written to the database by this tool.
func (e *Engine) toolConsolidate() actool.CoreTool {
	return qrtTool("qaiqrt_consolidate",
		"Merge cryptographic inventory records from several sources into one deduplicated list, validate them, apply a threat profile, and render a CBOM plus validation/remediation report. Read-only; no findings are stored.",
		qrtSchema(map[string]any{
			"groups":         map[string]any{"type": "array", "description": "list of finding lists, one per source", "items": map[string]any{"type": "array", "items": map[string]any{"type": "object"}}},
			"prior":          map[string]any{"type": "array", "description": "findings from a previous inventory", "items": map[string]any{"type": "object"}},
			"ledger":         map[string]any{"type": "array", "description": "coverage units", "items": map[string]any{"type": "object"}},
			"threat_profile": qrtStr("accelerated (default) or harvest-first"),
			"name":           qrtStr("name of the inventoried system for the CBOM"),
		}), true, func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var args struct {
				Groups        [][]Finding    `json:"groups"`
				Prior         []Finding      `json:"prior"`
				Ledger        []CoverageUnit `json:"ledger"`
				ThreatProfile string         `json:"threat_profile"`
				Name          string         `json:"name"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			findings, conflicts := MergeFindings(args.Groups, args.Prior)
			ApplyThreatProfile(findings, args.ThreatProfile)
			errs := append(ValidateFindings(findings), ValidateCoverageLedger(args.Ledger)...)
			out := map[string]any{
				"findings": findings, "conflicts": conflicts, "validation_errors": errs,
				"cbom":   BuildCBOMFromFindings(findings, args.Name),
				"report": MarkdownReportWithFindings(nil, nil, findings, args.Ledger),
			}
			return qrtJSON(out)
		})
}
