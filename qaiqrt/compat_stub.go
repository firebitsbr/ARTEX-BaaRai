// Temporary compile shims for the qaiqrt core PR. The real types and
// implementations land in qdt.go/cbom.go/dynamic.go in the next PR of
// this stack, which removes this file so the final tree is identical.
package qaiqrt

import (
	"context"
	"encoding/json"
)

type DynamicOptions struct {
	Mode            string              `json:"mode,omitempty"`
	Periods         int                 `json:"periods"`
	PeriodLabel     string              `json:"period_label"`
	BudgetPerPeriod float64             `json:"budget_per_period"`
	RiskGrowth      float64             `json:"risk_growth"`
	Discount        float64             `json:"discount"`
	Penalty         float64             `json:"penalty"`
	MaxCandidates   int                 `json:"max_candidates"`
	Vendor          string              `json:"vendor,omitempty"`
	Backend         string              `json:"backend,omitempty"`
	Shots           int                 `json:"shots,omitempty"`
	Precedence      map[string][]string `json:"precedence,omitempty"`
	WaveHints       map[string]int      `json:"wave_hints,omitempty"`
}

type DynamicEntry struct {
	CandidateKey string  `json:"candidate_key"`
	Title        string  `json:"title"`
	Period       int     `json:"period"`
	Cost         float64 `json:"cost"`
	Benefit      float64 `json:"benefit"`
	Value        float64 `json:"value"`
	WaveHint     int     `json:"wave_hint,omitempty"`
}

type DynamicRun struct {
	ID         int64               `json:"id"`
	GraphID    int64               `json:"graph_id"`
	QRTRunID   int64               `json:"qrt_run_id,omitempty"`
	QDTRunID   int64               `json:"qdt_run_id,omitempty"`
	TaskID     int64               `json:"task_id"`
	Options    DynamicOptions      `json:"options"`
	Periods    map[string][]string `json:"periods"`
	BudgetUsed map[string]float64  `json:"budget_used"`
	Entries    []DynamicEntry      `json:"entries"`
	Score      map[string]float64  `json:"score"`
	Solver     string              `json:"solver"`
	Vendor     string              `json:"vendor,omitempty"`
	Backend    string              `json:"backend,omitempty"`
	Warning    string              `json:"warning,omitempty"`
	Problem    json.RawMessage     `json:"problem,omitempty"`
	Result     json.RawMessage     `json:"result,omitempty"`
	CreatedAt  string              `json:"created_at"`
}

type DynamicSummary struct {
	ID        int64   `json:"id"`
	GraphID   int64   `json:"graph_id"`
	TaskID    int64   `json:"task_id"`
	Periods   int     `json:"periods"`
	Value     float64 `json:"value"`
	Solver    string  `json:"solver"`
	CreatedAt string  `json:"created_at"`
}

type DynamicPlan struct {
	Periods map[string][]string
	Value   float64
}

func ComputeQDT(*Graph, *RunResult, QDTInput) *QDTRun      { return nil }
func BuildCBOM(*Graph, *RunResult, *QDTRun) map[string]any { return nil }
func DynamicMarkdown(*DynamicRun) string                   { return "" }
func (*Engine) OptimizeDynamic(context.Context, *Graph, *RunResult, *QDTRun, DynamicOptions) (*DynamicRun, error) {
	return nil, nil
}
