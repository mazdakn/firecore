// Package lint implements static analysis, security checks, and workload-aware
// linting for compiled firecore network policies.
package lint

import (
	"fmt"
	"strings"

	"github.com/mazdakn/firecore"
)

// Severity classifies the importance of a lint Diagnostic.
type Severity string

const (
	SeverityError   Severity = "error"
	SeverityWarning Severity = "warning"
	SeverityInfo    Severity = "info"
)

// ParseSeverity parses a severity level ("error", "warning", "info").
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "error":
		return SeverityError, nil
	case "warning", "warn":
		return SeverityWarning, nil
	case "info", "note":
		return SeverityInfo, nil
	default:
		return "", fmt.Errorf("unknown severity %q (supported: error, warning, info)", s)
	}
}

// Rank returns a numeric precedence for comparing severities (higher is more severe).
func (s Severity) Rank() int {
	switch s {
	case SeverityError:
		return 3
	case SeverityWarning:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Location identifies the policy IR object to which a Diagnostic applies.
type Location struct {
	Tier    string `json:"tier,omitempty"`
	Policy  string `json:"policy,omitempty"`
	Rule    string `json:"rule,omitempty"`
	SetKind string `json:"set_kind,omitempty"`
	SetName string `json:"set_name,omitempty"`
	Field   string `json:"field,omitempty"`
}

// String renders a concise human-readable location string.
func (l Location) String() string {
	var parts []string
	if l.Tier != "" {
		parts = append(parts, "tier:"+l.Tier)
	}
	if l.Policy != "" {
		parts = append(parts, "policy:"+l.Policy)
	}
	if l.Rule != "" {
		parts = append(parts, "rule:"+l.Rule)
	}
	if l.SetName != "" {
		if l.SetKind != "" {
			parts = append(parts, l.SetKind+":"+l.SetName)
		} else {
			parts = append(parts, "set:"+l.SetName)
		}
	}
	if l.Field != "" {
		parts = append(parts, "field:"+l.Field)
	}
	if len(parts) == 0 {
		return "engine"
	}
	return strings.Join(parts, "/")
}

// RelatedLocation links a Diagnostic to another relevant policy object (such as
// the earlier rule that shadows the reported rule).
type RelatedLocation struct {
	Message  string              `json:"message"`
	Location Location            `json:"location"`
	Source   *firecore.SourceRef `json:"source,omitempty"`
}

// Diagnostic represents a single lint finding.
type Diagnostic struct {
	RuleID      string              `json:"rule_id"`
	RuleName    string              `json:"rule_name"`
	Category    string              `json:"category"`
	Severity    Severity            `json:"severity"`
	Message     string              `json:"message"`
	Remediation string              `json:"remediation,omitempty"`
	Location    Location            `json:"location"`
	Source      *firecore.SourceRef `json:"source,omitempty"`
	Related     []RelatedLocation   `json:"related,omitempty"`
}

// Summary aggregates diagnostic counts by severity.
type Summary struct {
	Total    int `json:"total"`
	Errors   int `json:"errors"`
	Warnings int `json:"warnings"`
	Infos    int `json:"infos"`
}

// Report is the structured output of Linter.Analyze.
type Report struct {
	EngineName  string       `json:"engine_name"`
	Summary     Summary      `json:"summary"`
	Diagnostics []Diagnostic `json:"diagnostics"`
}

// HasErrors reports whether the report contains at least one Error diagnostic.
func (r *Report) HasErrors() bool {
	return r != nil && r.Summary.Errors > 0
}

// HasSeverityAtLeast reports whether any diagnostic meets or exceeds minSev.
func (r *Report) HasSeverityAtLeast(minSev Severity) bool {
	if r == nil {
		return false
	}
	for _, d := range r.Diagnostics {
		if d.Severity.Rank() >= minSev.Rank() {
			return true
		}
	}
	return false
}

// RuleMeta describes a built-in lint rule.
type RuleMeta struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Category        string   `json:"category"`
	DefaultSeverity Severity `json:"default_severity"`
	Description     string   `json:"description"`
}

// Workload represents an endpoint/pod/service in an optional cluster inventory
// used for context-aware lint rules (FC301, FC302).
type Workload struct {
	Name       string            `json:"name"`
	Namespace  string            `json:"namespace,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	NamedPorts map[string]uint16 `json:"named_ports,omitempty"`
}

// EffectiveLabels returns a LabelLookup map including the workload's Namespace
// under the canonical "k8s.io/namespace" key if not already present.
func (w Workload) EffectiveLabels() firecore.MapLabels {
	out := make(firecore.MapLabels, len(w.Labels)+1)
	for k, v := range w.Labels {
		out[k] = v
	}
	if w.Namespace != "" {
		if _, exists := out["k8s.io/namespace"]; !exists {
			out["k8s.io/namespace"] = w.Namespace
		}
	}
	return out
}

// Inventory supplies optional workload topology context to the Linter.
type Inventory struct {
	Workloads []Workload `json:"workloads,omitempty"`
}

// Options configures Linter behavior.
type Options struct {
	// EnableRules, if non-empty, restricts analysis to only these rule IDs or names.
	EnableRules []string
	// DisableRules excludes these rule IDs or names from the report.
	DisableRules []string
	// SeverityOverrides overrides the default severity for specific rule IDs or names.
	SeverityOverrides map[string]Severity
	// MinSeverity filters out diagnostics strictly below this severity.
	MinSeverity Severity
	// BroadPortThreshold controls FC205 (defaults to 1000 ports if <= 0).
	BroadPortThreshold int
	// Inventory enables workload-aware checks (FC301, FC302) when non-nil.
	Inventory *Inventory
}
