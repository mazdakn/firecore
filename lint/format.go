package lint

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/mazdakn/firecore"
)

// WriteText renders a human-readable lint report to w.
func (r *Report) WriteText(w io.Writer) error {
	if r == nil {
		return nil
	}
	if len(r.Diagnostics) == 0 {
		_, err := fmt.Fprintf(w, "ok: %s (0 issues)\n", r.EngineName)
		return err
	}
	for _, d := range r.Diagnostics {
		loc := d.Location.String()
		if d.Source != nil {
			if srcLoc := formatSourceRef(d.Source); srcLoc != "" {
				loc = srcLoc + " (" + loc + ")"
			}
		}
		if _, err := fmt.Fprintf(w, "%-7s %s [%s] %s: %s\n",
			strings.ToUpper(string(d.Severity)), d.RuleID, d.RuleName, loc, d.Message); err != nil {
			return err
		}
		for _, rel := range d.Related {
			relLoc := rel.Location.String()
			if rel.Source != nil {
				if srcLoc := formatSourceRef(rel.Source); srcLoc != "" {
					relLoc = srcLoc + " (" + relLoc + ")"
				}
			}
			if _, err := fmt.Fprintf(w, "        related: %s (%s)\n", rel.Message, relLoc); err != nil {
				return err
			}
		}
		if d.Remediation != "" {
			if _, err := fmt.Fprintf(w, "        hint: %s\n", d.Remediation); err != nil {
				return err
			}
		}
	}
	_, err := fmt.Fprintf(w, "\nsummary: %s (%d total: %d error, %d warning, %d info)\n",
		r.EngineName, r.Summary.Total, r.Summary.Errors, r.Summary.Warnings, r.Summary.Infos)
	return err
}

func formatSourceRef(s *firecore.SourceRef) string {
	if s == nil {
		return ""
	}
	var parts []string
	if s.File != "" {
		loc := s.File
		if s.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, s.Line)
			if s.Column > 0 {
				loc = fmt.Sprintf("%s:%d", loc, s.Column)
			}
		}
		parts = append(parts, loc)
	}
	if s.Name != "" {
		obj := s.Name
		if s.Namespace != "" {
			obj = s.Namespace + "/" + obj
		}
		if s.Model != "" {
			obj = s.Model + ":" + obj
		}
		parts = append(parts, obj)
	}
	return strings.Join(parts, " ")
}

// WriteJSON encodes the Report as pretty-printed JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// --- SARIF v2.1.0 output ---

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	ShortDescription sarifMessage     `json:"shortDescription"`
	DefaultConfig    sarifRuleConfig  `json:"defaultConfiguration"`
	Properties       map[string]any   `json:"properties,omitempty"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID           string                   `json:"ruleId"`
	Level            string                   `json:"level"`
	Message          sarifMessage             `json:"message"`
	Locations        []sarifLocation          `json:"locations,omitempty"`
	RelatedLocations []sarifRelatedLocation   `json:"relatedLocations,omitempty"`
	Properties       map[string]any           `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifRelatedLocation struct {
	ID               int                    `json:"id"`
	Message          sarifMessage           `json:"message"`
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

type sarifLogicalLocation struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind,omitempty"`
}

func sarifLevel(s Severity) string {
	switch s {
	case SeverityError:
		return "error"
	case SeverityWarning:
		return "warning"
	default:
		return "note"
	}
}

// MarshalSARIF encodes the Report as a SARIF v2.1.0 JSON document.
func (r *Report) MarshalSARIF() ([]byte, error) {
	rules := make([]sarifRule, 0, len(builtinRuleCatalog))
	for _, m := range builtinRuleCatalog {
		rules = append(rules, sarifRule{
			ID:               m.ID,
			Name:             m.Name,
			ShortDescription: sarifMessage{Text: m.Description},
			DefaultConfig:    sarifRuleConfig{Level: sarifLevel(m.DefaultSeverity)},
			Properties: map[string]any{
				"category": m.Category,
			},
		})
	}

	results := make([]sarifResult, 0, len(r.Diagnostics))
	for _, d := range r.Diagnostics {
		loc := sarifLocation{
			LogicalLocations: []sarifLogicalLocation{{
				FullyQualifiedName: d.Location.String(),
				Kind:               "policy",
			}},
		}
		if d.Source != nil && d.Source.File != "" {
			pl := &sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: d.Source.File},
			}
			if d.Source.Line > 0 {
				pl.Region = &sarifRegion{
					StartLine:   d.Source.Line,
					StartColumn: d.Source.Column,
				}
			}
			loc.PhysicalLocation = pl
		}

		var related []sarifRelatedLocation
		for i, rel := range d.Related {
			rl := sarifRelatedLocation{
				ID:      i + 1,
				Message: sarifMessage{Text: rel.Message},
				LogicalLocations: []sarifLogicalLocation{{
					FullyQualifiedName: rel.Location.String(),
					Kind:               "policy",
				}},
			}
			if rel.Source != nil && rel.Source.File != "" {
				pl := &sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: rel.Source.File},
				}
				if rel.Source.Line > 0 {
					pl.Region = &sarifRegion{
						StartLine:   rel.Source.Line,
						StartColumn: rel.Source.Column,
					}
				}
				rl.PhysicalLocation = pl
			}
			related = append(related, rl)
		}

		props := map[string]any{
			"category": d.Category,
		}
		if d.Remediation != "" {
			props["remediation"] = d.Remediation
		}
		results = append(results, sarifResult{
			RuleID:           d.RuleID,
			Level:            sarifLevel(d.Severity),
			Message:          sarifMessage{Text: d.Message},
			Locations:        []sarifLocation{loc},
			RelatedLocations: related,
			Properties:       props,
		})
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "firecore",
					InformationURI: "https://github.com/mazdakn/firecore",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// WriteSARIF writes the SARIF v2.1.0 JSON document to w.
func (r *Report) WriteSARIF(w io.Writer) error {
	data, err := r.MarshalSARIF()
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}
