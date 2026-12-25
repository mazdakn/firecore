package firecore

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Action represents a policy evaluation verdict or control action.
type Action uint8

const (
	// Undecided is the zero value of Action, indicating no verdict was reached.
	Undecided Action = iota
	// Accept allows the packet and terminates evaluation.
	Accept
	// Drop denies the packet and terminates evaluation.
	Drop
	// Pass ends evaluation of the current tier and continues to the next tier.
	Pass
	// Log records a non-terminal trace/log event and continues rule evaluation.
	Log
)

// String returns the lowercase canonical name of the action.
func (a Action) String() string {
	switch a {
	case Undecided:
		return "undecided"
	case Accept:
		return "accept"
	case Drop:
		return "drop"
	case Pass:
		return "pass"
	case Log:
		return "log"
	default:
		return fmt.Sprintf("undefined(%d)", a)
	}
}

// ParseAction parses an action string ("accept", "drop", "pass", "log").
func ParseAction(s string) (Action, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "accept", "allow":
		return Accept, nil
	case "drop", "deny":
		return Drop, nil
	case "pass":
		return Pass, nil
	case "log":
		return Log, nil
	default:
		return Undecided, fmt.Errorf("unknown action %q (supported: accept, drop, pass, log)", s)
	}
}

// ValidateRule verifies that a is a valid action for a Rule.
func (a Action) ValidateRule() error {
	switch a {
	case Accept, Drop, Pass, Log:
		return nil
	default:
		return fmt.Errorf("invalid rule action %q", a)
	}
}

// ValidateTierDefault verifies that a is a valid Tier default action.
func (a Action) ValidateTierDefault() error {
	switch a {
	case Undecided, Accept, Drop, Pass:
		return nil
	default:
		return fmt.Errorf("invalid tier default action %q (supported: accept, drop, pass)", a)
	}
}

// ValidateEngineDefault verifies that a is a valid Engine default action.
func (a Action) ValidateEngineDefault() error {
	switch a {
	case Undecided, Accept, Drop:
		return nil
	default:
		return fmt.Errorf("invalid engine default action %q (supported: accept, drop)", a)
	}
}

// MarshalJSON encodes Action as a JSON string.
func (a Action) MarshalJSON() ([]byte, error) {
	if a == Undecided {
		return []byte(`""`), nil
	}
	return json.Marshal(a.String())
}

// UnmarshalJSON decodes a JSON string into Action.
func (a *Action) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("action must be a string: %w", err)
	}
	if strings.TrimSpace(raw) == "" {
		*a = Undecided
		return nil
	}
	parsed, err := ParseAction(raw)
	if err != nil {
		return err
	}
	*a = parsed
	return nil
}

// Direction specifies policy evaluation traffic direction (ingress vs egress).
type Direction uint8

const (
	// DirectionAny matches both ingress and egress traffic.
	DirectionAny Direction = iota
	// DirectionIngress matches traffic entering the target endpoint.
	DirectionIngress
	// DirectionEgress matches traffic leaving the target endpoint.
	DirectionEgress
)

// String returns the canonical direction name.
func (d Direction) String() string {
	switch d {
	case DirectionAny:
		return "any"
	case DirectionIngress:
		return "ingress"
	case DirectionEgress:
		return "egress"
	default:
		return fmt.Sprintf("direction(%d)", d)
	}
}

// ParseDirection parses a policy direction ("", "any", "ingress", "egress").
func ParseDirection(s string) (Direction, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "any":
		return DirectionAny, nil
	case "ingress":
		return DirectionIngress, nil
	case "egress":
		return DirectionEgress, nil
	default:
		return DirectionAny, fmt.Errorf("unknown direction %q (supported: any, ingress, egress)", s)
	}
}

// Validate verifies that d is a known Direction.
func (d Direction) Validate() error {
	switch d {
	case DirectionAny, DirectionIngress, DirectionEgress:
		return nil
	default:
		return fmt.Errorf("invalid direction %d", d)
	}
}

// MarshalJSON encodes Direction as a JSON string.
func (d Direction) MarshalJSON() ([]byte, error) {
	if d == DirectionAny {
		return []byte(`""`), nil
	}
	return json.Marshal(d.String())
}

// UnmarshalJSON decodes a JSON string into Direction.
func (d *Direction) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("direction must be a string: %w", err)
	}
	parsed, err := ParseDirection(raw)
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

// IsolationMode controls when a Tier's DefaultAction is applied if no policy
// in the tier reaches a terminal verdict or Pass.
type IsolationMode uint8

const (
	// DefaultSelectedOnly applies the tier's DefaultAction only when at least
	// one policy in the tier selected the packet (Calico / K8s NetworkPolicy).
	DefaultSelectedOnly IsolationMode = iota
	// DefaultAlways applies the tier's DefaultAction unconditionally whenever
	// no policy rule matched a terminal verdict or Pass (flat firewall).
	DefaultAlways
)

// String returns the canonical isolation mode name.
func (m IsolationMode) String() string {
	switch m {
	case DefaultSelectedOnly:
		return "selected_only"
	case DefaultAlways:
		return "always"
	default:
		return fmt.Sprintf("isolation_mode(%d)", m)
	}
}

// ParseIsolationMode parses an isolation mode ("selected_only" or "always").
func ParseIsolationMode(s string) (IsolationMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "selected_only":
		return DefaultSelectedOnly, nil
	case "always":
		return DefaultAlways, nil
	default:
		return DefaultSelectedOnly, fmt.Errorf("unknown apply_default_on mode %q (supported: selected_only, always)", s)
	}
}

// Validate verifies that m is a known IsolationMode.
func (m IsolationMode) Validate() error {
	switch m {
	case DefaultSelectedOnly, DefaultAlways:
		return nil
	default:
		return fmt.Errorf("invalid isolation mode %d", m)
	}
}

// MarshalJSON encodes IsolationMode as a JSON string.
func (m IsolationMode) MarshalJSON() ([]byte, error) {
	return json.Marshal(m.String())
}

// UnmarshalJSON decodes a JSON string into IsolationMode.
func (m *IsolationMode) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("apply_default_on must be a string: %w", err)
	}
	parsed, err := ParseIsolationMode(raw)
	if err != nil {
		return err
	}
	*m = parsed
	return nil
}
