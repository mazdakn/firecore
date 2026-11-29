package filter

import (
	"fmt"
	"slices"
	"sort"

	"github.com/mazdakn/firecore/packet"
)

// Result is the outcome of evaluating a packet with Engine.Evaluate.
type Result struct {
	// Verdict is the final decision (Accept or Drop), or Undecided if no rule
	// matched.
	Verdict Action
	// Trace lists every rule inspected during evaluation, in the order
	// evaluated, regardless of whether each one matched.
	Trace []*Rule
}

type Engine struct {
	Rules []*Rule
}

func New() *Engine {
	return &Engine{}
}

// AddRule inserts r into the engine, maintaining ascending order by Rule.Order.
// Unnamed rules (Rule.Name == "") are anonymous and may repeat; a non-empty
// name must be unique within the engine.
func (e *Engine) AddRule(r *Rule) error {
	if r == nil {
		return fmt.Errorf("rule must not be nil")
	}
	if r.Name != "" {
		for _, existing := range e.Rules {
			if existing.Name == r.Name {
				return fmt.Errorf("rule %q already exists", r.Name)
			}
		}
	}

	i := sort.Search(len(e.Rules), func(i int) bool {
		return e.Rules[i].Order > r.Order
	})
	e.Rules = slices.Insert(e.Rules, i, r)
	return nil
}

func (e *Engine) Evaluate(pkt *packet.Packet) (*Result, error) {
	if pkt == nil {
		return nil, fmt.Errorf("evaluate: nil packet")
	}

	result := &Result{}
	for _, r := range e.Rules {
		result.Trace = append(result.Trace, r)
		if r.match(pkt) && (r.Action == Accept || r.Action == Drop) {
			result.Verdict = r.Action
			break
		}
	}

	return result, nil
}
