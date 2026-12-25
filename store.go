package firecore

import (
	"fmt"
	"sync"
	"sync/atomic"
)

type storeState struct {
	engine *Engine
	sets   *SetSnapshot
}

// Store provides a lock-free runtime holder over an immutable (Engine,
// SetSnapshot) pair. Readers execute a single atomic load with zero locks and
// zero allocations, while writers swap updated named sets or compiled engines
// atomically without recompiling unchanged rules.
type Store struct {
	writeMu sync.Mutex
	cur     atomic.Pointer[storeState]
}

// NewStore creates a Store initialized with engine and its compiled SetSnapshot.
func NewStore(engine *Engine) (*Store, error) {
	if engine == nil {
		return nil, fmt.Errorf("engine must not be nil")
	}
	s := &Store{}
	s.cur.Store(&storeState{
		engine: engine,
		sets:   engine.Sets(),
	})
	return s, nil
}

// Engine returns the currently active immutable Engine.
func (s *Store) Engine() *Engine {
	return s.cur.Load().engine
}

// Sets returns the currently active immutable SetSnapshot.
func (s *Store) Sets() *SetSnapshot {
	return s.cur.Load().sets
}

// EvaluateFast evaluates pkt against the active snapshot on the zero-allocation
// hot path.
func (s *Store) EvaluateFast(pkt *Packet) Action {
	st := s.cur.Load()
	return st.engine.EvaluateFastWithSets(pkt, st.sets)
}

// Evaluate evaluates pkt against the active snapshot with full tracing.
func (s *Store) Evaluate(pkt *Packet, opts ...EvalOption) (*Result, error) {
	st := s.cur.Load()
	return st.engine.EvaluateWithSets(pkt, st.sets, opts...)
}

// SwapEngine atomically replaces the active Engine and resets the active
// SetSnapshot to engine.Sets().
func (s *Store) SwapEngine(engine *Engine) error {
	if engine == nil {
		return fmt.Errorf("engine must not be nil")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.cur.Store(&storeState{
		engine: engine,
		sets:   engine.Sets(),
	})
	return nil
}

// UpdateIPSet compiles cfg and atomically swaps the named IPSet in the active
// SetSnapshot without recompiling Engine rules.
func (s *Store) UpdateIPSet(name string, cfg IPSetConfig) error {
	set, err := NewIPSet(cfg)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	st := s.cur.Load()
	nextSets, err := st.sets.WithIPSet(name, set)
	if err != nil {
		return err
	}
	s.cur.Store(&storeState{engine: st.engine, sets: nextSets})
	return nil
}

// UpdatePortSet compiles cfg and atomically swaps the named PortSet in the
// active SetSnapshot without recompiling Engine rules.
func (s *Store) UpdatePortSet(name string, cfg PortSetConfig) error {
	set, err := NewPortSet(cfg.Ports)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	st := s.cur.Load()
	nextSets, err := st.sets.WithPortSet(name, set)
	if err != nil {
		return err
	}
	s.cur.Store(&storeState{engine: st.engine, sets: nextSets})
	return nil
}

// UpdateIPPortSet compiles cfg and atomically swaps the named IPPortSet in the
// active SetSnapshot without recompiling Engine rules.
func (s *Store) UpdateIPPortSet(name string, cfg IPPortSetConfig) error {
	set, err := NewIPPortSet(cfg.Members)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	st := s.cur.Load()
	nextSets, err := st.sets.WithIPPortSet(name, set)
	if err != nil {
		return err
	}
	s.cur.Store(&storeState{engine: st.engine, sets: nextSets})
	return nil
}

// UpdateIfaceSet compiles cfg and atomically swaps the named IfaceSet in the
// active SetSnapshot without recompiling Engine rules.
func (s *Store) UpdateIfaceSet(name string, cfg IfaceSetConfig) error {
	set, err := NewIfaceSet(cfg.Ifaces)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	st := s.cur.Load()
	nextSets, err := st.sets.WithIfaceSet(name, set)
	if err != nil {
		return err
	}
	s.cur.Store(&storeState{engine: st.engine, sets: nextSets})
	return nil
}
