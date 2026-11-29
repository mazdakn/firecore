package set

import (
	"fmt"
	"net/netip"
	"strings"
	"unicode"
)

// maxIfaceNameLen is the maximum length of a Linux network interface name,
// i.e. IFNAMSIZ (16) minus the trailing NUL terminator.
const maxIfaceNameLen = 15

// IfaceSet is a set of network interface name strings.
type IfaceSet struct {
	set[string]
}

// NewIfaceSet returns an empty IfaceSet.
func NewIfaceSet() *IfaceSet {
	return &IfaceSet{*newSet[string]()}
}

// Add inserts an interface name into the set. iface must be non-empty, at most
// maxIfaceNameLen bytes, and contain no '/' or whitespace.
func (s *IfaceSet) Add(iface string) error {
	if err := validateIfaceName(iface); err != nil {
		return err
	}
	s.set.Add(iface)
	return nil
}

func validateIfaceName(name string) error {
	if name == "" {
		return fmt.Errorf("IfaceSet.Add: interface name must not be empty")
	}
	if len(name) > maxIfaceNameLen {
		return fmt.Errorf("IfaceSet.Add: interface name %q exceeds %d bytes", name, maxIfaceNameLen)
	}
	if strings.ContainsRune(name, '/') {
		return fmt.Errorf("IfaceSet.Add: interface name %q must not contain '/'", name)
	}
	if strings.IndexFunc(name, unicode.IsSpace) >= 0 {
		return fmt.Errorf("IfaceSet.Add: interface name %q must not contain whitespace", name)
	}
	return nil
}

// Delete removes iface from the set.
func (s *IfaceSet) Delete(iface string) {
	s.set.Delete(iface)
}

// Match reports whether iface is present in the set.
func (s *IfaceSet) Match(iface string) bool {
	return s.Exists(iface)
}

// MatchEndpoint implements EndpointSet by matching against iface.
func (s *IfaceSet) MatchEndpoint(_ netip.AddrPort, iface string) bool {
	return s.Match(iface)
}

// String returns a human-readable representation of the IfaceSet.
// A single-interface set renders as its name (e.g. "eth0").
// A multi-interface set renders as a sorted brace-enclosed list (e.g. "{eth0,eth1}").
func (s *IfaceSet) String() string {
	return formatSortedStrings(s.keys())
}
