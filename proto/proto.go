package proto

import (
	"fmt"
	"strconv"
	"strings"
)

// Proto represents an IP protocol number (0–255).
// Well-known protocols can be specified by name (tcp, udp, icmp) or by number.
type Proto uint8

const (
	ICMP Proto = 1
	TCP  Proto = 6
	UDP  Proto = 17
)

// String returns the protocol name for well-known protocols, or its numeric value.
func (p Proto) String() string {
	switch p {
	case ICMP:
		return "icmp"
	case TCP:
		return "tcp"
	case UDP:
		return "udp"
	default:
		return strconv.Itoa(int(p))
	}
}

// Parse parses a protocol from a string, accepting names ("tcp", "udp", "icmp")
// or numeric values in the range 0–255.
func Parse(s string) (Proto, error) {
	switch strings.ToLower(s) {
	case "tcp":
		return TCP, nil
	case "udp":
		return UDP, nil
	case "icmp":
		return ICMP, nil
	default:
		n, err := strconv.ParseUint(s, 10, 8)
		if err != nil {
			return 0, fmt.Errorf("unknown protocol: %s", s)
		}
		return Proto(n), nil
	}
}
