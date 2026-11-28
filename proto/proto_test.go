package proto

import (
	"testing"
)

func TestProtoConstants(t *testing.T) {
	if got := ICMP; got != Proto(1) {
		t.Errorf("ICMP = %d; want 1", got)
	}
	if got := TCP; got != Proto(6) {
		t.Errorf("TCP = %d; want 6", got)
	}
	if got := UDP; got != Proto(17) {
		t.Errorf("UDP = %d; want 17", got)
	}
}

func TestProtoString(t *testing.T) {
	tests := []struct {
		proto    Proto
		expected string
	}{
		{ICMP, "icmp"},
		{TCP, "tcp"},
		{UDP, "udp"},
		{Proto(0), "0"},
		{Proto(7), "7"},
		{Proto(255), "255"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			if got := tt.proto.String(); got != tt.expected {
				t.Errorf("Proto.String() = %q; want %q", got, tt.expected)
			}
		})
	}
}

func TestProtoParse(t *testing.T) {
	tests := []struct {
		input     string
		expected  Proto
		shouldErr bool
	}{
		{"tcp", TCP, false},
		{"TCP", TCP, false},
		{"udp", UDP, false},
		{"UDP", UDP, false},
		{"icmp", ICMP, false},
		{"ICMP", ICMP, false},
		{"6", TCP, false},
		{"17", UDP, false},
		{"1", ICMP, false},
		{"0", Proto(0), false},
		{"255", Proto(255), false},
		{"256", 0, true},
		{"invalid", 0, true},
		{"-1", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			p, err := Parse(tt.input)
			if tt.shouldErr {
				if err == nil {
					t.Fatalf("Parse(%q) expected error, got nil", tt.input)
				}
				if p != 0 {
					t.Fatalf("Parse(%q) expected zero proto, got %+v", tt.input, p)
				}
			} else {
				if err != nil {
					t.Fatalf("Parse(%q) unexpected error: %v", tt.input, err)
				}
				if p != tt.expected {
					t.Errorf("Parse(%q) = %+v; want %+v", tt.input, p, tt.expected)
				}
			}
		})
	}
}
