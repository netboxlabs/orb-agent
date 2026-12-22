package neighbors

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDeviceNamesMatch(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"sw1", "SW1", true},
		{"sw1", "sw1.example.net", true},
		{"sw-b", "SW-B.example.net", true},
		{"core.sw1", "core.sw1.example.net", true},
		{"sw1.example.net", "sw1.example.org", false},
		{"sw1", "sw10", false},
		{"sw1", "sw1.", false},
		{"", "", false},
		// Only ASCII letters have a case; every other byte must be equal.
		{"SW-A", "sw-a", true},
		{"sw-\xff", "sw-\xfe", false},
		{"sw-É", "sw-é", false},
		{"sw-K", "sw-k", false},
		{"sw-É.example.net", "sw-é", false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, DeviceNamesMatch(tt.a, tt.b), "%q %q", tt.a, tt.b)
		assert.Equal(t, tt.want, DeviceNamesMatch(tt.b, tt.a), "%q %q", tt.b, tt.a)
	}
}

func TestPortNamesMatch(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"Gi1/0/1", "GigabitEthernet1/0/1", true},
		{"ethernet1", " Ethernet1 ", true},
		{"xe-0/1/0", "XE-0/1/0", true},
		{"Po1", "Port-Channel1", false},
		{"Port1", "Port-Channel1", false},
		{"Te1/4", "TenGigabitEthernet1/4-mpls layer", false},
		{"1", "Ethernet1", false},
		{"1", "1", true},
		{"Eth1", "Ethernet2", false},
		{"Ethernet", "Eth", false},
		{"", "", false},
		// Only ASCII letters have a case; every other byte must be equal.
		{"SW-A", "sw-a", true},
		{"eth\xff1", "eth\xfe1", false},
		{"sw-É", "sw-é", false},
		{"sw-K", "sw-k", false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, PortNamesMatch(tt.a, tt.b), "%q %q", tt.a, tt.b)
		assert.Equal(t, tt.want, PortNamesMatch(tt.b, tt.a), "%q %q", tt.b, tt.a)
	}
}

// Two names the port name rule calls the same have the same nameKey, which
// the matcher and port placement file interfaces under to look a name up. A
// name of letters only matches only itself, and shares its key with no other.
func TestPortNamesThatMatchHaveOneNameKey(t *testing.T) {
	names := append([]string{
		"TenGigE0/0/0/1", "Te0/0/0/1", "te0/0/0/1", "TE0/0/0/1 ", "GigabitEthernet", "Gi", "1", "ETH1", "eth 1",
		"Ethernet1/1", "ethernet1/1", "Eth1/1", "e1/1", "xe-0/0/1", "XE-0/0/1", "ge-0/0/1", "1/1/49:1",
		"mgmt", "MGMT", " mgmt ", "bond", "Eth", "Ethernet",
	}, lookupNames...)
	lettersOnly := func(name string) bool {
		letters, rest := splitLetters(foldASCII(strings.TrimSpace(name)))
		return letters != "" && rest == ""
	}
	matches := 0
	for _, a := range names {
		for _, b := range names {
			switch {
			case PortNamesMatch(a, b):
				matches++
				assert.Equal(t, nameKey(a), nameKey(b), "%q %q", a, b)
			case lettersOnly(a):
				assert.NotEqual(t, nameKey(a), nameKey(b), "%q %q", a, b)
			}
		}
	}
	assert.Greater(t, matches, len(names), "names that match others than themselves")
}
