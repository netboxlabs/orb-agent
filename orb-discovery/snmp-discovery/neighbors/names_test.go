package neighbors

import (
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
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, PortNamesMatch(tt.a, tt.b), "%q %q", tt.a, tt.b)
		assert.Equal(t, tt.want, PortNamesMatch(tt.b, tt.a), "%q %q", tt.b, tt.a)
	}
}
