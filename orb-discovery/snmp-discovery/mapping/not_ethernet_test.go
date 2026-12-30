package mapping_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// An interface is an Ethernet port by its ifType or by a pattern of the policy. A
// built-in pattern counts only where the ifType is other(1): it reads how a name starts,
// and the layers of a port can be named after the port.
func TestNotEthernet(t *testing.T) {
	defaults := config.Defaults{InterfacePatterns: []config.InterfacePattern{{Match: "^EMP$", Type: "1000base-t"}, {Match: "^dsl", Type: "xdsl"}}}
	run := mapVlanIfaces(t, defaults, config.Options{}, []iface{
		{1, "Ethernet1", "Ethernet1", "6"},
		{2, "1/2", "1/2", "117"},
		{3, "EMP", "EMP", "1"},
		{4, "dsl4", "dsl4", "97"},
		{5, "mgmt5", "mgmt5", "1"},
		{7, "vlan7", "vlan7", "53"},
		{8, "Ethernet8.100", "Ethernet8.100", "1"},

		{11, "uplink", "uplink", "1"},
		{12, "rif12", "rif12", "142"},
		{13, "GigabitEthernet1/0/13-mpls layer", "Gi1/0/13", "166"},
		{14, "GigabitEthernet1/0/14--Controlled", "Gi1/0/14--C", "231"},
		{15, "1/15", "", "261"},
		{16, "Serial1/0/16", "Se1/0/16", "22"},
		{17, "trunk17", "trunk17", "161"},
		{18, "Ethernet18", "Ethernet18", ""},
	}, 0)
	assert.Len(t, run.ifaces, 15)
	assert.Equal(t, map[int]bool{11: true, 12: true, 13: true, 14: true, 15: true, 16: true, 17: true}, run.notEthernet)
	assert.Equal(t, map[int]bool{18: true}, run.untyped)
}
