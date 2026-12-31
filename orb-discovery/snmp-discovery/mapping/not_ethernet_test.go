package mapping_test

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/mapping"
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

// A layer of a port has the port's ifName and an ifType of its own. Two ports can share an
// ifName too, and an interface that gives no ifType can be a port or a layer.
func TestPortLayers(t *testing.T) {
	oids := mapping.ObjectIDValueMap{".1.3.6.1.2.1.31.1.1.1.1.x": {Value: "Te1/1"}, ".1.3.6.1.2.1.2.2.1.3.x": {Value: "166"}, ".1.3.6.1.2.1.2.2.1.2.99": {Value: "Te1/1"}}
	for ifIndex, row := range map[int][2]string{ // ifName and ifType
		1: {"Te1/1", "6"}, 101: {"Te1/1", "166"}, 201: {" Te1/1\x00", "1"},
		2: {"Te1/2", "117"}, 102: {"Te1/2", "6"},
		3: {"Te1/3", "6"}, 103: {"Te1/3", ""},
		4: {"Te1/4", ""}, 104: {"Te1/4", "166"},
		5: {"Vlan5", "53"}, 105: {"Vlan5", "142"},
		6: {"", "6"}, 106: {" ", "166"},
	} {
		oids[fmt.Sprintf(".1.3.6.1.2.1.31.1.1.1.1.%d", ifIndex)] = mapping.Value{Value: row[0]}
		if row[1] != "" {
			oids[fmt.Sprintf(".1.3.6.1.2.1.2.2.1.3.%d", ifIndex)] = mapping.Value{Value: row[1]}
		}
	}
	assert.Equal(t, map[int]bool{101: true, 201: true}, mapping.PortLayers(oids))
}
