package mapping

import (
	"log/slog"
	"os"
	"strconv"
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// ifRow is one interface as the device reports it. An empty column is not in
// the walk, nor is a speed of 0.
type ifRow struct {
	ifIndex                 int
	ifDescr, ifName, ifType string
	mbps                    int
}

// samename is an interface whose ifDescr and ifName are the same.
func samename(ifIndex int, name, ifType string, mbps int) ifRow {
	return ifRow{ifIndex, name, name, ifType, mbps}
}

var nameSources = []string{config.InterfaceNameSourceAuto, config.InterfaceNameSourceIfName, config.InterfaceNameSourceIfDescr}

// mapIfRows maps a device with these interfaces through the shipped mapping
// and returns the interfaces it sends, by ifIndex.
func mapIfRows(t *testing.T, defaults config.Defaults, nameSource string, rows ...ifRow) map[int]*diode.Interface {
	t.Helper()
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.1.2.0": {Value: ".1.3.6.1.4.1.8072.3.2.10", Type: ObjectIdentifier, IdentifierSize: 1},
		".1.3.6.1.2.1.1.5.0": {Value: "switch1", IdentifierSize: 1},
	}
	for _, r := range rows {
		index := strconv.Itoa(r.ifIndex)
		put := func(column, value string) {
			if value != "" {
				oids[column+index] = Value{Value: value, IdentifierSize: 1}
			}
		}
		put(".1.3.6.1.2.1.2.2.1.2.", r.ifDescr)
		put(".1.3.6.1.2.1.31.1.1.1.1.", r.ifName)
		put(".1.3.6.1.2.1.2.2.1.3.", r.ifType)
		if r.mbps != 0 {
			put(".1.3.6.1.2.1.31.1.1.1.15.", strconv.Itoa(r.mbps))
		}
	}
	data, err := os.ReadFile("../policy/mapping.yaml")
	require.NoError(t, err)
	var shipped config.Mapping
	require.NoError(t, yaml.Unmarshal(data, &shipped))
	logger := slog.New(slog.DiscardHandler)
	cfg, err := NewConfig(shipped.Entries, logger, stubManufacturers{}, stubDeviceLookup{}, &defaults,
		config.Options{InterfaceNameSource: &nameSource})
	require.NoError(t, err)
	mapper := NewObjectIDMapper(cfg, logger, &defaults, "192.0.2.1")
	mapper.MapObjectIDsToEntity(oids)

	sent := map[int]*diode.Interface{}
	for iface, ifIndex := range mapper.InterfacesByIfIndex() {
		require.NotNil(t, iface.Name)
		require.NotNil(t, iface.Type)
		sent[ifIndex] = iface
	}
	require.Len(t, sent, len(rows))
	return sent
}

// Many devices number their ports with dots. Such a name points to no other
// interface, so the interface is the port the device says it is.
func TestDottedPortName(t *testing.T) {
	rows := []ifRow{
		samename(1, "1.1", "6", 10000),
		samename(2, "port1.0.1", "6", 1000),
		samename(3, "P0.1", "6", 100),
		samename(4, "ge.1.1", "117", 1000),
		samename(5, "2.5GigabitEthernet 1/1", "6", 2500),
		samename(6, "G.hn 1/1", "6", 2500),
		samename(7, "lag.0.1", "161", 2000),
		{8, "Line card port 1.2", "1.2", "6", 1000},
		{9, "Print server Ver.1.00 Firm Ver.0.53", "", "6", 100},
		{10, "", "1.3", "6", 1000},
		samename(11, "1.4", "6", 0),
		samename(12, "Slot1.1", "6", 1000),
		samename(13, "Ethernet1.0.1", "6", 1000),
		samename(14, "Gigabit Ethernet 1.1", "6", 1000),
		samename(15, "Ethernet.1", "6", 1000),
		samename(16, "Ethernet 2.5G", "6", 2500),
	}
	want := map[int]string{
		1: "10gbase-t", 2: "1000base-t", 3: "100base-tx", 4: "1000base-t", 5: "2.5gbase-t", 6: "2.5gbase-t",
		7: "lag", 8: "1000base-t", 9: "100base-tx", 10: "1000base-t", 11: "other", 12: "1000base-t",
		13: "1000base-t", 14: "1000base-t", 15: "1000base-t", 16: "2.5gbase-t",
	}
	for _, source := range nameSources {
		t.Run(source, func(t *testing.T) {
			for ifIndex, iface := range mapIfRows(t, config.Defaults{}, source, rows...) {
				assert.Equal(t, want[ifIndex], *iface.Type, *iface.Name)
				assert.Nil(t, iface.Parent, *iface.Name)
			}
		})
	}
}

// A dotted name is a unit's when the interface it points to is on the device.
func TestDottedUnitName_ParentOnTheDevice(t *testing.T) {
	for _, source := range nameSources {
		t.Run(source, func(t *testing.T) {
			got := mapIfRows(t, config.Defaults{}, source,
				samename(1, "LAN1", "6", 1000),
				samename(2, "LAN1.84", "6", 1000),
				samename(3, "2.5GigabitEthernet1/0/1", "6", 2500),
				samename(4, "2.5GigabitEthernet1/0/1.100", "6", 2500),
			)
			assert.Equal(t, "1000base-t", *got[1].Type)
			assert.Equal(t, "virtual", *got[2].Type)
			require.NotNil(t, got[2].Parent)
			assert.Equal(t, "LAN1", *got[2].Parent.Name)
			assert.Equal(t, "2.5gbase-t", *got[3].Type)
			assert.Equal(t, "virtual", *got[4].Type)
			require.NotNil(t, got[4].Parent)
			assert.Equal(t, "2.5GigabitEthernet1/0/1", *got[4].Parent.Name)
			assert.Equal(t, "2.5gbase-t", *got[4].Parent.Type)
		})
	}
}

// The parent may be sent under its other name. A unit's own name points to the
// parent's own name, and when it is an ifDescr to the parent's ifDescr too.
func TestDottedUnitName_ParentUnderItsOtherName(t *testing.T) {
	for _, source := range nameSources {
		t.Run(source, func(t *testing.T) {
			got := mapIfRows(t, config.Defaults{}, source,
				ifRow{1, "to the core", "LAN1", "6", 1000},
				samename(2, "LAN1.84", "6", 1000),
				ifRow{3, "Appliance 'LAN1.85' interface", "LAN1.85", "6", 1000},
				ifRow{4, "LAN2", "port 7", "6", 1000},
				ifRow{5, "LAN2.84", "", "6", 1000},
				ifRow{6, "LAN3", "", "6", 1000},
				ifRow{7, "customer A", "LAN3.84", "6", 1000},
				ifRow{8, "LAN4", "unknown", "6", 1000},
				ifRow{9, "customer B", "LAN4.84", "6", 1000},
				ifRow{10, "to the lab", "LAN5", "6", 1000},
				ifRow{11, "LAN5.84", "", "6", 1000},
				ifRow{12, "LAN6", "port 9", "6", 1000},
				samename(13, "LAN6.84", "6", 1000),
			)
			for _, unit := range []int{2, 3, 5, 7, 9, 11, 13} {
				assert.Equal(t, "virtual", *got[unit].Type, *got[unit].Name)
			}
		})
	}

	t.Run("another interface's number is no parent", func(t *testing.T) {
		got := mapIfRows(t, config.Defaults{}, config.InterfaceNameSourceAuto,
			ifRow{1, "1.1", "1", "6", 1000},
			ifRow{2, "1.2", "2", "6", 1000},
		)
		assert.Equal(t, "1000base-t", *got[1].Type)
		assert.Equal(t, "1000base-t", *got[2].Type)

		got = mapIfRows(t, config.Defaults{}, config.InterfaceNameSourceIfName,
			ifRow{1, "1", "1.1", "6", 1000},
			ifRow{2, "2", "1.2", "6", 1000},
		)
		assert.Equal(t, "1000base-t", *got[1].Type)
		assert.Equal(t, "1000base-t", *got[2].Type)
	})
}

// Some platforms report the user's description of a port as its ifDescr. The
// port's own name is its ifName, and that decides.
func TestDottedPortName_DescriptionInIfDescr(t *testing.T) {
	rows := []ifRow{
		{1, "sw1.lab", "port1.0.1", "6", 1000},
		{2, "eth0.mgmt on sw2", "port1.0.2", "6", 1000},
		{3, "uplink to core.example", "port1.0.3", "6", 1000},
		{4, "LAG1", "port1.0.4", "6", 1000},
		{5, "Po1 on core.example", "port1.0.5", "6", 1000},
		{6, "bond.example", "port1.0.6", "6", 1000},
	}
	for _, source := range nameSources {
		t.Run(source, func(t *testing.T) {
			for _, iface := range mapIfRows(t, config.Defaults{}, source, rows...) {
				assert.Equal(t, "1000base-t", *iface.Type, *iface.Name)
				assert.Nil(t, iface.Parent, *iface.Name)
			}
		})
	}

	for _, source := range nameSources {
		t.Run("ifType without a mapping, "+source, func(t *testing.T) {
			got := mapIfRows(t, config.Defaults{}, source,
				ifRow{1, "north.example uplink", "eth1/4", "3", 1000},
				ifRow{2, "to core1.example", "1/1/c2", "1", 0},
				ifRow{3, "users.floor2", "Vlan20", "1", 0},
				ifRow{4, "", "", "6", 1000}, // without a name, it is no interface's parent
			)
			assert.NotEqual(t, "virtual", *got[1].Type, "a port by its own name")
			assert.Equal(t, "other", *got[2].Type, "other (1) says nothing, nor does the description")
			assert.Equal(t, "virtual", *got[3].Type)
		})
	}

	t.Run("neither ifType nor own name speaks for a port", func(t *testing.T) {
		got := mapIfRows(t, config.Defaults{}, config.InterfaceNameSourceAuto,
			ifRow{1, "to north.example", "eth1/4", "142", 1000}, // the IP layer of a port
			ifRow{2, "to south.example", "eth1/5", "166", 1000}, // the MPLS layer of a port
			ifRow{3, "service 1.2", "service7", "23", 0},
		)
		for _, iface := range got {
			assert.Equal(t, "virtual", *iface.Type, *iface.Name)
		}
	})

	t.Run("without patterns only the ifType speaks for a port", func(t *testing.T) {
		assert.Equal(t, "virtual", ResolveInterfaceType("north.example", "eth1/4", "3", nil, "", nil, 0))
		assert.Equal(t, "1000base-t", ResolveInterfaceType("north.example", "eth1/4", "6", mbps(1000), "", nil, 0))
	})

	t.Run("sent as ifName, another port's description is no parent", func(t *testing.T) {
		got := mapIfRows(t, config.Defaults{}, config.InterfaceNameSourceIfName,
			ifRow{1, "sw1", "port1.0.1", "6", 1000},
			ifRow{2, "sw1.lab", "port1.0.2", "6", 1000},
		)
		assert.Equal(t, "1000base-t", *got[2].Type)
	})

	t.Run("a lane of a port on the device is a port", func(t *testing.T) {
		got := mapIfRows(t, config.Defaults{}, config.InterfaceNameSourceAuto,
			samename(1, "1/1/11", "6", 1000),
			ifRow{2, "to sw1.lab", "1/1/11:1", "6", 1000},
		)
		assert.Equal(t, "1000base-t", *got[2].Type)
	})
}

// A unit can have its dot only in its ifName. Its parent on the device shows
// that it is one.
func TestDottedUnitName_DescriptionInIfDescr(t *testing.T) {
	for _, source := range nameSources {
		t.Run(source, func(t *testing.T) {
			got := mapIfRows(t, config.Defaults{}, source,
				ifRow{1, "to the core", "LAN1", "6", 1000},
				ifRow{2, "customer A", "LAN1.84", "6", 1000},
				ifRow{3, "to the edge", "LAG7", "161", 2000},
				ifRow{4, "customer B", "LAG7.84", "161", 2000},
				ifRow{5, "slot 1 port 1", "1.1", "6", 1000},
			)
			assert.Equal(t, "1000base-t", *got[1].Type)
			assert.Equal(t, "virtual", *got[2].Type)
			assert.Equal(t, "lag", *got[3].Type)
			assert.Equal(t, "virtual", *got[4].Type)
			assert.Equal(t, "1000base-t", *got[5].Type)
		})
	}
}

func TestDottedUnitName_ExcludedParent(t *testing.T) {
	got := mapIfRows(t, config.Defaults{InterfaceExcludePatterns: []string{"^LAN1$"}}, config.InterfaceNameSourceAuto,
		samename(1, "LAN1", "6", 1000),
		samename(2, "LAN1.84", "6", 1000),
	)
	assert.Equal(t, "virtual", *got[2].Type)
	assert.Nil(t, got[2].Parent, "an excluded interface is no parent")
}

// The walk may not show the parent, in a container or behind an SNMP view. A
// name that starts with an interface's known name stays a unit's.
func TestDottedUnitName_ParentNotInTheWalk(t *testing.T) {
	rows := []ifRow{
		samename(1, "GigabitEthernet0/0.100", "6", 1000),
		samename(2, "TenGigabitEthernet 0/0.100", "6", 10000),
		samename(3, "eth0.100", "6", 1000),
		samename(4, "ae1.10", "161", 1000),
		samename(5, "Port-channel 1.100", "6", 1000),
		samename(6, "bond0.100", "6", 1000),
		samename(7, "wl0.1", "6", 100),
		samename(8, "br.4", "6", 0),
		samename(9, "vlan.7", "6", 1000),
		{10, "pxc-1.a, Port cross-connect", "pxc-1.a", "6", 1000},
		{11, "Appliance 'eth1.85' interface", "eth1.85", "6", 1000},
		samename(12, "br-lan.20", "6", 1000),
		samename(13, "eno1np0.5", "6", 10000),
		samename(14, "switch.vlan.2", "6", 0),
		samename(15, "br.ssid.0", "6", 100),
		samename(16, "tunnel-v6.1", "6", 10000),
		samename(17, "br_guest.1", "6", 1000),
		samename(18, "Ethernet1/1.100", "6", 1000),
		samename(19, "Eth1/1.100", "6", 1000),
		samename(20, "Ethernet1.100", "6", 1000),
		samename(21, "ethernet10/3.10", "6", 1000),
		samename(22, "Ethernet 0/54:1.100", "6", 10000),
		samename(23, "ETH1/1.100", "6", 1000),
	}
	for _, source := range nameSources {
		t.Run(source, func(t *testing.T) {
			for _, iface := range mapIfRows(t, config.Defaults{}, source, rows...) {
				assert.Equal(t, "virtual", *iface.Type, *iface.Name)
				assert.Nil(t, iface.Parent, *iface.Name)
			}
		})
	}
}

// An ifType of other (1) says nothing. Under it, a name that is a number with
// dots is a port's as well.
func TestDottedPortName_IfTypeOther(t *testing.T) {
	for _, source := range nameSources {
		t.Run(source, func(t *testing.T) {
			got := mapIfRows(t, config.Defaults{}, source,
				ifRow{1, "RJ-45 at 1.16.4", "1.16.4", "1", 1000},
				samename(2, "1.1", "1", 0),
				ifRow{3, "radio link 7", "1/3.1/1", "1", 0},
				ifRow{4, "radio link 8", "F3/1.1/1", "1", 0},
				samename(5, "P0.1", "1", 0),
				samename(6, "1/2", "1", 1000),
				samename(7, "1/2.100", "1", 1000),
				samename(8, "lo0.0", "1", 0),
				samename(9, "CHANNEL-1/1.1", "1", 0),
				samename(10, "AE1.100", "1", 0),
				samename(11, "192.0.2.1-peer", "1", 0),
			)
			for ifIndex := 1; ifIndex <= 6; ifIndex++ {
				assert.Equal(t, "other", *got[ifIndex].Type, *got[ifIndex].Name)
			}
			for ifIndex := 7; ifIndex <= 11; ifIndex++ {
				assert.Equal(t, "virtual", *got[ifIndex].Type, *got[ifIndex].Name)
			}
			require.NotNil(t, got[7].Parent)
			assert.Equal(t, "1/2", *got[7].Parent.Name)
		})
	}
}

// Any other ifType that is not Ethernet or a LAG's does not speak for a port.
func TestDottedName_OtherIfTypes(t *testing.T) {
	for _, source := range nameSources {
		t.Run(source, func(t *testing.T) {
			got := mapIfRows(t, config.Defaults{}, source,
				samename(1, "1.1", "135", 1000),
				samename(2, "1.2", "53", 1000),
				samename(3, "1.3", "23", 1000),
				samename(4, "1.4", "142", 1000),
				samename(5, "1.5", "188", 1000),
				samename(6, "1.6", "209", 1000),
			)
			for _, iface := range got {
				assert.Equal(t, "virtual", *iface.Type, *iface.Name)
			}
		})
	}
}

func TestDottedPortName_UserPatterns(t *testing.T) {
	defaults := config.Defaults{InterfacePatterns: []config.InterfacePattern{{Match: `^(1|LAN1)\.`, Type: "10gbase-x-sfpp"}}}
	got := mapIfRows(t, defaults, config.InterfaceNameSourceAuto,
		samename(1, "1.1", "6", 1000),
		samename(2, "LAN1", "6", 1000),
		samename(3, "LAN1.84", "6", 1000),
	)
	assert.Equal(t, "10gbase-x-sfpp", *got[1].Type)
	assert.Equal(t, "1000base-t", *got[2].Type)
	assert.Equal(t, "virtual", *got[3].Type, "its parent is on the device")
}

// A port typed by its speed can take the cage of the optic in it, and a unit
// cannot.
func TestDottedPortName_TypedByRate(t *testing.T) {
	pm := builtinsOnly(t)
	typ, byRate := resolveInterfaceType("1.1", deviceNames{"1.1", "1.1"}, "6", mbps(10000), "", pm, 0)
	assert.Equal(t, "10gbase-t", typ)
	assert.True(t, byRate)
	typ, byRate = resolveInterfaceType("eth0.100", deviceNames{"eth0.100", "eth0.100"}, "6", mbps(10000), "", pm, 0)
	assert.Equal(t, "virtual", typ)
	assert.False(t, byRate)
}

// The type does not depend on which of the two names is sent.
func TestLagName_AnyNameSource(t *testing.T) {
	for _, source := range nameSources {
		t.Run(source, func(t *testing.T) {
			got := mapIfRows(t, config.Defaults{}, source,
				ifRow{1, "Link Aggregate 1", "3/1", "1", 0},
				ifRow{2, "AggregatePort 1", "Ag1", "53", 20000},
				ifRow{3, "Firewall 'Port-channel1' interface", "Port-channel1", "53", 1000},
				ifRow{4, "Link to b.example", "po20", "1", 1000},
				ifRow{5, "port-channel 1", "po1", "6", 1000},
				ifRow{6, "Trk1", "", "54", 2000},
				ifRow{7, "", "Trk2", "54", 2000},
				ifRow{8, "LAG1", "1/1/1", "6", 1000},
			)
			for ifIndex := 1; ifIndex <= 7; ifIndex++ {
				assert.Equal(t, "lag", *got[ifIndex].Type, *got[ifIndex].Name)
			}
			assert.Equal(t, "1000base-t", *got[8].Type, "a member whose description names its LAG")
		})
	}
}

// On these ifTypes too, ifDescr may be the user's text. It names the LAG only
// when the own name is a number without a dot.
func TestLagName_InADescription(t *testing.T) {
	for _, source := range nameSources {
		t.Run(source, func(t *testing.T) {
			got := mapIfRows(t, config.Defaults{}, source,
				ifRow{1, "LAG1", "eth1/1", "3", 1000},
				ifRow{2, "Po1 to core", "eth1/2", "1", 1000},
				ifRow{3, "LAG2", "subscriber7", "1", 0},
				ifRow{4, "LAG3", "1.1.1", "1", 0},
				ifRow{5, "LAG4", "F1/1/4", "1", 0},
				ifRow{6, "LAG5", "Vlan10", "53", 0},
				ifRow{7, "Link Aggregate 1", "3/1", "1", 0},
				ifRow{8, "Link Aggregate 2", "65", "1", 0},
			)
			for ifIndex := 1; ifIndex <= 5; ifIndex++ {
				assert.NotEqual(t, "lag", *got[ifIndex].Type, *got[ifIndex].Name)
			}
			assert.Equal(t, "virtual", *got[6].Type)
			assert.Equal(t, "lag", *got[7].Type)
			assert.Equal(t, "lag", *got[8].Type)
		})
	}
}

// A member's description may name its LAG. The member stays a port when it is
// down and has no speed to be typed by.
func TestLagName_MemberPortDown(t *testing.T) {
	for _, source := range nameSources {
		t.Run(source, func(t *testing.T) {
			got := mapIfRows(t, config.Defaults{}, source,
				ifRow{1, "LAG1", "1/1/1", "6", 0},
				ifRow{2, "bond0", "port1.0.2", "6", 0},
				ifRow{3, "Trk 2", "4", "6", 10},
				ifRow{4, "Po1 to core", "port1.0.4", "6", 0},
			)
			for _, iface := range got {
				assert.Equal(t, "other", *iface.Type, *iface.Name)
			}
		})
	}
}

// A LAG's name says it is one, whatever its speed, when the ifType does not
// say what the interface is.
func TestLagName(t *testing.T) {
	cases := []typeCase{
		tc("Port-channel1", "6", mbps(2000), "lag"),
		tc("Port-channel 1", "1", mbps(40000), "lag"),
		{"port-channel 1", "po1", "6", nil, "lag"},
		{"port-channel 2", "", "6", mbps(1000), "lag"},
		tc("PortChannel10", "6", mbps(1000), "lag"),
		tc("po10", "6", mbps(100000), "lag"),
		tc("po1", "1", mbps(10000), "lag"),
		tc("sa1", "1", mbps(1000), "lag"),
		tc("ch1", "6", nil, "lag"),
		tc("ae1", "6", mbps(10000), "lag"),
		tc("lag1", "6", mbps(1000), "lag"),
		tc("lag-1", "6", mbps(1000), "lag"),
		tc("LAG 12", "6", mbps(1000), "lag"),
		{"lag 1/1", "lag1/1", "6", nil, "lag"},
		tc("Trk1", "54", mbps(2000), "lag"),
		tc("Trk1", "6", mbps(2000), "lag"),
		tc("Eth-Trunk3", "6", mbps(2000), "lag"),
		tc("bond0", "6", mbps(1000), "lag"),
		tc("lagg0", "6", mbps(2000), "lag"),
		tc("link-aggregation 1", "6", mbps(2000), "lag"),
		{"Link Aggregate 1", "3/1", "1", nil, "lag"},
		{"Link Aggregate 3", "3/3", "53", nil, "lag"},
		{"Link Aggregate 4", "4", "54", nil, "lag"},
		{"AggregatePort 1", "Ag1", "53", mbps(20000), "lag"},
		tc("Ag1", "53", mbps(20000), "lag"),
		tc("AggregatePort 1", "53", nil, "lag"),
		{"Bundle Ifc #1", "BUNDLE-1", "53", nil, "lag"},
		tc("peerlink", "6", mbps(400000), "lag"),

		// The name is in ifName only.
		{"Firewall 'Port-channel1' interface", "Port-channel1", "53", mbps(1000), "lag"},
		{"Firewall 'Po2' interface", "Po2", "1", nil, "lag"},
		{"Link to site B", "po20", "1", mbps(1000), "lag"},
		{"Link to b.example", "po20", "1", mbps(1000), "lag"},
		{"Te1/1 on core1", "po20", "1", mbps(1000), "lag"},
		{"Te1/1 on core1", "po20", "6", mbps(1000), "lag"},

		// An ifType of its own decides.
		tc("Po1", "135", nil, "virtual"),
		tc("po1", "39", nil, "sonet-oc3"),
		tc("lag1", "209", nil, "bridge"),

		// An IP or MPLS layer on a LAG can have the LAG's name.
		{`lag-1, IP interface, "to core"`, "lag-1", "142", nil, "other"},
		tc("lag-1", "142", nil, "other"),
		tc("Port-channel1", "166", nil, "other"),
		{"lag-1 to core.example", "lag-1", "142", nil, "virtual"},

		// Not a LAG's name.
		tc("Eth-Trunk1-mpls", "166", nil, "other"),
		tc("Eth-Trunk1-mpls", "1", nil, "other"),
		tc("Port-channel1-mpls", "6", mbps(1000), "1000base-t"),
		tc("ae1-mpls", "53", nil, "virtual"),
		tc("Bundle-Ether1-mpls", "1", nil, "other"),
		{"customer A", "ae1.10", "6", mbps(1000), "1000base-t"},
		tc("port1", "6", mbps(1000), "1000base-t"),
		tc("bonding", "6", mbps(1000), "1000base-t"),
		tc("lagoon1", "6", mbps(1000), "1000base-t"),
		tc("ch1/1", "6", mbps(1000), "1000base-t"),
		tc("CH1", "6", mbps(1000), "1000base-t"),
		tc("channel1", "6", mbps(1000), "1000base-t"),
		tc("Trunk1", "6", mbps(1000), "1000base-t"),
		{"Trunk", "1/25", "6", mbps(1000), "1000base-t"},
		{"LAG1", "1/1/1", "6", mbps(1000), "1000base-t"},
	}
	plain := builtinsOnly(t)
	withUser, userCount := withUnrelatedUserPattern(t)
	for i, c := range cases {
		t.Run(caseName(i, c), func(t *testing.T) {
			assert.Equal(t, c.want, ResolveInterfaceType(c.name, c.ifName, c.ifType, c.speed, "", plain, 0),
				"without user patterns")
			assert.Equal(t, c.want, ResolveInterfaceType(c.name, c.ifName, c.ifType, c.speed, "", withUser, userCount),
				"with a user pattern that does not match")
		})
	}

	t.Run("a user pattern comes first", func(t *testing.T) {
		user := []config.InterfacePattern{{Match: `^bond\d+$`, Type: "1000base-t"}}
		pm, err := NewPatternMatcher(MergePatterns(user, true))
		require.NoError(t, err)
		assert.Equal(t, "1000base-t", ResolveInterfaceType("bond0", "bond0", "6", mbps(2000), "", pm, len(user)))
	})
}
