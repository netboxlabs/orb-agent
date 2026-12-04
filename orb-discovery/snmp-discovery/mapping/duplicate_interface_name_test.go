package mapping_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// loopbacks returns n interfaces that share one ifDescr and carry distinct
// ifNames lo0, lo1, ...
func loopbacks(n int) []iface {
	out := make([]iface, 0, n)
	for i := range n {
		out = append(out, iface{100 + i, "Loopback interface", fmt.Sprintf("lo%d", i), "24"})
	}
	return out
}

func sortedNames(r vlanRun) []string {
	out := r.names()
	slices.Sort(out)
	return out
}

func nameSource(mode string) config.Options {
	return config.Options{InterfaceNameSource: &mode}
}

func TestDuplicateInterfaceName_IfNameTellsThemApart(t *testing.T) {
	run := mapVlanIfaces(t, config.Defaults{}, config.Options{}, append(loopbacks(8), gi1), 0)
	assert.Equal(t, []string{"GigabitEthernet1", "lo0", "lo1", "lo2", "lo3", "lo4", "lo5", "lo6", "lo7"}, sortedNames(run))
	assert.Contains(t, run.log, "Loopback interface")
	assert.Contains(t, run.log, "ifName")
}

func TestDuplicateInterfaceName_UniqueIfDescrIsKept(t *testing.T) {
	run := mapVlanIfaces(t, config.Defaults{}, config.Options{}, append(loopbacks(1), gi1), 0)
	assert.Equal(t, []string{"GigabitEthernet1", "Loopback interface"}, sortedNames(run))
	assert.NotContains(t, run.log, "Loopback interface")
}

// The address stays on its own interface, whatever the map order.
func TestDuplicateInterfaceName_AddressKeepsItsInterface(t *testing.T) {
	for range 30 {
		run := mapVlanIfaces(t, config.Defaults{}, config.Options{}, loopbacks(8), 103)
		require.NotNil(t, run.ip)
		require.Equal(t, "lo3", run.ipInterface())
	}
}

// Every interface of the group must get a name of its own from ifName, or
// the whole group keeps ifDescr and the run warns.
func TestDuplicateInterfaceName_KeptWhenIfNameCannotTellThemApart(t *testing.T) {
	cases := map[string][]iface{
		"an ifName is missing": {
			{100, "Loopback interface", "lo0", "24"},
			{101, "Loopback interface", "", "24"},
		},
		"ifNames repeat": {
			{100, "Loopback interface", "lo0", "24"},
			{101, "Loopback interface", "lo0", "24"},
		},
		"an ifName is the unset placeholder": {
			{100, "Loopback interface", "lo0", "24"},
			{101, "Loopback interface", "unknown", "24"},
		},
		"an ifName is another interface's name": {
			{100, "Loopback interface", "lo0", "24"},
			{101, "Loopback interface", "lo1", "24"},
			{102, "lo1", "lo-other", "24"},
		},
	}
	for name, ifaces := range cases {
		t.Run(name, func(t *testing.T) {
			run := mapVlanIfaces(t, config.Defaults{}, config.Options{}, ifaces, 0)
			for _, got := range run.names() {
				if got != "lo1" {
					assert.Equal(t, "Loopback interface", got)
				}
			}
			assert.Contains(t, run.log, "level=WARN")
			assert.Contains(t, run.log, "Loopback interface")
		})
	}
}

// Two groups whose ifNames meet both keep ifDescr, whatever the map order.
func TestDuplicateInterfaceName_GroupsDoNotShareAnIfName(t *testing.T) {
	ifaces := []iface{
		{1, "Port A", "x", "6"},
		{2, "Port A", "y", "6"},
		{3, "Port B", "y", "6"},
		{4, "Port B", "z", "6"},
	}
	for range 30 {
		run := mapVlanIfaces(t, config.Defaults{}, config.Options{}, ifaces, 0)
		require.Equal(t, []string{"Port A", "Port A", "Port B", "Port B"}, sortedNames(run))
	}
}

// A group that keeps ifDescr holds that name, so another group cannot take it
// as an ifName.
func TestDuplicateInterfaceName_KeptNameIsNotFreeForAnotherGroup(t *testing.T) {
	ifaces := []iface{
		{1, "Port", "x", "6"},
		{2, "Port", "y", "6"},
		{3, "x", "x0", "6"},
		{4, "x", "", "6"},
	}
	for range 30 {
		run := mapVlanIfaces(t, config.Defaults{}, config.Options{}, ifaces, 0)
		require.Equal(t, []string{"Port", "Port", "x", "x"}, sortedNames(run))
	}
}

// A group dropped for meeting another name keeps its own, which can block a
// group that passed before it was dropped.
func TestDuplicateInterfaceName_DroppedGroupCanBlockAnother(t *testing.T) {
	ifaces := []iface{
		{1, "Port", "x", "6"},
		{2, "Port", "y", "6"},
		{3, "x", "p", "6"},
		{4, "x", "q", "6"},
		{5, "p", "p9", "6"},
	}
	for range 30 {
		run := mapVlanIfaces(t, config.Defaults{}, config.Options{}, ifaces, 0)
		require.Equal(t, []string{"Port", "Port", "p", "x", "x"}, sortedNames(run))
	}
}

// NetBox keeps names that differ only in case apart, so they are not
// duplicates.
func TestDuplicateInterfaceName_CaseOnlyDifferenceIsKept(t *testing.T) {
	run := mapVlanIfaces(t, config.Defaults{}, config.Options{}, []iface{
		{1, "Link", "port1", "6"},
		{2, "link", "port2", "6"},
	}, 0)
	assert.Equal(t, []string{"Link", "link"}, sortedNames(run))
}

// A name auto already took from ifName counts like any other.
func TestDuplicateInterfaceName_NameFromIfNameCounts(t *testing.T) {
	run := mapVlanIfaces(t, config.Defaults{}, config.Options{}, []iface{
		{1, "eth0", "x0", "6"},
		{2, "", "eth0", "6"},
	}, 0)
	assert.Equal(t, []string{"eth0", "x0"}, sortedNames(run))
}

// A forced source is kept; the run only warns.
func TestDuplicateInterfaceName_ForcedSourceOnlyWarns(t *testing.T) {
	run := mapVlanIfaces(t, config.Defaults{}, nameSource(config.InterfaceNameSourceIfDescr), loopbacks(2), 0)
	assert.Equal(t, []string{"Loopback interface", "Loopback interface"}, sortedNames(run))
	assert.Contains(t, run.log, "level=WARN")

	run = mapVlanIfaces(t, config.Defaults{}, nameSource(config.InterfaceNameSourceIfName), []iface{
		{1, "Port A", "eth0", "6"},
		{2, "Port B", "eth0", "6"},
	}, 0)
	assert.Equal(t, []string{"eth0", "eth0"}, sortedNames(run))
	assert.Contains(t, run.log, "level=WARN")
	assert.Contains(t, run.log, "eth0")
}

// Exclusion and interface type patterns see the ifName.
func TestDuplicateInterfaceName_PatternsSeeTheIfName(t *testing.T) {
	run := mapVlanIfaces(t, config.Defaults{InterfaceExcludePatterns: []string{`^lo[0-3]$`}},
		config.Options{}, loopbacks(8), 0)
	assert.Equal(t, []string{"lo4", "lo5", "lo6", "lo7"}, sortedNames(run))

	run = mapVlanIfaces(t, config.Defaults{
		InterfacePatterns: []config.InterfacePattern{{Match: `^lo\d+$`, Type: "bridge"}},
	}, config.Options{}, loopbacks(2), 0)
	require.Len(t, run.ifaces, 2)
	for _, i := range run.ifaces {
		assert.Equal(t, "bridge", i.GetType())
	}
}

// vlan_interface_name_prefix applies to the ifName.
func TestDuplicateInterfaceName_VlanInterfacePrefixSeesTheIfName(t *testing.T) {
	run := mapVlanIfaces(t, config.Defaults{VlanInterfaceNamePrefix: "Vlan"}, config.Options{}, []iface{
		{100004, "VLAN interface", "5", "53"},
		{100005, "VLAN interface", "6", "53"},
	}, 0)
	assert.Equal(t, []string{"Vlan5", "Vlan6"}, sortedNames(run))
}
