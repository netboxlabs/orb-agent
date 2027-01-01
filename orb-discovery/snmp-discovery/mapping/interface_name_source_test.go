package mapping

import (
	"maps"
	"slices"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

func TestResolveInterfaceName(t *testing.T) {
	auto := config.InterfaceNameSourceAuto
	ifname := config.InterfaceNameSourceIfName
	ifdescr := config.InterfaceNameSourceIfDescr
	descr := "Unit: 1 Slot: 0 Port: 1 Gigabit - Level" // looksDescriptive == true
	cases := []struct {
		name    string
		source  string
		ifDescr string
		ifName  string
		want    string
	}{
		// auto: ifDescr preferred unless descriptive while ifName is clean.
		{"auto clean ifdescr wins", auto, "GigabitEthernet0/1", "Gi0/1", "GigabitEthernet0/1"},
		{"auto descriptive ifdescr yields to clean ifname", auto, descr, "Gi0/1", "Gi0/1"},
		{"auto empty ifdescr uses ifname", auto, "", "Gi0/1", "Gi0/1"},
		{"auto empty ifname uses ifdescr", auto, "GigabitEthernet0/1", "", "GigabitEthernet0/1"},
		{"auto both descriptive keeps ifdescr", auto, descr, "Slot: 2 Port: 3 - foo", descr},
		{"auto both empty", auto, "", "", ""},
		// Sentinel ifName must not be promoted over a descriptive ifDescr:
		// the legacy inline path treated DefaultInterfaceName ("unknown")
		// as the not-yet-populated sentinel and let ifDescr overwrite it.
		{"auto sentinel ifname keeps descriptive ifdescr", auto, descr, DefaultInterfaceName, descr},
		// ifname: ifName wins; fall back to ifDescr when empty.
		{"ifname wins", ifname, "GigabitEthernet0/1", "Gi0/1", "Gi0/1"},
		{"ifname empty falls back to ifdescr", ifname, "GigabitEthernet0/1", "", "GigabitEthernet0/1"},
		{"ifname both empty", ifname, "", "", ""},
		// ifdescr: ifDescr wins even when descriptive; fall back when empty.
		{"ifdescr wins even when descriptive", ifdescr, descr, "Gi0/1", descr},
		{"ifdescr empty falls back to ifname", ifdescr, "", "Gi0/1", "Gi0/1"},
		// unknown source behaves as auto (defensive).
		{"unknown source behaves as auto", "bogus", descr, "Gi0/1", "Gi0/1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, resolveInterfaceName(tc.source, tc.ifDescr, tc.ifName))
		})
	}
}

// An interface without a row in the column its name comes from goes by the other
// one's text in this read. A row without a text is a row. With the auto source,
// one without a row also changes the name of those it shares its own with.
func TestNamedOtherwise(t *testing.T) {
	const none = "-"
	type columns struct{ ifDescr, ifName string }
	whole := columns{"GigabitEthernet1/0/1", "Gi1/0/1"}
	for name, tc := range map[string]struct {
		rows   []columns // by ifIndex, from 1
		source string
		want   []int
	}{
		"every row is there":                              {[]columns{whole, whole}, "auto", nil},
		"no ifDescr":                                      {[]columns{whole, {none, "Gi1/0/2"}, whole}, "auto", []int{2}},
		"no ifDescr, source unset":                        {[]columns{whole, {none, "Gi1/0/2"}}, "", []int{2}},
		"no ifDescr, named by ifDescr":                    {[]columns{whole, {none, "Gi1/0/2"}}, "ifdescr", []int{2}},
		"no ifDescr, named by ifName":                     {[]columns{whole, {none, "Gi1/0/2"}}, "ifname", nil},
		"an empty ifDescr":                                {[]columns{whole, {"", "Gi1/0/2"}}, "auto", nil},
		"no ifName":                                       {[]columns{whole, {"GigabitEthernet1/0/2", none}}, "auto", nil},
		"no ifName, named by ifDescr":                     {[]columns{whole, {"GigabitEthernet1/0/2", none}}, "ifdescr", nil},
		"no ifName, named by ifName":                      {[]columns{whole, {"GigabitEthernet1/0/2", none}}, "ifname", []int{2}},
		"an empty ifName, named by ifName":                {[]columns{whole, {"GigabitEthernet1/0/2", ""}}, "ifname", nil},
		"no ifName, ifDescr ends in a space":              {[]columns{whole, {"mgmt0: ", none}}, "auto", nil},
		"no ifName, ifDescr tells the hardware":           {[]columns{whole, {"Unit: 1 Slot: 0 Port: 2 Gigabit", none}}, "auto", []int{2}},
		"the same, named by ifDescr":                      {[]columns{whole, {"Unit: 1 Slot: 0 Port: 2 Gigabit", none}}, "ifdescr", nil},
		"some interfaces in each column":                  {[]columns{{"eth0", none}, {none, "GigabitEthernet 1/1"}, {none, "GigabitEthernet 1/2"}}, "auto", nil},
		"the same, named by ifName":                       {[]columns{{"eth0", none}, {none, "GigabitEthernet 1/1"}}, "ifname", nil},
		"one of each, and one in both":                    {[]columns{{"eth0", none}, {none, "Gi1/0/2"}, whole}, "auto", []int{2}},
		"one of each, and one in both, by ifName":         {[]columns{{"eth0", none}, {none, "Gi1/0/2"}, whole}, "ifname", []int{1}},
		"one ifDescr, one has no ifName":                  {[]columns{{"Ethernet", "Eth1"}, {"Ethernet ", "Eth2"}, {"Ethernet", none}, whole}, "auto", []int{1, 2, 3}},
		"one ifDescr, source unset":                       {[]columns{{"Ethernet", "Eth1"}, {"Ethernet", none}, whole}, "", []int{1, 2}},
		"one ifDescr, named by ifDescr":                   {[]columns{{"Ethernet", "Eth1"}, {"Ethernet", none}, whole}, "ifdescr", nil},
		"one ifDescr, named by ifName":                    {[]columns{{"Ethernet", "Eth1"}, {"Ethernet", none}, whole}, "ifname", []int{2}},
		"one ifDescr, one has an empty ifName":            {[]columns{{"Ethernet", "Eth1"}, {"Ethernet", ""}, whole}, "auto", nil},
		"one ifDescr, each has an ifName":                 {[]columns{{"Ethernet", "Eth1"}, {"Ethernet", "Eth2"}, {"mgmt0", none}}, "auto", nil},
		"one ifDescr, which tells the hardware":           {[]columns{{"Unit: 1 Slot: 0 Gigabit", "0/1"}, {"Unit: 1 Slot: 0 Gigabit", none}}, "auto", []int{2}},
		"two ifDescrs, each on two interfaces":            {[]columns{{"Uplink", "Eth1"}, {"Uplink", none}, {"Trunk", "Eth3"}, {"Trunk", none}}, "auto", []int{1, 2, 3, 4}},
		"ifDescrs that differ in case":                    {[]columns{{"Link", "Eth1"}, {"LINK", none}, whole}, "auto", nil},
		"one ifDescr, none has an ifName":                 {[]columns{{"Ethernet", none}, {"Ethernet", none}}, "auto", nil},
		"an ifDescr that is another's ifName":             {[]columns{{"Eth2", "Eth1"}, {none, "Eth2"}, whole}, "auto", []int{1, 2}},
		"an ifName that is another's ifDescr, by ifName":  {[]columns{{"Eth2", none}, {"mgmt0", "Eth2"}, whole}, "ifname", []int{1}},
		"an ifDescr that is another's ifName, by ifDescr": {[]columns{{"Eth2", "Eth1"}, {none, "Eth2"}, whole}, "ifdescr", []int{2}},
	} {
		t.Run(name, func(t *testing.T) {
			oids := ObjectIDValueMap{
				".1.3.6.1.2.1.2.2.1.3.9":       {Value: "6"},
				".1.3.6.1.2.1.31.1.1.1.18.8":   {Value: "uplink"},
				".1.3.6.1.2.1.2.2.1.2.x":       {Value: "eth9"},
				".1.3.6.1.2.1.31.1.1.1.10.7.1": {Value: "1"},
			}
			for i, row := range tc.rows {
				n := strconv.Itoa(i + 1)
				if row.ifDescr != none {
					oids[".1.3.6.1.2.1.2.2.1.2."+n] = Value{Value: row.ifDescr}
				}
				if row.ifName != none {
					oids[".1.3.6.1.2.1.31.1.1.1.1."+n] = Value{Value: row.ifName}
				}
			}
			assert.Equal(t, tc.want, slices.Sorted(maps.Keys(NamedOtherwise(oids, tc.source))))
		})
	}
}
