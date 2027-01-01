package neighbors

import (
	"encoding/hex"
	"fmt"
	"maps"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sentPort(ifIndex int) LocalInterface { return sentAs(ifIndex, "1000base-t") }

// sentAs is an interface of a type, with a name in NetBox that no other has.
func sentAs(ifIndex int, typ string) LocalInterface {
	return LocalInterface{IfIndex: ifIndex, Type: typ, Entry: &Interface{Name: fmt.Sprintf("interface %d", ifIndex)}}
}

func named(name string) WalkedInterface { return WalkedInterface{Descr: name, Name: name} }

func placedPorts(d SNMPData, mapped []LocalInterface, numberIsIfIndex bool) map[int]int {
	placed, _ := PlaceLocalPorts(d, mapped, numberIsIfIndex)
	return placed
}

func TestPlaceLocalPorts(t *testing.T) {
	const mac = "00005e005311"
	macID := ID{Subtype: PortSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x11"}

	t.Run("port name rule", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{40: named("GigabitEthernet0/16/0/0")},
			LocPorts:   map[int]ID{3: {Subtype: 5, Value: "Gi0/16/0/0"}},
		}
		assert.Equal(t, map[int]int{3: 40}, placedPorts(d, []LocalInterface{sentPort(40)}, false))
	})

	t.Run("a port and its layer", func(t *testing.T) {
		for _, layer := range []WalkedInterface{{Descr: "TenGigabitEthernet1/4-mpls layer", Name: "Te1/4"}, named("Te1/4")} {
			for _, port := range []WalkedInterface{{Descr: "TenGigabitEthernet1/4", Name: "Te1/4"}, named("Te1/4"), {Descr: "uplink", Name: "Te1/4"}} {
				d := SNMPData{Interfaces: map[int]WalkedInterface{10: port, 11: layer}, LocPorts: map[int]ID{8: {Subtype: 5, Value: "Te1/4"}}}
				mapped := []LocalInterface{sentPort(10), sentAs(11, "virtual")}
				assert.Equal(t, map[int]int{8: 10}, placedPorts(d, mapped, false), "%+v and %+v", port, layer)
			}
		}
	})

	t.Run("a port and a VLAN interface with one ifDescr", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{10: {Descr: "uplink", Name: "Ethernet1"}, 11: {Descr: "uplink", Name: "Vlan1"}, 12: named("Ethernet3")},
			LocPorts:   map[int]ID{10: {Subtype: 5, Value: "uplink"}, 12: {Subtype: 5, Value: "Ethernet3"}},
		}
		mapped := []LocalInterface{sentPort(10), sentAs(11, "virtual"), sentPort(12)}
		assert.Equal(t, map[int]int{12: 12}, placedPorts(d, mapped, false))
	})

	t.Run("two ports with one ifName", func(t *testing.T) {
		for _, descr := range []string{"uplink", "uplink(primary)", "", "Ethernet1"} {
			d := SNMPData{
				Interfaces: map[int]WalkedInterface{10: named("uplink"), 11: {Descr: descr, Name: "Uplink"}},
				LocPorts:   map[int]ID{8: {Subtype: 5, Value: "uplink"}},
			}
			assert.Empty(t, placedPorts(d, []LocalInterface{sentPort(10), sentPort(11)}, false), "ifDescr %q", descr)
			assert.Empty(t, placedPorts(d, []LocalInterface{sentPort(10), {IfIndex: 11, Type: "1000base-t"}}, false), "ifDescr %q, and it is not sent", descr)

			for _, macs := range [][2]string{{mac, "00005e005312"}, {mac, ""}, {"", mac}} {
				d.Interfaces = map[int]WalkedInterface{10: {Descr: "uplink", Name: "uplink", MAC: macs[0]}, 11: {Descr: descr, Name: "Uplink", MAC: macs[1]}}
				assert.Empty(t, placedPorts(d, []LocalInterface{sentPort(10), sentPort(11)}, false), "ifDescr %q, MACs %q", descr, macs)
			}
		}
	})

	t.Run("port ids whose names differ only in their letters", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{10: named("GigabitEthernet0/1"), 11: named("TenGigabitEthernet0/1")},
			LocPorts:   map[int]ID{1: {Subtype: 5, Value: "Gi0/1"}, 2: {Subtype: 5, Value: "Te0/1"}},
		}
		assert.Equal(t, map[int]int{1: 10, 2: 11}, placedPorts(d, []LocalInterface{sentPort(10), sentPort(11)}, false))
	})

	t.Run("interface not sent", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{40: named("GigabitEthernet0/16/0/0")},
			LocPorts:   map[int]ID{3: {Subtype: 5, Value: "Gi0/16/0/0"}},
		}
		assert.Empty(t, placedPorts(d, nil, false))
	})

	t.Run("named interface not sent is not placed by its number", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{
				3:  named("Ethernet3"),
				5:  named("Ethernet5"),
				6:  named("Ethernet6"),
				40: named("GigabitEthernet0/16/0/0"),
			},
			LocPorts: map[int]ID{
				3: {Subtype: 5, Value: "Gi0/16/0/0"},
				5: {Subtype: 5, Value: "Ethernet5"},
			},
			Rem: []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		sent := []LocalInterface{sentPort(3), sentPort(5), sentPort(6)}
		assert.Equal(t, map[int]int{5: 5}, placedPorts(d, sent, false))
		assert.Equal(t, map[int]int{5: 5, 6: 6}, placedPorts(d, sent, true))
	})

	t.Run("mac port id", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		sent := []LocalInterface{sentAs(2, "1000base-t")}
		assert.Equal(t, map[int]int{4: 2}, placedPorts(d, sent, false))
	})

	t.Run("mac shared with a vlan interface", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 9: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		sent := []LocalInterface{
			sentAs(2, "1000base-t"),
			sentAs(9, "virtual"),
		}
		assert.Equal(t, map[int]int{4: 2}, placedPorts(d, sent, false))
	})

	t.Run("mac shared by two ports", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 3: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		sent := []LocalInterface{
			sentAs(2, "1000base-t"),
			sentAs(3, "1000base-t"),
		}
		assert.Empty(t, placedPorts(d, sent, false))
	})

	t.Run("mac shared with a port that is not sent", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 3: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		mapped := []LocalInterface{sentPort(2), {IfIndex: 3, Type: "1000base-t"}}
		assert.Empty(t, placedPorts(d, mapped, false))
	})

	t.Run("mac shared with a vlan interface that is not sent", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 9: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		mapped := []LocalInterface{sentPort(2), {IfIndex: 9, Type: "virtual"}}
		assert.Equal(t, map[int]int{4: 2}, placedPorts(d, mapped, false))
	})

	t.Run("mac shared with an interface of no known type", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 9: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		assert.Empty(t, placedPorts(d, []LocalInterface{sentPort(2)}, false))
	})

	t.Run("mac of a port that is not sent ties the number", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 6: named("Ethernet6"), 9: {MAC: mac}},
			LocPorts:   map[int]ID{2: macID},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		mapped := []LocalInterface{{IfIndex: 2, Type: "1000base-t"}, sentPort(6), {IfIndex: 9, Type: "virtual"}}
		assert.Equal(t, map[int]int{6: 6}, placedPorts(d, mapped, false))
	})

	t.Run("mac of a vlan interface alone ties no number", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: {MAC: mac}, 6: named("Ethernet6")},
			LocPorts:   map[int]ID{5: macID},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		mapped := []LocalInterface{sentAs(5, "virtual"), sentPort(6)}
		assert.Empty(t, placedPorts(d, mapped, false))
	})

	t.Run("mac of a vlan interface alone breaks no proof", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5"), 6: named("Ethernet6"), 901: {MAC: mac}},
			LocPorts:   map[int]ID{5: {Subtype: 5, Value: "Ethernet5"}, 6: macID},
		}
		mapped := []LocalInterface{sentPort(5), sentPort(6), sentAs(901, "virtual")}
		assert.Equal(t, map[int]int{5: 5, 6: 6}, placedPorts(d, mapped, false))
	})

	t.Run("mac of a sub-interface alone", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5"), 6: named("Ethernet6"), 7: named("Ethernet7"), 901: {Descr: "Ethernet6.100", MAC: mac}},
			LocPorts:   map[int]ID{5: {Subtype: 5, Value: "Ethernet5"}, 6: macID},
			Rem:        []RemRow{{PortNum: 7, HasPortNum: true}},
		}
		mapped := []LocalInterface{sentPort(5), sentPort(6), sentPort(7), sentAs(901, "virtual")}
		assert.Equal(t, map[int]int{5: 5, 6: 901, 7: 7}, placedPorts(d, mapped, false), "it breaks no proof")

		d.Interfaces[902], mapped = WalkedInterface{Name: "Ethernet6.200", MAC: mac}, append(mapped, sentAs(902, "virtual"))
		assert.Equal(t, map[int]int{5: 5, 7: 7}, placedPorts(d, mapped, false), "two have it")

		d.Interfaces[6] = WalkedInterface{Name: "Ethernet6", MAC: mac}
		assert.Equal(t, map[int]int{5: 5, 6: 6, 7: 7}, placedPorts(d, mapped, false), "a port has it too")
	})

	t.Run("mac of a sub-interface alone ties no number", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: {Name: "Ethernet5.100", MAC: mac}, 6: named("Ethernet6")},
			LocPorts:   map[int]ID{5: macID},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		mapped := []LocalInterface{sentAs(5, "virtual"), sentPort(6)}
		assert.Equal(t, map[int]int{5: 5}, placedPorts(d, mapped, false))
	})

	t.Run("mac of an ip interface with an address in its description", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5"), 6: named("Ethernet6"), 901: {Descr: "ip0(192.0.2.1)", Name: "System", MAC: mac}},
			LocPorts:   map[int]ID{5: {Subtype: 5, Value: "Ethernet5"}, 6: macID},
		}
		mapped := []LocalInterface{sentPort(5), sentPort(6), sentAs(901, "virtual")}
		assert.Equal(t, map[int]int{5: 5, 6: 6}, placedPorts(d, mapped, false))
	})

	t.Run("number of an interface that is not sent", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{9: named("Ethernet9")},
			Rem:        []RemRow{{PortNum: 9, HasPortNum: true}},
		}
		assert.Empty(t, placedPorts(d, []LocalInterface{{IfIndex: 9, Type: "1000base-t"}}, true))
	})

	t.Run("mac of an interface that is not sent", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{7: {MAC: mac}},
			LocPorts:   map[int]ID{3: macID},
		}
		assert.Empty(t, placedPorts(d, []LocalInterface{sentPort(3)}, true))
	})

	t.Run("number is the ifIndex by vendor", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{513: named("ge-0/0/0"), 518: named("ge-0/0/5")},
			BasePorts:  map[int]int{513: 518},
			LocPorts: map[int]ID{
				513: {Subtype: 7, Value: "513"},
				518: {Subtype: 7, Value: "518"},
			},
		}
		sent := []LocalInterface{sentPort(513), sentPort(518)}
		assert.Equal(t, map[int]int{513: 513, 518: 518}, placedPorts(d, sent, true))
		assert.Empty(t, placedPorts(d, sent, false))
	})

	t.Run("ifIndex proven", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5"), 6: named("Ethernet6")},
			LocPorts:   map[int]ID{5: {Subtype: 5, Value: "Ethernet5"}},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		sent := []LocalInterface{sentPort(5), sentPort(6)}
		assert.Equal(t, map[int]int{5: 5, 6: 6}, placedPorts(d, sent, false))
	})

	t.Run("ifIndex proven, and a table that gives the port another", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5"), 6: named("Ethernet6"), 7: named("Ethernet7")},
			BasePorts:  map[int]int{5: 6, 6: 7},
			LocPorts:   map[int]ID{5: {Subtype: 5, Value: "Ethernet5"}},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		sent := []LocalInterface{sentPort(5), sentPort(6), sentPort(7)}
		assert.Equal(t, map[int]int{5: 5}, placedPorts(d, sent, false))
	})

	t.Run("bridge port proven", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{101: named("Ethernet1"), 102: named("Ethernet2")},
			BasePorts:  map[int]int{1: 101, 2: 102},
			LocPorts:   map[int]ID{1: {Subtype: 5, Value: "Ethernet1"}},
			Rem:        []RemRow{{PortNum: 2, HasPortNum: true}},
		}
		sent := []LocalInterface{sentPort(101), sentPort(102)}
		assert.Equal(t, map[int]int{1: 101, 2: 102}, placedPorts(d, sent, false))
	})

	t.Run("no proof", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{6: named("Ethernet6")},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		assert.Empty(t, placedPorts(d, []LocalInterface{sentPort(6)}, false))
	})

	t.Run("proof broken by one port", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{
				5: named("Ethernet5"), 6: named("Ethernet6"), 9: named("Ethernet9"),
			},
			LocPorts: map[int]ID{
				5: {Subtype: 5, Value: "Ethernet5"},
				7: {Subtype: 5, Value: "Ethernet9"},
			},
			Rem: []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		sent := []LocalInterface{sentPort(5), sentPort(6), sentPort(9)}
		assert.Equal(t, map[int]int{5: 5, 7: 9}, placedPorts(d, sent, false))
	})

	t.Run("bridge port proof broken by one port", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{
				101: named("Ethernet1"), 102: named("Ethernet2"), 109: named("Ethernet9"),
			},
			BasePorts: map[int]int{1: 101, 2: 102, 7: 107},
			LocPorts: map[int]ID{
				1: {Subtype: 5, Value: "Ethernet1"},
				7: {Subtype: 5, Value: "Ethernet9"},
			},
			Rem: []RemRow{{PortNum: 2, HasPortNum: true}},
		}
		sent := []LocalInterface{sentPort(101), sentPort(102), sentPort(109)}
		assert.Equal(t, map[int]int{1: 101, 7: 109}, placedPorts(d, sent, false))
	})

	t.Run("two numbers on one interface", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}},
			LocPorts:   map[int]ID{3: macID, 4: macID},
		}
		sent := []LocalInterface{sentAs(2, "1000base-t")}
		assert.Empty(t, placedPorts(d, sent, false))
	})

	t.Run("row without a port number", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5")},
			LocPorts:   map[int]ID{5: {Subtype: 5, Value: "Ethernet5"}},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: false}},
		}
		sent := []LocalInterface{sentPort(5), sentPort(6)}
		assert.Equal(t, map[int]int{5: 5}, placedPorts(d, sent, false))
	})

	t.Run("mac port id that is no mac goes by proof", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5"), 6: named("Ethernet6")},
			LocPorts: map[int]ID{
				5: {Subtype: 5, Value: "Ethernet5"},
				6: {Subtype: PortSubtypeMAC, Value: "not-a-mac"},
			},
		}
		sent := []LocalInterface{sentPort(5), sentPort(6)}
		assert.Equal(t, map[int]int{5: 5, 6: 6}, placedPorts(d, sent, false))
		delete(d.LocPorts, 5)
		assert.Empty(t, placedPorts(d, sent, false))
	})

	t.Run("all-zero mac port id goes by proof", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5"), 6: named("Ethernet6")},
			LocPorts: map[int]ID{
				5: {Subtype: 5, Value: "Ethernet5"},
				6: {Subtype: PortSubtypeMAC, Value: "\x00\x00\x00\x00\x00\x00"},
			},
		}
		sent := []LocalInterface{sentPort(5), sentPort(6)}
		assert.Equal(t, map[int]int{5: 5, 6: 6}, placedPorts(d, sent, false))
		delete(d.LocPorts, 5)
		assert.Empty(t, placedPorts(d, sent, false))
	})

	t.Run("mac of an interface that is not sent breaks the proof", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{
				5: named("Ethernet5"), 6: named("Ethernet6"), 7: {MAC: mac},
			},
			LocPorts: map[int]ID{
				5: {Subtype: 5, Value: "Ethernet5"},
				3: macID,
			},
			Rem: []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		sent := []LocalInterface{sentPort(5), sentPort(6)}
		assert.Equal(t, map[int]int{5: 5}, placedPorts(d, sent, false))
	})
}

// A port ID that two ports have in common does not tell which of them the LLDP port is, but
// it tells as well as that of one whether its number is an ifIndex or a bridge port's. One
// that more of them have can only tell that it is not: a device can call all its ports alike.
func TestPlaceLocalPortsByAPortIDOfSeveralPorts(t *testing.T) {
	macs := map[string]string{"uplink": "\x02\x00\x00\x00\x00\x01", "trunk": "\x02\x00\x00\x00\x00\x02"}
	for state, tc := range map[string]struct {
		interfaces map[int]string // by ifIndex: "uplink" and "trunk" are what some have in common, others are names
		virtual    int            // the one that is no port
		ids        map[int]string // by LLDP port number, the like. Port 3 gives an alias.
		table      map[int]int
		want       int // the interface port 3 is placed on, if any
	}{
		"one has the number":                                      {map[int]string{1: "uplink", 2: "uplink", 3: "Ethernet3"}, 0, map[int]string{1: "uplink"}, nil, 3},
		"the other has it":                                        {map[int]string{1: "uplink", 2: "uplink", 3: "Ethernet3"}, 0, map[int]string{2: "uplink"}, nil, 3},
		"neither has it, but another port's is":                   {map[int]string{1: "Ethernet1", 3: "Ethernet3", 10: "uplink", 11: "uplink"}, 0, map[int]string{1: "Ethernet1", 2: "uplink"}, nil, 0},
		"the one that has it is no port":                          {map[int]string{1: "uplink", 2: "uplink", 3: "Ethernet3"}, 1, map[int]string{1: "uplink"}, nil, 0},
		"three have it, one of them the number":                   {map[int]string{1: "uplink", 2: "uplink", 3: "Ethernet3", 4: "uplink"}, 0, map[int]string{1: "uplink"}, nil, 0},
		"three have it, and another port's is":                    {map[int]string{1: "Ethernet1", 3: "Ethernet3", 2: "uplink", 11: "uplink", 12: "uplink"}, 0, map[int]string{1: "Ethernet1", 2: "uplink"}, nil, 3},
		"none of three has it, but another's is":                  {map[int]string{1: "Ethernet1", 3: "Ethernet3", 10: "uplink", 11: "uplink", 12: "uplink"}, 0, map[int]string{1: "Ethernet1", 2: "uplink"}, nil, 0},
		"the table gives one":                                     {map[int]string{101: "uplink", 102: "uplink", 103: "Ethernet3"}, 0, map[int]string{1: "uplink"}, map[int]int{1: 101, 3: 103}, 103},
		"the table gives the other":                               {map[int]string{101: "uplink", 102: "uplink", 103: "Ethernet3"}, 0, map[int]string{1: "uplink"}, map[int]int{1: 102, 3: 103}, 103},
		"the table gives neither, but fits a port":                {map[int]string{101: "uplink", 102: "uplink", 103: "Ethernet3", 104: "Ethernet4", 105: "Ethernet5"}, 0, map[int]string{1: "uplink", 4: "Ethernet4"}, map[int]int{1: 105, 3: 103, 4: 104}, 0},
		"the table has no row for it, but fits one":               {map[int]string{101: "uplink", 102: "uplink", 103: "Ethernet3", 104: "Ethernet4"}, 0, map[int]string{1: "uplink", 4: "Ethernet4"}, map[int]int{3: 103, 4: 104}, 0},
		"the table gives neither, nor port 3's own":               {map[int]string{1: "uplink", 2: "uplink", 3: "Ethernet3", 6: "Ethernet6"}, 0, map[int]string{1: "uplink"}, map[int]int{1: 6, 3: 6}, 0},
		"the table gives one of two, and more":                    {map[int]string{101: "uplink", 102: "uplink", 103: "Ethernet3", 105: "Ethernet5"}, 0, map[int]string{1: "uplink"}, map[int]int{1: 102, 3: 103, 5: 105}, 103},
		"the table gives one of three, and more":                  {map[int]string{101: "uplink", 102: "uplink", 103: "Ethernet3", 104: "uplink", 105: "Ethernet5"}, 0, map[int]string{1: "uplink"}, map[int]int{1: 104, 3: 103, 5: 105}, 0},
		"the same, but it lists LLDP's ports alone":               {map[int]string{101: "uplink", 102: "uplink", 103: "Ethernet3", 104: "uplink"}, 0, map[int]string{1: "uplink"}, map[int]int{1: 104, 3: 103}, 103},
		"the same, and it fits a port":                            {map[int]string{101: "uplink", 102: "uplink", 103: "Ethernet3", 104: "uplink", 105: "Ethernet5"}, 0, map[int]string{1: "uplink", 5: "Ethernet5"}, map[int]int{1: 104, 3: 103, 5: 105}, 103},
		"it gives none of three, but fits a port":                 {map[int]string{101: "uplink", 102: "uplink", 103: "Ethernet3", 104: "uplink", 105: "Ethernet5"}, 0, map[int]string{1: "uplink", 5: "Ethernet5"}, map[int]int{1: 105, 3: 103, 5: 105}, 0},
		"it has no row for three, but fits a port":                {map[int]string{101: "uplink", 102: "uplink", 103: "Ethernet3", 104: "uplink", 105: "Ethernet5"}, 0, map[int]string{1: "uplink", 5: "Ethernet5"}, map[int]int{3: 103, 5: 105}, 0},
		"nothing but three, and the table gives one none of them": {map[int]string{101: "uplink", 102: "uplink", 103: "Ethernet3", 104: "uplink"}, 0, map[int]string{1: "uplink", 2: "uplink", 4: "uplink"}, map[int]int{1: 103, 2: 101, 3: 102, 4: 104}, 0},
		"nothing but three, and another port has one's number":    {map[int]string{3: "Ethernet3", 51: "uplink", 52: "uplink", 53: "uplink", 54: "Ethernet54"}, 0, map[int]string{52: "uplink", 53: "uplink", 54: "uplink"}, nil, 0},
		"nothing but three, and the table alone gives them":       {map[int]string{1: "Ethernet1", 2: "uplink", 3: "uplink", 4: "Ethernet4", 5: "uplink"}, 0, map[int]string{1: "uplink", 2: "uplink", 4: "uplink"}, map[int]int{1: 2, 2: 3, 3: 4, 4: 5}, 4},
		"nothing but three, and they have the numbers":            {map[int]string{3: "Ethernet3", 51: "uplink", 52: "uplink", 53: "uplink", 54: "Ethernet54"}, 0, map[int]string{51: "uplink", 52: "uplink", 53: "uplink"}, nil, 3},
		"it has no row, and one of two is number 0":               {map[int]string{0: "uplink", 102: "uplink", 103: "Ethernet3", 105: "Ethernet5"}, -1, map[int]string{1: "uplink", 5: "Ethernet5"}, map[int]int{3: 103, 5: 105}, 0},
		"the same for a second two, so it is wrong":               {map[int]string{1: "uplink", 2: "uplink", 3: "Ethernet3", 4: "trunk", 5: "trunk", 6: "Ethernet6"}, 0, map[int]string{1: "uplink", 4: "trunk"}, map[int]int{1: 6, 3: 6, 4: 6}, 3},
		"the same for two threes, so it is wrong":                 {map[int]string{1: "uplink", 2: "uplink", 3: "Ethernet3", 4: "trunk", 5: "trunk", 6: "Ethernet6", 7: "uplink", 8: "trunk"}, 0, map[int]string{1: "uplink", 4: "trunk", 6: "Ethernet6"}, map[int]int{1: 6, 3: 6, 4: 6}, 3},
		"the table gives each of two twos its own":                {map[int]string{1: "uplink", 2: "uplink", 3: "Ethernet3", 4: "trunk", 5: "trunk", 6: "Ethernet6"}, 0, map[int]string{1: "uplink", 2: "uplink", 4: "trunk", 5: "trunk"}, map[int]int{1: 1, 2: 2, 3: 6, 4: 4, 5: 5}, 0},
	} {
		for _, common := range []string{"ifName", "ifDescr", "ifName and ifDescr", "MAC"} {
			t.Run(state+", by "+common, func(t *testing.T) {
				d := SNMPData{Interfaces: map[int]WalkedInterface{}, LocPorts: map[int]ID{3: {Subtype: PortSubtypeInterfaceAlias, Value: "core"}}, BasePorts: tc.table}
				var mapped []LocalInterface
				for ifIndex, what := range tc.interfaces {
					w, own := named(what), fmt.Sprintf("p%d", ifIndex)
					switch _, shared := macs[what]; {
					case shared && common == "ifName":
						w.Descr = own
					case shared && common == "ifDescr":
						w.Name = own
					case shared && common == "MAC":
						w = WalkedInterface{Descr: own, Name: own, MAC: hex.EncodeToString([]byte(macs[what]))}
					}
					d.Interfaces[ifIndex] = w
					l := sentPort(ifIndex)
					if ifIndex == tc.virtual {
						l.Type = "virtual"
					}
					mapped = append(mapped, l)
				}
				for n, what := range tc.ids {
					d.LocPorts[n] = ID{Subtype: PortSubtypeInterfaceName, Value: what}
					if mac, shared := macs[what]; shared && common == "MAC" {
						d.LocPorts[n] = ID{Subtype: PortSubtypeMAC, Value: mac}
					}
				}
				assert.Equal(t, tc.want, placedPorts(d, mapped, false)[3])
			})
		}
	}
}

// Ports with one ifName can be one interface in NetBox. An LLDP port with that ID is placed
// on the one whose ifDescr fits it too, if there is one. What it tells about how the device
// numbers its LLDP ports is the same as when they are not: its number can be any of theirs.
func TestPlaceLocalPortsOfPortsThatAreOneInterfaceInNetBox(t *testing.T) {
	const own, around = "et0/0", "Switch port: 1, interface: et0/0"
	one := &Interface{Device: "sw", Name: own}
	for state, tc := range map[string]struct {
		descrs  [2]string // of interfaces 1 and 2
		entries [2]*Interface
		want    map[int]int
	}{
		"the first fits":          {[2]string{own, around}, [2]*Interface{one, one}, map[int]int{1: 1, 3: 3}},
		"the second fits":         {[2]string{around, own}, [2]*Interface{one, one}, map[int]int{1: 2, 3: 3}},
		"both fit":                {[2]string{own, own}, [2]*Interface{one, one}, map[int]int{3: 3}},
		"neither fits":            {[2]string{around, around}, [2]*Interface{one, one}, map[int]int{3: 3}},
		"they have two names":     {[2]string{own, around}, [2]*Interface{one, {Device: "sw", Name: around}}, map[int]int{3: 3}},
		"they are on two devices": {[2]string{own, around}, [2]*Interface{one, {Device: "sw-2", Name: own}}, map[int]int{3: 3}},
		"the first is not sent":   {[2]string{around, own}, [2]*Interface{{Device: "sw", Name: own, Unsent: true}, one}, map[int]int{3: 3}},
		"the second is not sent":  {[2]string{own, around}, [2]*Interface{one, {Device: "sw", Name: own, Unsent: true}}, map[int]int{3: 3}},
		"the first has no entry":  {[2]string{own, around}, [2]*Interface{nil, one}, map[int]int{3: 3}},
		"the second has no entry": {[2]string{own, around}, [2]*Interface{one, nil}, map[int]int{3: 3}},
		"neither of them has one": {[2]string{own, around}, [2]*Interface{}, map[int]int{3: 3}},
	} {
		t.Run(state, func(t *testing.T) {
			d := SNMPData{
				// The name of the last matches the ID too, but is not it.
				Interfaces: map[int]WalkedInterface{1: {Descr: tc.descrs[0], Name: own}, 2: {Descr: tc.descrs[1], Name: own}, 3: named("et0/1"), 4: named("Ethernet0/0")},
				LocPorts:   map[int]ID{1: {Subtype: PortSubtypeInterfaceName, Value: own}, 3: {Subtype: PortSubtypeInterfaceAlias, Value: "core"}},
			}
			mapped := []LocalInterface{sentPort(1), sentPort(2), sentPort(3), sentPort(4)}
			mapped[0].Entry, mapped[1].Entry = tc.entries[0], tc.entries[1]
			assert.Equal(t, tc.want, placedPorts(d, mapped, false))
		})
	}
}

// The same holds when they are more than two, which prove no numbering.
func TestAPortIDOfManyPortsOfOneInterfaceInNetBoxProvesNoNumbering(t *testing.T) {
	d := SNMPData{
		Interfaces: map[int]WalkedInterface{
			1: {Descr: "Ethernet1", Name: "Et1"}, 2: {Descr: "Ethernet2", Name: "Et1"}, 4: {Descr: "Ethernet3", Name: "Et1"},
			5: {Descr: "Ethernet4", Name: "Et1"}, 6: {Descr: "Ethernet5", Name: "Et5"},
		},
		LocPorts: map[int]ID{1: {Subtype: PortSubtypeInterfaceName, Value: "Et1"}, 5: {Subtype: PortSubtypeLocal, Value: "5"}},
	}
	mapped := []LocalInterface{sentPort(1), sentPort(2), sentPort(4), sentPort(5), sentPort(6)}
	for i, w := range mapped {
		mapped[i].Entry = &Interface{Device: "sw", Name: d.Interfaces[w.IfIndex].Name}
	}
	assert.Equal(t, map[int]int{1: 1}, placedPorts(d, mapped, false), "5 is not the port with ifIndex 5")
}

// Ports 4 and 5 prove that a number is an ifIndex. The bridge port table's numbers can be
// LLDP's all the same, unless it has a row that gives one of the two another interface.
// While they can, a number it maps to another interface is not placed, since the device
// has not shown which reading holds; a number the table does not have is an ifIndex.
func TestBothNumberingsProvenAndDisagreeing(t *testing.T) {
	tests := []struct {
		name   string
		bridge map[int]int
		want   map[int]int
	}{
		{"the bridge table maps 6 to another interface", map[int]int{5: 5, 6: 7}, map[int]int{4: 4, 5: 5, 8: 8}},
		{"the same, without a row for 5", map[int]int{6: 7}, map[int]int{4: 4, 5: 5, 8: 8}},
		{"the same, and gives 5 another too", map[int]int{4: 4, 5: 6, 6: 7}, map[int]int{4: 4, 5: 5, 8: 8}},
		{"the same, and gives 4 and 5 another too", map[int]int{4: 5, 5: 6, 6: 7}, map[int]int{4: 4, 5: 5, 6: 6, 8: 8}},
		{"the bridge table maps 6 to itself", map[int]int{5: 5, 6: 6}, map[int]int{4: 4, 5: 5, 6: 6, 8: 8}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := SNMPData{
				Interfaces: map[int]WalkedInterface{
					4: named("Ethernet4"), 5: named("Ethernet5"), 6: named("Ethernet6"), 7: named("Ethernet7"), 8: named("Ethernet8"),
				},
				BasePorts: tt.bridge,
				LocPorts:  map[int]ID{4: {Subtype: 5, Value: "Ethernet4"}, 5: {Subtype: 5, Value: "Ethernet5"}},
				Rem:       []RemRow{{PortNum: 6, HasPortNum: true}, {PortNum: 8, HasPortNum: true}},
			}
			sent := []LocalInterface{sentPort(4), sentPort(5), sentPort(6), sentPort(7), sentPort(8)}
			assert.Equal(t, tt.want, placedPorts(d, sent, false))
		})
	}
}

// An LLDP port can be a LAG, and then its ID is the LAG's name. The label of another port
// can match such a name too, or a VLAN interface's: "1" that of VLAN 1's, "Port1" Po1.
// So only the whole name of an interface that cannot carry a cable, with a letter in it,
// tells that the port is that interface.
func TestPlaceLocalPortsByTheNameOfAnInterfaceWithoutACable(t *testing.T) {
	for _, tt := range []struct {
		name, id string
		own      bool
	}{
		{"port-channel1", "port-channel1", true},
		{"port-channel1", " Port-Channel1 ", true},
		{" port-channel1 ", "port-channel1", true},
		{"1.1", "1.1", true},
		{"Po1", "Port1", false},
		{"GigabitEthernet1/0/1.100", "Gi1/0/1.100", false},
		{"1", "1", false},
		{"0/1", "0/1", false},
	} {
		for _, names := range []WalkedInterface{{Name: tt.name}, {Descr: tt.name, Name: "other"}} {
			t.Run(fmt.Sprintf("%q on %+v", tt.id, names), func(t *testing.T) {
				d := SNMPData{
					Interfaces: map[int]WalkedInterface{5: names, 6: named("Ethernet6"), 7: named("Ethernet7"), 8: named("Ethernet8")},
					LocPorts:   map[int]ID{5: {Subtype: PortSubtypeLocal, Value: tt.id}},
					Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
				}
				mapped := []LocalInterface{sentAs(5, "lag"), sentPort(6), sentPort(7), sentPort(8)}
				want := map[int]int{5: 5}
				if tt.own {
					want[6] = 6
				}
				assert.Equal(t, want, placedPorts(d, mapped, false), "port 6 has only the number of port 5 to go by")

				d.LocPorts = map[int]ID{7: {Subtype: PortSubtypeInterfaceName, Value: "Ethernet7"}, 8: {Subtype: PortSubtypeLocal, Value: tt.id}}
				want = map[int]int{6: 6, 7: 7, 8: 8}
				if tt.own {
					want = map[int]int{7: 7, 8: 5}
				}
				assert.Equal(t, want, placedPorts(d, mapped, false), "port 7 shows that its number is its ifIndex")
			})
		}
	}
}

// A port ID can be the whole of one interface's name and fit another's as a short form, as
// "Ethernet5" fits that of another port "Et5" and "Port5" that of a LAG "Po5". The
// port is the first one then, whichever of its two names it is.
func TestPlaceLocalPortsByAWholeNameBeforeAShortOne(t *testing.T) {
	for name, tt := range map[string]struct {
		interfaces map[int]WalkedInterface
		ids        map[int]string
		want       map[int]int
	}{
		"the ifName": {
			map[int]WalkedInterface{5: {Name: "Ethernet5", Descr: "etp1"}, 6: named("Et5")},
			map[int]string{5: "Ethernet5"},
			map[int]int{5: 5, 9: 9},
		},
		"the ifDescr": {
			map[int]WalkedInterface{5: {Name: "etp1", Descr: "Ethernet5"}, 6: named("Et5")},
			map[int]string{5: "Ethernet5"},
			map[int]int{5: 5, 9: 9},
		},
		"the short form is the whole name": {
			map[int]WalkedInterface{5: named("Ethernet5"), 6: {Name: "Et5", Descr: "Management"}},
			map[int]string{6: "Et5"},
			map[int]int{6: 6, 9: 9},
		},
		"each of two": {
			map[int]WalkedInterface{5: named("Ethernet5"), 6: named("Et5")},
			map[int]string{5: "Ethernet5", 6: "ET5"},
			map[int]int{5: 5, 6: 6, 9: 9},
		},
		"beside a LAG": {
			map[int]WalkedInterface{5: {Name: "Port5"}, 7: {Name: "Po5"}},
			map[int]string{5: "Port5"},
			map[int]int{5: 5, 9: 9},
		},
		"of two ports": {
			map[int]WalkedInterface{5: {Name: "Ethernet5", Descr: "etp1"}, 6: named("Et5"), 8: {Name: "Ethernet5", Descr: "etp2"}},
			map[int]string{5: "Ethernet5", 6: "Et5"},
			map[int]int{6: 6, 9: 9},
		},
		"the ifName, another interface's ifDescr": {
			map[int]WalkedInterface{5: {Name: "Ethernet5", Descr: "etp1"}, 6: {Name: "etp2", Descr: "Ethernet5"}, 8: {Descr: "Ethernet5"}},
			map[int]string{5: "Ethernet5", 6: "etp2"},
			map[int]int{5: 5, 6: 6, 9: 9},
		},
		"the ifDescr of two, and one has no ifName": {
			map[int]WalkedInterface{5: {Descr: "Ethernet5"}, 6: {Name: "etp2", Descr: "Ethernet5"}},
			map[int]string{5: "Ethernet5"},
			map[int]int{5: 5, 9: 9},
		},
		"with a space around it": {
			map[int]WalkedInterface{5: {Name: "Ethernet5", Descr: "etp1"}, 6: named("Et5")},
			map[int]string{5: " Ethernet5 "},
			map[int]int{5: 5, 9: 9},
		},
		"of none, and a short form of both names before one of a single name": {
			map[int]WalkedInterface{5: named("Ethernet5"), 6: {Name: "Ether5", Descr: "Management"}},
			map[int]string{5: "Et5"},
			map[int]int{5: 5, 9: 9},
		},
		"of none, a management port's that is not listed": {
			map[int]WalkedInterface{5: {Name: "Ethernet5", Descr: "etp1"}, 6: named("Ethernet6")},
			map[int]string{3: "eth5", 6: "Ethernet6"},
			map[int]int{6: 6, 9: 9},
		},
	} {
		t.Run(name, func(t *testing.T) {
			// Port 9 has only the numbers of the others to go by.
			tt.interfaces[9] = named("Ethernet9")
			d := SNMPData{Interfaces: tt.interfaces, LocPorts: map[int]ID{9: {Subtype: PortSubtypeLocal, Value: "uplink"}}}
			for n, id := range tt.ids {
				d.LocPorts[n] = ID{Subtype: PortSubtypeInterfaceName, Value: id}
			}
			mapped := []LocalInterface{sentPort(5), sentPort(6), sentAs(7, "lag"), sentPort(8), sentPort(9)}
			assert.Equal(t, tt.want, placedPorts(d, mapped, false))
		})
	}
}

// An interface named "1.1" is virtual when an interface "1" is on the device too. No
// cable can end there, but none may end on another port instead.
func TestPlaceLocalPortsWithADotInTheirNames(t *testing.T) {
	names := []string{"mgmt1", "mgmt2", "mgmt3", "1.1", "1.2", "1.3"}
	mac := func(ifIndex int) string { return fmt.Sprintf("00005e0053%02x", ifIndex) }
	d, mapped := SNMPData{Interfaces: map[int]WalkedInterface{}}, []LocalInterface{}
	for i, name := range names {
		d.Interfaces[i+1] = WalkedInterface{Descr: name, Name: name, MAC: mac(i + 1)}
		mapped = append(mapped, sentPort(i+1))
		if i > 2 {
			mapped[i].Type = "virtual"
		}
	}
	for form, id := range map[string]func(ifIndex int) ID{
		"names": func(ifIndex int) ID { return ID{Subtype: PortSubtypeInterfaceName, Value: names[ifIndex-1]} },
		"macs":  func(ifIndex int) ID { return ID{Subtype: PortSubtypeMAC, Value: mac(ifIndex)} },
	} {
		t.Run(form, func(t *testing.T) {
			// LLDP counts the ports it lists, so its first number is an ifIndex by chance.
			d.LocPorts = map[int]ID{1: id(1), 2: id(4), 3: id(5)}
			assert.Equal(t, map[int]int{1: 1, 2: 4, 3: 5}, placedPorts(d, mapped, false))
		})
	}
}

// A device none of whose port IDs names an interface can still show how it
// numbers its ports: when each port ID has the numbers in the name of the port a
// reading of the LLDP port numbers gives, that reading holds.
func TestPlaceLocalPortsByTheNumbersInTheirIDs(t *testing.T) {
	const local, ifName, ifAlias = PortSubtypeLocal, PortSubtypeInterfaceName, PortSubtypeInterfaceAlias
	ids := func(subtype int, values ...string) map[int]ID { // of ports 1, 2 and so on
		out := map[int]ID{}
		for i, v := range values {
			out[i+1] = ID{Subtype: subtype, Value: v}
		}
		return out
	}
	numbers := func(from, to int) map[int]ID { // each port's own number
		out := map[int]ID{}
		for n := from; n <= to; n++ {
			out[n] = ID{Subtype: local, Value: strconv.Itoa(n)}
		}
		return out
	}
	names := func(from int, values ...string) map[int]WalkedInterface { // with ifIndexes from and up
		out := map[int]WalkedInterface{}
		for i, v := range values {
			out[from+i] = named(v)
		}
		return out
	}
	virtual := func(ifIndexes ...int) map[int]string {
		out := map[int]string{}
		for _, ifIndex := range ifIndexes {
			out[ifIndex] = "virtual"
		}
		return out
	}
	bridge := map[int]int{1: 101, 2: 102, 3: 103}
	inTable := map[int]int{1: 101, 2: 102, 3: 103}
	ownNumber := map[int]int{1: 1, 2: 2, 3: 3}
	none := map[int]int{}

	tests := []struct {
		name       string
		ids        map[int]ID
		interfaces map[int]WalkedInterface
		bridge     map[int]int
		types      map[int]string // of interfaces that are not 1000base-t
		want       map[int]int
	}{
		{
			name: "the ifIndex, with no table", ids: ids(local, "port-001", "port-002", "port-003"),
			interfaces: names(1, "Ethernet1/1", "Ethernet1/2", "Ethernet1/3"), want: ownNumber,
		},
		{
			name: "the ifIndex, with rows for two of the ports", ids: ids(local, "port-001", "port-002", "port-003"),
			interfaces: names(1, "Ethernet1/1", "Ethernet1/2", "Ethernet1/3"), bridge: map[int]int{1: 1, 2: 2}, want: ownNumber,
		},
		{
			name: "the bridge port table", ids: ids(local, "port-001", "port-002", "port-003"),
			interfaces: names(101, "Ethernet1/1", "Ethernet1/2", "Ethernet1/3"), bridge: bridge, want: inTable,
		},
		{
			name: "port ids of the interface name subtype", ids: ids(ifName, "Port 1", "Port 2", "Port 3"),
			interfaces: names(101, "0/1", "0/2", "0/3"), bridge: bridge, want: inTable,
		},

		// An ifIndex of a port that the table gives another interface.
		{
			name: "ids with the LLDP port numbers, where the table leads to other ports", ids: ids(local, "port-001", "port-002", "port-003"),
			interfaces: names(1, "Ethernet1", "Ethernet2", "Ethernet3", "Ethernet4"), bridge: map[int]int{1: 2, 2: 3, 3: 4}, want: none,
		},
		{
			name: "ids with the LLDP port numbers, which are those of the table's ports", ids: ids(local, "port-001", "port-002", "port-003"),
			interfaces: names(1, "mgmt0", "Ethernet1", "Ethernet2", "Ethernet3"), bridge: map[int]int{1: 2, 2: 3, 3: 4}, want: none,
		},
		{
			name: "ids with the numbers of the ifIndexes' ports, where the table leads to other ports", ids: ids(local, "Port 2", "Port 3", "Port 4"),
			interfaces: names(1, "Ethernet2", "Ethernet3", "Ethernet4", "Ethernet5"), bridge: map[int]int{1: 2, 2: 3, 3: 4}, want: ownNumber,
		},
		{
			name: "the same, where the table has a row for one of the ports", ids: ids(local, "Port 2", "Port 3", "Port 4"),
			interfaces: names(1, "Ethernet2", "Ethernet3", "Ethernet4", "Ethernet5"), bridge: map[int]int{1: 2}, want: ownNumber,
		},
		{
			name:       "the same, and an id with the LLDP port number of its port",
			ids:        map[int]ID{1: {Subtype: local, Value: "Port 2"}, 2: {Subtype: local, Value: "Port 3"}, 7: {Subtype: local, Value: "Port 7"}},
			interfaces: map[int]WalkedInterface{1: named("Ethernet2"), 2: named("Ethernet3"), 7: named("Ethernet8")},
			bridge:     map[int]int{1: 2}, want: map[int]int{1: 1, 2: 2, 7: 7},
		},
		{
			name: "one id alone with another number than the LLDP port number", ids: ids(local, "Port 5", "Port 2", "Port 3"),
			interfaces: names(1, "Ethernet5", "Ethernet2", "Ethernet3"), bridge: map[int]int{2: 3}, want: none,
		},
		{
			name: "one id with the number of no port, where the table leads to other ports", ids: ids(local, "Port 2", "Port 3", "Port 9"),
			interfaces: names(1, "Ethernet2", "Ethernet3", "Ethernet4", "Ethernet5"), bridge: map[int]int{1: 2, 2: 3, 3: 4}, want: none,
		},
		{
			name: "ids with the numbers of the table's ports, where the numbers are ifIndexes of others", ids: ids(local, "port-004", "port-005", "port-006"),
			interfaces: map[int]WalkedInterface{
				1: named("Ethernet1"), 2: named("Ethernet2"), 3: named("Ethernet3"),
				101: named("Ethernet4"), 102: named("Ethernet5"), 103: named("Ethernet6"),
			}, bridge: bridge, want: inTable,
		},
		{
			name: "a table that gives two of the ifIndexes to each other", ids: ids(local, "Port 1", "Port 2", "Port 3", "Port 4"),
			interfaces: names(1, "Ethernet1", "Ethernet2", "Ethernet3", "Ethernet4"), bridge: map[int]int{1: 1, 2: 2, 3: 4, 4: 3}, want: none,
		},
		{
			name: "a table that gives one of the ifIndexes to a vlan interface", ids: numbers(1, 3),
			interfaces: map[int]WalkedInterface{1: named("Ethernet1"), 2: named("Ethernet2"), 3: named("Ethernet3"), 203: named("Vlan3")},
			types:      virtual(203), bridge: map[int]int{1: 1, 2: 2, 3: 203}, want: none,
		},
		{
			name: "bare numbers that lead to one port as an ifIndex and to another by the table", ids: numbers(3, 6),
			interfaces: names(3, "lan1", "lan2", "lan3", "lan4"), bridge: map[int]int{1: 3, 2: 4, 3: 5, 4: 6}, want: none,
		},

		// A number that is the ifIndex of no port.
		{
			name: "one number that is a loopback's ifIndex", ids: ids(local, "01", "02", "03"),
			interfaces: map[int]WalkedInterface{
				1: named("lo"), 2: named("eth0"), 3: named("eth1"),
				101: named("Ethernet1/1"), 102: named("Ethernet1/2"), 103: named("Ethernet1/3"),
			},
			types: virtual(1), bridge: bridge, want: inTable,
		},
		{
			name: "one number that is no ifIndex", ids: numbers(1, 3),
			interfaces: map[int]WalkedInterface{
				1: named("eth0"), 2: named("eth1"),
				101: named("Ethernet1/1"), 102: named("Ethernet1/2"), 103: named("Ethernet1/3"),
			}, bridge: bridge, want: inTable,
		},
		{
			name: "vlan interfaces with the numbers and the names", ids: ids(local, "1", "2", "3"),
			interfaces: map[int]WalkedInterface{1: named("Vlan1"), 2: named("Vlan2"), 3: named("Vlan3"), 101: named("Ethernet1"), 102: named("Ethernet2"), 103: named("Ethernet3")},
			types:      virtual(1, 2, 3), bridge: bridge, want: inTable,
		},
		{
			name: "one number without a row", ids: ids(local, "1", "2", "3"),
			interfaces: names(101, "Ethernet1", "Ethernet2", "Ethernet3"), bridge: map[int]int{1: 101, 2: 102}, want: none,
		},
		{
			name: "a management port without a row", ids: ids(local, "1", "2", "management"),
			interfaces: names(101, "Ethernet1", "Ethernet2", "mgmt0"), bridge: map[int]int{1: 101, 2: 102}, want: none,
		},
		{
			name: "a row that leads to no interface", ids: ids(local, "1", "2", "3"),
			interfaces: names(101, "Ethernet1", "Ethernet2"), bridge: bridge, want: none,
		},
		{
			name: "a row that leads to an interface without a cable", ids: ids(local, "1", "2", "3"),
			interfaces: names(101, "Ethernet1", "Ethernet2", "Vlan3"), types: virtual(103), bridge: bridge, want: none,
		},
		{
			name: "a vlan interface's ifIndex, with no table", ids: ids(local, "1", "2", "3"),
			interfaces: names(1, "Ethernet1", "Ethernet2", "Vlan3"), types: virtual(3), want: none,
		},

		// The numbers in an ID and in a name.
		{
			name: "names that hold more numbers than the ids", ids: ids(local, "1/1", "1/2", "1/3"),
			interfaces: names(101, "Ethernet1/0/1", "Ethernet1/0/2", "Ethernet1/0/3"), bridge: bridge, want: inTable,
		},
		{
			name: "ids that hold more numbers than the names", ids: ids(local, "Eth 1/1", "Eth 1/2", "Eth 1/3"),
			interfaces: names(101, "Port1", "Port2", "Port3"), bridge: bridge, want: inTable,
		},
		{
			name: "another unit", ids: ids(local, "2/1", "2/2", "2/3"),
			interfaces: names(101, "Ethernet1/1", "Ethernet1/2", "Ethernet1/3"), bridge: bridge, want: none,
		},
		{
			name: "the same numbers in another order", ids: ids(local, "1/2/1", "1/2/2", "1/2/3"),
			interfaces: names(101, "Ethernet2/1/1", "Ethernet2/1/2", "Ethernet2/1/3"), bridge: bridge, want: none,
		},
		{
			name: "ids that hold the slot and not the port", ids: ids(local, "1", "2", "3"),
			interfaces: names(101, "Ethernet1/1", "Ethernet2/1", "Ethernet3/1"), bridge: bridge, want: none,
		},
		{
			name: "names counted from 0", ids: ids(local, "1", "2", "3"),
			interfaces: names(101, "swp0", "swp1", "swp2"), bridge: bridge, want: none,
		},
		{
			name: "names without a number", ids: ids(local, "1", "2", "3"),
			interfaces: names(1, "a", "b", "c"), bridge: ownNumber, want: none,
		},
		{
			name: "one port that differs", ids: ids(local, "1", "2", "3"),
			interfaces: names(101, "Ethernet1", "Ethernet2", "Ten1"), bridge: bridge, want: none,
		},
		{
			name: "one id without a number", ids: ids(local, "1", "2", "management"),
			interfaces: names(101, "Ethernet1", "Ethernet2", "Ethernet3"), bridge: bridge, want: inTable,
		},
		{
			name: "one id with a number", ids: ids(local, "1", "wan", "management"),
			interfaces: names(101, "Ethernet1", "Ethernet2", "Ethernet3"), bridge: bridge, want: none,
		},

		// One name of the interfaces holds the numbers of every ID.
		{
			name: "the ifDescr alone", ids: ids(local, "1", "2", "3"),
			interfaces: map[int]WalkedInterface{101: {Descr: "Port 1", Name: "a"}, 102: {Descr: "Port 2", Name: "b"}, 103: {Descr: "Port 3", Name: "c"}}, bridge: bridge, want: inTable,
		},
		{
			name: "the ifName alone", ids: ids(local, "1", "2", "3"),
			interfaces: map[int]WalkedInterface{1: {Descr: "Port 1 on Unit 1", Name: "a1"}, 2: {Descr: "Port 2 on Unit 1", Name: "a2"}, 3: {Descr: "Port 3 on Unit 1", Name: "a3"}}, want: ownNumber,
		},
		{
			name: "the ifName of one port and the ifDescr of another", ids: ids(local, "1", "2", "3"),
			interfaces: map[int]WalkedInterface{101: {Descr: "x", Name: "a1"}, 102: {Descr: "x2", Name: "a"}, 103: {Descr: "x3", Name: "a3"}}, bridge: bridge, want: none,
		},

		// Two ports or more with numbers that no other port has.
		{
			name: "one port", ids: ids(local, "1"),
			interfaces: names(101, "Ethernet1"), bridge: bridge, want: none,
		},
		{
			name: "ports whose numbers other ports hold too", ids: ids(local, "Uplink 1", "Uplink 2"),
			interfaces: names(1, "gpon0/1", "gpon0/2", "gpon0/3", "ge0/1", "ge0/2"), want: none,
		},
		{
			name: "ids that hold just the numbers of other ports", ids: ids(local, "Uplink 1", "Uplink 2"),
			interfaces: names(1, "gpon0/1", "gpon0/2", "gpon0/3", "ge1", "ge2"), want: none,
		},
		{
			name: "ports most of which share their numbers", ids: ids(local, "0/1", "0/2", "0/3", "0/4"),
			interfaces: names(1, "gi0/1", "gi0/2", "gi0/3", "gi0/4", "te0/1", "te0/2"), want: map[int]int{1: 1, 2: 2, 3: 3, 4: 4},
		},
		{
			name: "two ports, one of whose numbers another port holds too", ids: ids(local, "Port 1", "Port 2"),
			interfaces: names(1, "Gi1/1", "Gi1/2", "Ap1/1"), want: none,
		},
		{
			name: "ports whose last number other ports hold too", ids: ids(local, "Port 1", "Port 2"),
			interfaces: names(1, "0/1", "0/2", "3/1", "3/2"), want: map[int]int{1: 1, 2: 2},
		},
		{
			name: "ports whose numbers vlan interfaces hold too", ids: ids(local, "Port 1", "Port 2", "Port 3"),
			interfaces: names(1, "Ethernet1", "Ethernet2", "Ethernet3", "Vlan1", "Vlan2", "Vlan3"), types: virtual(4, 5, 6), want: ownNumber,
		},
		{
			name: "two ports with one id", ids: ids(local, "1", "2", "1"),
			interfaces: names(101, "Ethernet1/1", "Ethernet1/2", "Ethernet2/1"), bridge: bridge, want: none,
		},
		{
			name: "ids that differ only in their letters", ids: ids(local, "copper 1", "copper 2", "fibre 1"),
			interfaces: names(101, "Ten1", "Ethernet2", "Ethernet1"), bridge: bridge, want: none,
		},
		{
			name: "port 11 of slot 1 and port 1 of slot 11", ids: ids(local, "1/11", "11/1"),
			interfaces: names(101, "Ethernet1/11", "Ethernet11/1"), bridge: bridge, want: map[int]int{1: 101, 2: 102},
		},
		{
			name: "one port in each slot", ids: ids(local, "1/1", "2/1", "3/1"),
			interfaces: names(101, "Ethernet1/1", "Ethernet2/1", "Ethernet3/1"), bridge: bridge, want: inTable,
		},
		{
			name: "the slot after the port, as PROFINET has it", ids: ids(local, "port-001-00001", "port-002-00001", "port-001-00002"),
			interfaces: names(101, "P1.1", "P1.2", "P2.1"), bridge: bridge, want: inTable,
		},
		{
			name: "the slot after the port, and another slot in the names", ids: ids(local, "port-001-00002", "port-002-00002", "port-003-00002"),
			interfaces: names(101, "P1.1", "P1.2", "P1.3"), bridge: bridge, want: none,
		},
		{
			name: "the name of the device after the port", ids: ids(local, "port-001.switch-9", "port-002.switch-9", "port-003-00001.switch-9"),
			interfaces: names(101, "P1.1", "P1.2", "P1.3"), bridge: bridge, want: inTable,
		},
		{
			name: "the slot before the port", ids: ids(local, "port-001-001", "port-001-002", "port-002-001"),
			interfaces: names(101, "P1.1", "P1.2", "P2.1"), bridge: bridge, want: inTable,
		},
		{
			name: "ids that only start as those of PROFINET", ids: ids(local, "port-1001", "port-1002", "port-1003"),
			interfaces: names(101, "Port1001", "Port1002", "Port1003"), bridge: bridge, want: inTable,
		},
		{
			name: "a slot and a port with a dot between them", ids: ids(local, "port-1.1", "port-1.2", "port-2.1"),
			interfaces: names(101, "P1.1", "P1.2", "P2.1"), bridge: bridge, want: inTable,
		},
		{
			name: "ports whose names differ in the speed alone", ids: ids(local, "1/1", "1/2"),
			interfaces: names(1, "GigabitEthernet 1/1", "GigabitEthernet 1/2", "10GigabitEthernet 1/1", "10GigabitEthernet 1/2"), want: none,
		},
		{
			name: "ports whose names differ in a speed with a dot", ids: ids(local, "Port 1", "Port 2"),
			interfaces: names(1, "10GE1/0/1", "10GE1/0/2", "2.5GE1/0/1", "2.5GE1/0/2"), want: none,
		},
		{
			name: "names that start with a speed", ids: ids(local, "10ge 1", "10ge 2", "40ge 3"),
			interfaces: names(1, "10GE1/0/1", "10GE1/0/2", "40GE1/0/3"), want: ownNumber,
		},
		{
			name: "names that start with the slot", ids: ids(local, "1/1", "2/1", "3/1"),
			interfaces: names(1, "1a1", "2a1", "3a1"), want: ownNumber,
		},
		{
			name: "names with one number and a letter", ids: ids(local, "Port 1", "Port 2", "Port 3"),
			interfaces: names(1, "1g", "2g", "3g"), want: ownNumber,
		},

		// A count of the ports, with the count as port ID.
		{
			name: "a count with one port more than the numbers have labels", ids: numbers(1, 4),
			interfaces: map[int]WalkedInterface{1: named("Ethernet1"), 2: named("Ethernet2"), 3: named("Ethernet3"), 100: named("mgmt0")}, bridge: ownNumber, want: none,
		},
		{
			name: "a count in which a management port has a number of another", ids: numbers(1, 4),
			interfaces: names(1, "Ethernet1", "Ethernet2", "Ethernet3", "mgmt0"), want: none,
		},
		{
			name: "a count from 2", ids: numbers(2, 4),
			interfaces: names(101, "Ethernet1", "Ethernet2", "Ethernet3"), bridge: bridge, want: none,
		},
		{
			name: "a count from 0", ids: numbers(0, 3),
			interfaces: names(101, "Ethernet1", "Ethernet2", "Ethernet3", "Ethernet4"), bridge: map[int]int{1: 101, 2: 102, 3: 103, 4: 104}, want: none,
		},

		{
			name: "names and ids that count from 0", ids: ids(local, "port 0", "port 1"),
			interfaces: names(101, "eth0", "eth1"), bridge: map[int]int{1: 101, 2: 102}, want: map[int]int{1: 101, 2: 102},
		},

		// Text someone typed.
		{
			name: "text someone typed", ids: ids(ifAlias, "1", "2", "3"),
			interfaces: names(101, "Ethernet1", "Ethernet2", "Ethernet3"), bridge: bridge, want: none,
		},
		{
			name:       "text someone typed does not count against the rest",
			ids:        map[int]ID{1: {Subtype: local, Value: "1"}, 2: {Subtype: local, Value: "2"}, 3: {Subtype: ifAlias, Value: "to port 9"}},
			interfaces: names(101, "Ethernet1", "Ethernet2", "Ethernet3"), bridge: bridge, want: inTable,
		},
		{
			name:       "text someone typed is no second port with the id",
			ids:        map[int]ID{1: {Subtype: local, Value: "1"}, 2: {Subtype: local, Value: "2"}, 3: {Subtype: ifAlias, Value: "2"}},
			interfaces: names(101, "Ethernet1", "Ethernet2", "Ethernet3"), bridge: bridge, want: inTable,
		},
		{
			name:       "a port id that names its interface decides alone",
			ids:        map[int]ID{1: {Subtype: local, Value: "1"}, 2: {Subtype: local, Value: "2"}, 3: {Subtype: ifName, Value: "Ethernet7"}},
			interfaces: map[int]WalkedInterface{101: named("a/1"), 102: named("a/2"), 103: named("a/3"), 107: named("Ethernet7")}, bridge: bridge, want: map[int]int{3: 107},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := SNMPData{Interfaces: tt.interfaces, BasePorts: tt.bridge, LocPorts: tt.ids}
			if len(tt.bridge) > 0 { // and a row of a port without LLDP
				d.Interfaces, d.BasePorts = maps.Clone(tt.interfaces), maps.Clone(tt.bridge)
				d.Interfaces[900], d.BasePorts[900] = named("console"), 900
			}
			assert.Equal(t, tt.want, placedPorts(d, sentPorts(d.Interfaces, tt.types), false))
		})
	}
}

// sentPorts gives every interface as one the read sends, a 1000base-t port
// unless types says another.
func sentPorts(interfaces map[int]WalkedInterface, types map[int]string) []LocalInterface {
	var out []LocalInterface
	for ifIndex := range interfaces {
		l := sentPort(ifIndex)
		if typ, ok := types[ifIndex]; ok {
			l.Type = typ
		}
		out = append(out, l)
	}
	return out
}

// Numbers higher than a count of the ports gets to are ifIndexes or bridge port
// numbers. One alone can be that of a port numbered apart.
func TestPlaceLocalPortsByNumbersNoCountReaches(t *testing.T) {
	const local = PortSubtypeLocal
	walk := func(ifIndexes ...int) map[int]WalkedInterface { // swp1, swp2 and so on
		out := map[int]WalkedInterface{}
		for i, ifIndex := range ifIndexes {
			out[ifIndex] = named(fmt.Sprintf("swp%d", i+1))
		}
		return out
	}
	lists := func(id func(i, n int) string, numbers ...int) map[int]ID {
		out := map[int]ID{}
		for i, n := range numbers {
			out[n] = ID{Subtype: local, Value: id(i+1, n)}
		}
		return out
	}
	silent := func(int, int) string { return "downlink" }
	label := func(i, _ int) string { return strconv.Itoa(i) }
	next := func(i, _ int) string { return strconv.Itoa(i + 1) } // the label of the port after it
	again := func(_, n int) string { return fmt.Sprintf("port-%d", n) }
	unit := func(_, n int) string { return fmt.Sprintf("1/%d", n) }
	square := func(i, _ int) string { return strconv.Itoa(i * i) }
	to := func(add int, numbers ...int) map[int]int {
		out := map[int]int{}
		for _, n := range numbers {
			out[n] = n + add
		}
		return out
	}
	virtual := func(ifIndexes ...int) map[int]string {
		out := map[int]string{}
		for _, ifIndex := range ifIndexes {
			out[ifIndex] = "virtual"
		}
		return out
	}
	none := map[int]int{}
	stack := []int{101, 102, 103, 201, 202, 203}
	units := map[int]WalkedInterface{
		101: named("1/0/1"), 102: named("1/0/2"), 103: named("2/0/1"),
		201: named("2/0/2"), 202: named("2/0/3"), 203: named("2/0/4"),
	}
	other := []int{1101, 1102, 1103, 1201, 1202, 1203}
	for name, tt := range map[string]struct {
		interfaces map[int]WalkedInterface
		ids        map[int]ID
		bridge     map[int]int
		types      map[int]string // of interfaces that are not 1000base-t
		want       map[int]int
	}{
		"ids without a number":                            {walk(stack...), lists(silent, stack...), nil, nil, to(0, stack...)},
		"ids with the numbers of the names":               {walk(stack...), lists(label, stack...), nil, nil, to(0, stack...)},
		"ids with the LLDP port numbers":                  {walk(stack...), lists(again, stack...), nil, nil, to(0, stack...)},
		"ids that end in the LLDP port numbers":           {walk(stack...), lists(unit, stack...), nil, nil, to(0, stack...)},
		"ids with other numbers":                          {walk(stack...), lists(next, stack...), nil, nil, none},
		"ids that count on where the names start again":   {units, lists(label, stack...), nil, nil, to(0, stack...)},
		"ids of which one has the number of its name":     {units, lists(square, stack...), nil, nil, none},
		"the same, and a row for each port":               {walk(stack...), lists(next, stack...), to(0, stack...), nil, to(0, stack...)},
		"the same, and rows of other ports":               {walk(append(stack, 204)...), lists(next, stack...), to(0, append(stack, 204)...), nil, to(0, stack...)},
		"the same, and rows for two, and of another port": {walk(append(stack, 204)...), lists(next, stack...), to(0, 101, 203, 204), nil, to(0, stack...)},
		"the same, and a row for one":                     {walk(stack...), lists(next, stack...), to(0, 101), nil, none},
		"the same, and rows of which one leads elsewhere": {walk(stack...), lists(next, stack...), map[int]int{101: 101, 102: 102, 103: 201}, nil, none},
		"a row that gives a number another port":          {walk(stack...), lists(silent, stack...), map[int]int{101: 102}, nil, none},
		"the same, and ids with the LLDP port numbers":    {walk(stack...), lists(again, stack...), map[int]int{101: 102}, nil, none},
		"the same, and ids with the numbers of the names": {walk(stack...), lists(label, stack...), map[int]int{101: 102}, nil, to(0, stack...)},
		"mac addresses no interface has": {walk(stack...), map[int]ID{
			101: {Subtype: PortSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x01"}, 201: {Subtype: PortSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x02"},
		}, nil, nil, to(0, 101, 201)},

		"rows that lead elsewhere":                  {walk(other...), lists(next, stack...), to(1000, stack...), nil, to(1000, stack...)},
		"the same, and a port without a row":        {walk(other...), lists(silent, stack...), to(1000, stack[1:]...), nil, none},
		"rows that lead elsewhere, of a count":      {walk(101, 102, 103, 104), lists(silent, 1, 2, 3), to(100, 1, 2, 3, 4), nil, none},
		"numbers of a count that lead to ifIndexes": {walk(1, 2, 3, 4), lists(silent, 1, 2, 3), to(0, 1, 2, 3, 4), nil, none},

		"two higher than a count from 2 gets":       {walk(1, 5, 6), lists(silent, 1, 5, 6), nil, nil, to(0, 1, 5, 6)},
		"one of them as high as such a count gets":  {walk(1, 4, 5), lists(silent, 1, 4, 5), nil, nil, none},
		"the two beside interfaces without a cable": {walk(1, 5, 6, 11, 12, 13), lists(silent, 1, 5, 6), nil, virtual(11, 12, 13), to(0, 1, 5, 6)},
		"the two beside a port without LLDP":        {walk(1, 5, 6, 11), lists(silent, 1, 5, 6), nil, nil, none},
		"a count, and a management port's ifIndex":  {walk(1, 2, 3, 1000), lists(silent, 1, 2, 3, 1000), nil, nil, none},

		"a number that is no ifIndex":             {walk(101, 102, 103, 201, 202), lists(silent, stack...), nil, nil, none},
		"a number that is the ifIndex of no port": {walk(stack...), lists(silent, stack...), nil, virtual(203), none},
		"one port": {walk(stack...), lists(silent, 101), to(0, stack...), nil, none},
		"another port's ID names an interface elsewhere": {walk(stack...), map[int]ID{101: {Subtype: local, Value: "downlink"}, 102: {Subtype: local, Value: "swp6"}}, nil, nil, map[int]int{102: 203}},
	} {
		t.Run(name, func(t *testing.T) {
			d := SNMPData{Interfaces: tt.interfaces, BasePorts: tt.bridge, LocPorts: tt.ids}
			assert.Equal(t, tt.want, placedPorts(d, sentPorts(tt.interfaces, tt.types), false))
		})
	}
}

// A bridge port table that lists LLDP's ports and no other is taken to number them,
// unless the port IDs tell otherwise.
func TestPlaceLocalPortsOfTheBridgePortTable(t *testing.T) {
	const local = PortSubtypeLocal
	names := func(from int, values ...string) map[int]WalkedInterface { // with ifIndexes from and up
		out := map[int]WalkedInterface{}
		for i, v := range values {
			out[from+i] = named(v)
		}
		return out
	}
	ids := func(subtype int, values ...string) map[int]ID { // of ports 1, 2 and so on
		out := map[int]ID{}
		for i, v := range values {
			out[i+1] = ID{Subtype: subtype, Value: v}
		}
		return out
	}
	none := map[int]int{}
	table := map[int]int{1: 101, 2: 102, 3: 103}
	own := map[int]int{1: 1, 2: 2, 3: 3}
	four := map[int]int{1: 101, 2: 102, 3: 103, 4: 104}
	ports := names(101, "Ethernet1/11", "Ethernet1/12", "Ethernet1/13")
	silent := ids(local, "left", "middle", "right")
	macs := ids(PortSubtypeMAC, "\x00\x00\x5e\x00\x53\x35", "\x00\x00\x5e\x00\x53\x36", "\x00\x00\x5e\x00\x53\x37") // 0x35 is a "5" as text
	// Ports 2 to 5, and a VLAN interface with the number, the label and the MAC of LLDP port 1.
	vlan := names(1, "1", "Ethernet1/11", "Ethernet1/12", "Ethernet1/13", "Ethernet1/14")
	vlan[1] = WalkedInterface{Descr: "1", Name: "1", MAC: "00005e005335"}
	next := map[int]int{1: 2, 2: 3, 3: 4}
	for name, tt := range map[string]struct {
		interfaces map[int]WalkedInterface
		ids        map[int]ID
		bridge     map[int]int
		types      map[int]string // of interfaces that are not 1000base-t
		want       map[int]int
	}{
		"ids without a number":           {ports, silent, table, nil, table},
		"mac addresses no interface has": {ports, macs, table, nil, table},
		"the same as text of the device": {ports, ids(local, "00:00:5e:00:53:35", "00:00:5e:00:53:36", "00:00:5e:00:53:37"), table, nil, table},
		"text someone typed":             {ports, ids(PortSubtypeInterfaceAlias, "1/21", "1/22", "1/23"), table, nil, table},
		"numbers in two bytes":           {ports, ids(local, "\x00\x35", "\x00\x36", "\x00\x37"), table, nil, table},
		"the same in four, low first":    {ports, ids(local, "\x35\x00\x00\x00", "\x36\x00\x00\x00", "\x37\x00\x00\x00"), table, nil, table},
		"text that ends in a NUL":        {names(1, "Port 5", "Port 6", "Port 7"), ids(local, "5\x00", "6\x00", "7\x00"), nil, nil, own},
		"numbers that are the ifIndexes": {names(1, "a", "b", "c"), silent, own, nil, own},

		"ids with the LLDP port numbers":                   {ports, ids(local, "1", "2", "3"), table, nil, table},
		"the same, and names counted from 0":               {names(1, "swp00", "swp01", "swp02"), ids(local, "1", "2", "3"), own, nil, own},
		"the same, and names that start again":             {names(1, "Ethernet Port 1", "Ethernet Port 2", "Ethernet Port G1"), ids(local, "1", "2", "3"), own, nil, own},
		"ids with other numbers than the names":            {ports, ids(local, "1/12", "1/13", "1/14"), table, nil, none},
		"one id with another number than its name":         {ports, ids(local, "1", "2", "1/14"), table, nil, none},
		"the same, beside two with the numbers of theirs":  {ports, ids(local, "1/11", "1/12", "1/14"), table, nil, table},
		"the same, beside one with the numbers of its own": {ports, ids(local, "1/11", "2", "1/14"), table, nil, none},
		"numbers of the ports in the ifDescr alone":        {map[int]WalkedInterface{101: {Descr: "Port 7", Name: "x1"}, 102: {Descr: "Port 8", Name: "x2"}}, ids(local, "7", "8"), map[int]int{1: 101, 2: 102}, nil, map[int]int{1: 101, 2: 102}},
		"a row of a port without LLDP":                     {names(101, "a", "b", "c", "d"), silent, four, nil, none},
		"a row of a vlan interface":                        {names(101, "a", "b", "c", "d"), silent, four, map[int]string{104: "virtual"}, table},
		"a row that leads to no interface":                 {names(101, "a", "b", "c"), silent, four, nil, table},
		"the same for a port with LLDP":                    {names(101, "a", "b"), silent, table, nil, none},
		"a port without a row":                             {names(101, "a", "b", "c"), silent, map[int]int{1: 101, 2: 102}, nil, none},
		"a row that leads to an interface without a cable": {names(101, "a", "b", "c"), silent, table, map[int]string{103: "virtual"}, none},
		"one port": {names(101, "a"), ids(local, "left"), map[int]int{1: 101}, nil, none},
		"numbers that are the ifIndexes of other ports":         {names(1, "a", "b", "c", "d"), silent, map[int]int{1: 2, 2: 3, 3: 4}, nil, none},
		"numbers that are the ifIndexes of vlan interfaces":     {names(1, "a", "b", "c", "d", "e", "f"), silent, map[int]int{1: 4, 2: 5, 3: 6}, map[int]string{1: "virtual", 2: "virtual", 3: "virtual"}, map[int]int{1: 4, 2: 5, 3: 6}},
		"ids that show the ifIndexes, where the table leads on": {names(1, "e21", "e22", "e23", "e24"), ids(local, "21", "22", "23"), map[int]int{1: 2, 2: 3, 3: 4}, nil, own},

		// A LAG in the table, and none of its members, as many devices list it.
		"a row of a LAG for that of a port":                     {names(1, "a", "b", "c", "lag"), silent, map[int]int{1: 1, 2: 2, 4: 4}, map[int]string{4: "lag"}, own},
		"the same, and ids with the LLDP port numbers":          {names(1, "swp00", "swp01", "swp02", "lag"), ids(local, "1", "2", "3"), map[int]int{1: 1, 2: 2, 4: 4}, map[int]string{4: "lag"}, own},
		"the same, and an id with another number than its name": {names(1, "e21", "e22", "e23", "lag"), ids(local, "1", "2", "24"), map[int]int{1: 1, 2: 2, 4: 4}, map[int]string{4: "lag"}, none},
		"a row of a LAG for that of a port, and of vlan interfaces": {
			names(1, "a", "b", "c", "lag", "vlan1", "vlan2", "vlan3", "vlan4", "vlan5", "vlan6"), silent,
			map[int]int{1: 1, 2: 2, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8, 9: 9, 10: 10},
			map[int]string{4: "lag", 5: "virtual", 6: "virtual", 7: "virtual", 8: "virtual", 9: "virtual", 10: "virtual"},
			own,
		},
		"a row of a LAG for those of all ports but one": {names(1, "a", "b", "c", "lag"), silent, map[int]int{1: 1, 4: 4}, map[int]string{4: "lag"}, none},
		"a row of a LAG for that of a port, and one of another": {
			names(1, "a", "b", "c", "lag", "d", "vlan1", "vlan2", "vlan3", "vlan4", "vlan5", "vlan6"), silent,
			map[int]int{1: 1, 2: 2, 4: 4, 5: 5, 6: 6, 7: 7, 8: 8, 9: 9, 10: 10, 11: 11},
			map[int]string{4: "lag", 6: "virtual", 7: "virtual", 8: "virtual", 9: "virtual", 10: "virtual", 11: "virtual"},
			none,
		},
		"a row of a LAG for that of a port, and one that leads elsewhere": {
			names(1, "a", "b", "c", "d", "lag"), ids(local, "left", "middle", "right", "top"),
			map[int]int{1: 1, 2: 2, 3: 4, 5: 5},
			map[int]string{5: "lag"},
			none,
		},
		"a row of a LAG for that of a port, and a port after it that LLDP leaves out": {
			names(1, "a", "b", "c", "d", "lag"), silent, map[int]int{1: 1, 2: 2, 5: 5}, map[int]string{5: "lag"}, own,
		},
		"a row of a LAG, and numbers that are not the ifIndexes": {names(101, "a", "b", "c", "lag"), silent, map[int]int{1: 101, 2: 102, 4: 104}, map[int]string{104: "lag"}, none},
		"a row of a LAG, and one for each port":                  {names(101, "a", "b", "c", "lag"), silent, four, map[int]string{104: "lag"}, table},
		"a row of a vlan interface, and none for a port":         {names(1, "a", "b", "c", "vlan"), silent, map[int]int{1: 1, 2: 2, 4: 4}, map[int]string{4: "virtual"}, none},
		"a LAG without a row, and none for a port":               {names(1, "a", "b", "c", "lag"), silent, map[int]int{1: 1, 2: 2}, map[int]string{4: "lag"}, none},

		"a mac that a vlan interface alone has":      {vlan, macs, next, map[int]string{1: "virtual"}, next},
		"the same, and a row of a port without LLDP": {vlan, macs, map[int]int{1: 2, 2: 3, 3: 4, 4: 5}, map[int]string{1: "virtual"}, none},
		"the same, of the type of a port":            {vlan, macs, next, nil, map[int]int{1: 1}},
		"a label that is a vlan interface's name":    {vlan, ids(local, "1", "2", "3"), next, map[int]string{1: "virtual"}, next},
	} {
		t.Run(name, func(t *testing.T) {
			d := SNMPData{Interfaces: tt.interfaces, BasePorts: tt.bridge, LocPorts: tt.ids}
			assert.Equal(t, tt.want, placedPorts(d, sentPorts(tt.interfaces, tt.types), false))
		})
	}
}

// Some agents list a management port that is no interface of the walk and has no row in
// the bridge port table, with a number far above the others. It does not speak against
// theirs. A number that a count of the ports can get to from the others does.
func TestPlaceLocalPortsBesideAPortNumberedApart(t *testing.T) {
	walk := func(ifIndexes ...int) map[int]WalkedInterface {
		out := map[int]WalkedInterface{}
		for i, ifIndex := range ifIndexes {
			out[ifIndex] = named(fmt.Sprintf("Ethernet%d", i+1))
		}
		return out
	}
	silent := func(int) string { return "downlink" }
	port := func(n int) string { return fmt.Sprintf("port %d", n%1000) }
	byID := func(n int) string { return strconv.Itoa(1000 + n) }
	lists := func(id func(int) string, numbers ...int) map[int]ID {
		out := map[int]ID{}
		for _, n := range numbers {
			out[n] = ID{Subtype: PortSubtypeLocal, Value: id(n)}
		}
		return out
	}
	none := map[int]int{}
	own := map[int]int{1: 1, 2: 2, 3: 3}
	with := func(rows map[int]int, n, ifIndex int) map[int]int {
		out := maps.Clone(rows)
		out[n] = ifIndex
		return out
	}
	table := map[int]int{1: 101, 2: 102, 3: 103}
	for name, tt := range map[string]struct {
		interfaces map[int]WalkedInterface
		ids        map[int]ID
		bridge     map[int]int
		types      map[int]string // of interfaces that are not 1000base-t
		want       map[int]int
	}{
		"low ifIndexes":               {walk(1, 2, 3), lists(silent, 1, 2, 3, 4000), own, nil, own},
		"the same, and a LAG's row":   {walk(1, 2, 3, 9), lists(silent, 1, 2, 3, 4000), map[int]int{1: 1, 2: 2, 9: 9}, map[int]string{9: "lag"}, own},
		"high ifIndexes":              {walk(2101, 2102), lists(silent, 2101, 2102, 4000), nil, nil, map[int]int{2101: 2101, 2102: 2102}},
		"bridge port numbers":         {walk(101, 102, 103), lists(silent, 1, 2, 3, 4000), table, nil, table},
		"numbers in the port ids":     {walk(1, 2, 3), lists(port, 1, 2, 3, 4009), nil, nil, own},
		"port ids that are ifIndexes": {walk(1001, 1002, 1003), lists(byID, 1, 2, 3, 4000), nil, nil, map[int]int{1: 1001, 2: 1002, 3: 1003}},
		"the same, with its own":      {walk(1001, 1100), lists(byID, 1, 100), nil, nil, map[int]int{1: 1001, 100: 1100}},
		"or with a vlan interface's":  {walk(1001, 1002, 5000), lists(byID, 1, 2, 4000), nil, map[int]string{5000: "virtual"}, map[int]int{1: 1001, 2: 1002, 4000: 5000}},

		"higher by more than there are ports":       {walk(1, 2, 3), lists(silent, 1, 2, 3, 8), own, nil, own},
		"higher by as many as there are ports":      {walk(1, 2, 3), lists(silent, 1, 2, 3, 7), own, nil, none},
		"the same beside ports without LLDP":        {walk(1, 2, 3, 4, 5, 6, 7, 8, 9, 10), lists(silent, 1, 2, 3, 13), own, nil, none},
		"two such ports":                            {walk(1, 2, 3), lists(silent, 1, 2, 3, 4000, 9000), own, nil, none},
		"one more number that no count gets to":     {walk(1, 2, 100), lists(silent, 1, 2, 100, 4000), nil, nil, none},
		"an interface that cannot carry a cable":    {walk(1, 2, 3, 4000), lists(silent, 1, 2, 3, 4000), own, map[int]string{4000: "virtual"}, none},
		"a row that leads to such an interface":     {walk(1, 2, 3, 9), lists(silent, 1, 2, 3, 4000), with(own, 4000, 9), map[int]string{9: "virtual"}, none},
		"a row that leads to no interface it walks": {walk(1, 2, 3), lists(silent, 1, 2, 3, 4000), with(own, 4000, 9), nil, none},
	} {
		t.Run(name, func(t *testing.T) {
			d := SNMPData{Interfaces: tt.interfaces, BasePorts: tt.bridge, LocPorts: maps.Clone(tt.ids)}
			assert.Equal(t, tt.want, placedPorts(d, sentPorts(tt.interfaces, tt.types), false))
			assert.Equal(t, tt.ids, d.LocPorts, "the device's own data stay as they are")
		})
	}
}

// Some agents give every bridge port the ifIndex 0. That names no interface, so it
// does not speak against numbers that are ifIndexes.
func TestPlaceLocalPortsWhenTheBridgePortTableNamesNoInterface(t *testing.T) {
	for name, tc := range map[string]struct {
		first int
		id    string // # stands for the port
	}{
		"numbers no count reaches": {101, "uplink"},
		"numbers in the port ids":  {1, "port #"},
	} {
		t.Run(name, func(t *testing.T) {
			rows, want := map[string]string{}, map[int]int{}
			var mapped []LocalInterface
			for i := range 4 {
				n := strconv.Itoa(tc.first + i)
				rows[ifNameOID+n] = fmt.Sprintf("1/%d", i+1)
				rows[lldpLoc+"7.1.2."+n] = "7"
				rows[lldpLoc+"7.1.3."+n] = strings.ReplaceAll(tc.id, "#", strconv.Itoa(i+1))
				rows[basePortOI+n] = "0"
				mapped = append(mapped, sentPort(tc.first+i))
				want[tc.first+i] = tc.first + i
			}
			assert.Equal(t, want, placedPorts(ParseSNMP(maps.All(rows)), mapped, false))
		})
	}
}

// A port ID that is nothing but a number can be the port's ifIndex, whatever the
// LLDP port number counts. It is when no count of the ports gets to the numbers.
func TestPlaceLocalPortsByIDsThatAreIfIndexes(t *testing.T) {
	const local = PortSubtypeLocal
	walk := func(ifIndexes ...int) map[int]WalkedInterface {
		out := map[int]WalkedInterface{}
		for i, ifIndex := range ifIndexes {
			out[ifIndex] = named(fmt.Sprintf("1/1/%d", i+1))
		}
		return out
	}
	ids := func(subtype int, values ...string) map[int]ID { // of ports 1, 2 and so on
		out := map[int]ID{}
		for i, v := range values {
			out[i+1] = ID{Subtype: subtype, Value: v}
		}
		return out
	}
	none := map[int]int{}
	byID := map[int]int{1: 1001, 2: 1002, 3: 1003}
	three := walk(1001, 1002, 1003)
	for name, tt := range map[string]struct {
		interfaces map[int]WalkedInterface
		ids        map[int]ID
		bridge     map[int]int
		types      map[int]string // of interfaces that are not 1000base-t
		want       map[int]int
	}{
		"no table":                             {three, ids(local, "1001", "1002", "1003"), nil, nil, byID},
		"of the interface name subtype":        {three, ids(PortSubtypeInterfaceName, " 1001", "1002", "1003 "), nil, nil, byID},
		"rows for some of the ports":           {three, ids(local, "1001", "1002", "1003"), map[int]int{2: 1002}, nil, byID},
		"in another order than the ports":      {three, ids(local, "1003", "1001", "1002"), nil, nil, map[int]int{1: 1003, 2: 1001, 3: 1002}},
		"LLDP port numbers that are ifIndexes": {walk(1, 2, 3, 1001, 1002, 1003), ids(local, "1001", "1002", "1003"), nil, nil, byID},
		"a row that gives another port":        {three, ids(local, "1001", "1002", "1003"), map[int]int{3: 1002}, nil, none},
		"one that is no number":                {three, ids(local, "1001", "1002", "port-1003"), nil, nil, none},
		"one that is no ifIndex":               {three, ids(local, "1001", "1002", "1004"), nil, nil, none},
		"one that is a vlan interface's":       {three, ids(local, "1001", "1002", "1003"), nil, map[int]string{1003: "virtual"}, none},
		"text someone typed":                   {three, ids(PortSubtypeInterfaceAlias, "1001", "1002", "1003"), nil, nil, none},
		"numbers of a count":                   {walk(2, 3, 4), ids(local, "2", "3", "4"), nil, nil, none},
		"one number no count gets to":          {walk(2, 3, 1003), ids(local, "2", "3", "1003"), nil, nil, none},
		"two numbers no count gets to":         {walk(2, 1002, 1003), ids(local, "2", "1002", "1003"), nil, nil, map[int]int{1: 2, 2: 1002, 3: 1003}},
	} {
		t.Run(name, func(t *testing.T) {
			d := SNMPData{Interfaces: tt.interfaces, BasePorts: tt.bridge, LocPorts: tt.ids}
			assert.Equal(t, tt.want, placedPorts(d, sentPorts(tt.interfaces, tt.types), false))
		})
	}
}

// A neighbor can be on an LLDP port number the device lists no port for. It goes by
// the reading the others show, unless the table gives the number another interface.
func TestPlaceLocalPortsOfANumberWithoutAPortID(t *testing.T) {
	d := SNMPData{
		Interfaces: map[int]WalkedInterface{1: named("Ethernet1"), 2: named("Ethernet2"), 3: named("Ethernet3"), 4: named("Ethernet4")},
		LocPorts:   map[int]ID{1: {Subtype: PortSubtypeLocal, Value: "port-1"}, 2: {Subtype: PortSubtypeLocal, Value: "port-2"}},
		Rem:        []RemRow{{PortNum: 3, HasPortNum: true}},
	}
	mapped := sentPorts(d.Interfaces, nil)
	assert.Equal(t, map[int]int{1: 1, 2: 2, 3: 3}, placedPorts(d, mapped, false))
	d.BasePorts = map[int]int{1: 1, 2: 2}
	assert.Equal(t, map[int]int{1: 1, 2: 2, 3: 3}, placedPorts(d, mapped, false))
	d.BasePorts = map[int]int{3: 4}
	assert.Equal(t, map[int]int{1: 1, 2: 2}, placedPorts(d, mapped, false))

	d.LocPorts = map[int]ID{1: {Subtype: PortSubtypeLocal, Value: "left"}, 2: {Subtype: PortSubtypeLocal, Value: "right"}}
	d.BasePorts = map[int]int{1: 1, 2: 2}
	assert.Equal(t, map[int]int{1: 1, 2: 2}, placedPorts(d, mapped, false), "a bridge port table that lists LLDP's ports has no row for it")

	d.Interfaces[1], d.Interfaces[2] = named("Ethernet11"), named("Ethernet12")
	d.LocPorts = map[int]ID{1: {Subtype: PortSubtypeLocal, Value: "port-11"}, 2: {Subtype: PortSubtypeLocal, Value: "port-12"}}
	d.BasePorts = map[int]int{1: 2, 2: 3, 3: 4}
	assert.Equal(t, map[int]int{1: 1, 2: 2, 3: 3}, placedPorts(d, mapped, false), "port IDs that show the numbers to be ifIndexes against the table show it for all")
}

// timedPlacements times n placements of a device of ports ports back to back,
// each device built before the clock starts.
func timedPlacements(place func(ports int) func() map[int]int, ports, n int) time.Duration {
	runs := make([]func() map[int]int, n)
	for i := range runs {
		runs[i] = place(ports)
	}
	runtime.GC()
	start := time.Now()
	for _, run := range runs {
		run()
	}
	return time.Since(start)
}

// A port whose ID finds no interface goes by its number. Where the other ports
// show that a number is an ifIndex, the bridge port table alone can tell that
// this one's is not, so it matters whether the read has all its rows.
func TestNeedsBasePorts(t *testing.T) {
	const mac = "00005e005311"
	macID := ID{Subtype: PortSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x11"}
	alias := ID{Subtype: PortSubtypeInterfaceAlias, Value: "uplink"}
	name := func(name string) ID { return ID{Subtype: PortSubtypeInterfaceName, Value: name} }
	// Ports whose IDs name no interface, each with the number of the one it is.
	numbered := func(d *SNMPData) {
		d.LocPorts = map[int]ID{1: {Subtype: PortSubtypeLocal, Value: "port-1"}, 2: {Subtype: PortSubtypeLocal, Value: "port-2"}, 3: {Subtype: PortSubtypeLocal, Value: "port-3"}}
	}
	// Two ports with their ifIndexes as LLDP port numbers, higher than there are ports.
	high := func(d *SNMPData) {
		d.Interfaces[14] = named("Ethernet14")
		d.LocPorts = map[int]ID{1: alias, 13: alias, 14: alias}
		d.Rem[0].PortNum = 13
	}
	// Ports whose IDs are their ifIndexes, and no table.
	byID := func(d *SNMPData) {
		d.Interfaces = map[int]WalkedInterface{1001: named("1/1"), 1002: named("1/2"), 1003: named("1/3")}
		d.LocPorts = map[int]ID{1: {Subtype: PortSubtypeLocal, Value: "1001"}, 2: {Subtype: PortSubtypeLocal, Value: "1002"}, 3: {Subtype: PortSubtypeLocal, Value: "1003"}}
		d.BasePorts = nil
	}
	for state, tc := range map[string]struct {
		change func(d *SNMPData)
		want   bool
	}{
		"the table has no row for the port":             {func(*SNMPData) {}, true},
		"it has one, and none for another port":         {func(d *SNMPData) { d.BasePorts = map[int]int{2: 2, 3: 13} }, true},
		"the device has no table":                       {func(d *SNMPData) { d.BasePorts = nil }, true},
		"the port gives no ID":                          {func(d *SNMPData) { delete(d.LocPorts, 3) }, true},
		"the other ports' ID is the MAC of two ports":   {func(d *SNMPData) { d.LocPorts[1], d.LocPorts[2] = macID, macID }, true},
		"the table has a row for the port":              {func(d *SNMPData) { d.BasePorts[3] = 13 }, false},
		"the port's ID finds its interface":             {func(d *SNMPData) { d.LocPorts[3] = name("Ethernet13") }, false},
		"the port hears nothing":                        {func(d *SNMPData) { d.Rem[0].PortNum = 1 }, false},
		"the neighbor is on no port number":             {func(d *SNMPData) { d.Rem[0].HasPortNum = false }, false},
		"no port's ID finds an interface":               {func(d *SNMPData) { d.LocPorts[1], d.LocPorts[2] = alias, alias }, false},
		"the number of another port is not its ifIndex": {func(d *SNMPData) { d.LocPorts[2] = name("Ethernet13") }, false},
		"the same, but its ID is the ifName of two": {func(d *SNMPData) {
			d.LocPorts[2] = name("Ethernet13")
			d.Interfaces[14] = WalkedInterface{Descr: "Ethernet13(primary)", Name: "Ethernet13"}
		}, true},
		"the same, and it is the ifIndex of one of them": {func(d *SNMPData) {
			d.LocPorts[2] = name("Ethernet13")
			d.Interfaces[2] = named("Ethernet13")
		}, true},
		// The one with the number can turn out to be no port, and the numbers no ifIndexes.
		"each ID finds the interface with its number, one of them two": {func(d *SNMPData) {
			d.LocPorts[1], d.LocPorts[2], d.LocPorts[3] = name("Et1"), name("Et2"), name("Ethernet13")
			d.Interfaces[3] = named("Ethernet13")
		}, true},

		// The interface a port ID finds can turn out to be no port, such as a VLAN interface.
		"the port's ID is short for its interface's name": {func(d *SNMPData) { d.LocPorts[2], d.LocPorts[3] = alias, name("Et3") }, true},
		"each ID finds the interface with its number": {func(d *SNMPData) {
			d.LocPorts[1], d.LocPorts[2], d.LocPorts[3] = name("Et1"), name("Et2"), name("Et3")
		}, false},
		"the same, and a number without an ID": {func(d *SNMPData) {
			d.LocPorts = map[int]ID{1: name("Et1"), 2: name("Et2")}
		}, true},
		"the same, but for one with the interface of a third":  {func(d *SNMPData) { d.LocPorts[2], d.LocPorts[3] = name("Et13"), name("Et3") }, true},
		"the same, but for one that finds two interfaces":      {func(d *SNMPData) { d.LocPorts[3] = macID }, true},
		"the port's ID is the MAC of its interface":            {func(d *SNMPData) { d.LocPorts[2], d.LocPorts[3] = alias, macID; d.Interfaces[2] = d.Interfaces[13] }, true},
		"the port's ID is the MAC of two interfaces":           {func(d *SNMPData) { d.LocPorts[1], d.LocPorts[3] = alias, macID }, true},
		"another port's ID is short for the name of a third":   {func(d *SNMPData) { d.LocPorts[2] = name("Et13") }, true},
		"no other port's ID finds the interface of its number": {func(d *SNMPData) { d.LocPorts[1], d.LocPorts[2] = alias, name("Et13") }, false},
		"the port's ID is the name of its interface":           {func(d *SNMPData) { d.LocPorts[3] = name(" ethernet3") }, false},
		"the same with a dot and no letter":                    {func(d *SNMPData) { d.LocPorts[3] = name("1.3"); d.Interfaces[3] = named("1.3") }, false},

		"the numbers in the IDs, and no row for the port": {numbered, true},
		"the numbers in the IDs, and no table":            {func(d *SNMPData) { numbered(d); d.BasePorts = nil }, true},
		"the numbers in the IDs, and a row for each port": {func(d *SNMPData) { numbered(d); d.BasePorts[3] = 13 }, false},
		"numbers the table alone can lead from, and no row for another port": {func(d *SNMPData) {
			numbered(d)
			d.Interfaces = map[int]WalkedInterface{11: named("Ethernet1"), 12: named("Ethernet2"), 13: named("Ethernet3")}
			d.BasePorts = map[int]int{2: 12, 3: 13}
		}, false},
		"numbers the table alone can lead from, and a port that gives no ID": {func(d *SNMPData) {
			d.Interfaces = map[int]WalkedInterface{11: named("Ethernet1"), 12: named("Ethernet2"), 13: named("Ethernet3")}
			d.LocPorts = map[int]ID{1: alias, 2: alias}
			d.BasePorts = map[int]int{1: 11, 2: 12}
		}, true},
		"the numbers in the IDs, and VLAN interfaces with the same": {func(d *SNMPData) {
			numbered(d)
			d.Interfaces[101], d.Interfaces[102], d.Interfaces[103] = named("Vlan1"), named("Vlan2"), named("Vlan3")
		}, true},
		"numbers no count of the ports reaches, and no row for the port": {high, true},
		"the same, and VLAN interfaces enough for a count": {func(d *SNMPData) {
			high(d)
			for i := range 20 {
				d.Interfaces[1001+i] = named(fmt.Sprintf("Vlan%d", 1+i))
			}
		}, true},
		"the same, and a row for each port": {func(d *SNMPData) {
			high(d)
			d.BasePorts[13], d.BasePorts[14] = 13, 14
		}, false},
		"the same with IDs that hold other numbers, and rows for two": {func(d *SNMPData) {
			high(d)
			d.LocPorts = map[int]ID{1: {Subtype: PortSubtypeLocal, Value: "port-7"}, 13: {Subtype: PortSubtypeLocal, Value: "port-8"}, 14: {Subtype: PortSubtypeLocal, Value: "port-9"}}
			d.BasePorts = map[int]int{1: 1, 14: 14}
		}, true},
		"the same with IDs that hold other numbers, and a row for one": {func(d *SNMPData) {
			high(d)
			d.LocPorts = map[int]ID{1: {Subtype: PortSubtypeLocal, Value: "port-7"}, 13: {Subtype: PortSubtypeLocal, Value: "port-8"}, 14: {Subtype: PortSubtypeLocal, Value: "port-9"}}
			d.BasePorts = map[int]int{14: 14}
		}, false},
		"LLDP's ports are those of the table": {func(d *SNMPData) {
			d.LocPorts = map[int]ID{1: alias, 2: alias, 3: alias}
			d.BasePorts[3] = 13
			delete(d.Interfaces, 3)
		}, false},
		"the same but for one numbered apart that is no interface": {func(d *SNMPData) {
			d.LocPorts = map[int]ID{1: alias, 2: alias, 3: alias, 4000: alias}
			d.BasePorts[3] = 13
		}, true},
		"such a port, and no table": {func(d *SNMPData) {
			d.LocPorts = map[int]ID{1: alias, 2: alias, 3: alias, 4000: alias}
			d.BasePorts = nil
		}, false},
		"LLDP's ports are those of the table but for one, and it lists another": {func(d *SNMPData) {
			d.LocPorts = map[int]ID{1: alias, 2: alias, 3: alias}
			d.BasePorts[13] = 13
		}, true},
		"IDs that are ifIndexes, and no row for the port": {byID, true},
		"IDs that are ifIndexes, and a row for each port": {func(d *SNMPData) {
			byID(d)
			d.BasePorts = map[int]int{1: 1001, 2: 1002, 3: 1003}
		}, false},
		"one number no count of the ports reaches": {func(d *SNMPData) {
			high(d)
			d.LocPorts = map[int]ID{1: alias, 2: alias, 13: alias}
		}, false},
		"numbers of no interface": {func(d *SNMPData) {
			numbered(d)
			d.LocPorts[2] = ID{Subtype: PortSubtypeLocal, Value: "port-7"}
		}, false},
	} {
		t.Run(state, func(t *testing.T) {
			d := SNMPData{
				Interfaces: map[int]WalkedInterface{
					1:  {Descr: "Ethernet1", Name: "Ethernet1", MAC: mac},
					2:  {Descr: "Ethernet2", Name: "Ethernet2", MAC: mac},
					3:  named("Ethernet3"),
					13: named("Ethernet13"),
				},
				BasePorts: map[int]int{1: 1, 2: 2},
				LocPorts:  map[int]ID{1: name("Ethernet1"), 2: name("Ethernet2"), 3: alias},
				Rem:       []RemRow{{PortNum: 3, HasPortNum: true}},
			}
			tc.change(&d)
			assert.Equal(t, tc.want, NeedsBasePorts(d))
		})
	}
}

// Placing a device's port numbers grows with its ports as the ports do, not
// as their square: 64 placements of a 64th of the ports take about as long as
// one of them all. Both sides span the same time, so a loaded host slows both
// alike.
func TestPlaceLocalPortsWorkGrowsWithThePorts(t *testing.T) {
	const many, runs, bound = 4096, 64, 5.0
	rawMAC := func(i int) string { return string([]byte{0x02, 0, 0, byte(i >> 16), byte(i >> 8), byte(i)}) }
	numbered := func(i int) string { return fmt.Sprintf("Ethernet%d", i) }
	// A name of letters only matches only itself.
	lettered := func(i int) string {
		name := []byte("port")
		for ; i > 0; i /= 26 {
			name = append(name, byte('a'+i%26))
		}
		return string(name)
	}
	shared := func(int) string { return "Ethernet Interface" }
	sharedMAC := func(int) string { return rawMAC(1) }
	shapes := []struct {
		name   string
		port   func(i int) string
		mac    func(i int) string
		id     func(i int, port string) ID
		placed bool // each number is placed, or none (every port ID finds every port)
	}{
		{"port ids by name", numbered, rawMAC, func(_ int, port string) ID { return ID{Subtype: PortSubtypeInterfaceName, Value: port} }, true},
		{"port ids by mac", numbered, rawMAC, func(i int, _ string) ID { return ID{Subtype: PortSubtypeMAC, Value: rawMAC(i)} }, true},
		{"names of letters only", lettered, rawMAC, func(_ int, port string) ID { return ID{Subtype: PortSubtypeInterfaceName, Value: port} }, true},
		{"port ids naming a text every port gives", shared, rawMAC, func(_ int, port string) ID { return ID{Subtype: PortSubtypeLocal, Value: port} }, false},
		{"port ids giving a mac every port holds", numbered, sharedMAC, func(i int, _ string) ID { return ID{Subtype: PortSubtypeMAC, Value: sharedMAC(i)} }, false},
		{"port ids with the numbers of the ports", numbered, rawMAC, func(i int, _ string) ID { return ID{Subtype: PortSubtypeLocal, Value: fmt.Sprintf("port-%d", i)} }, true},
	}
	for _, shape := range shapes {
		t.Run(shape.name, func(t *testing.T) {
			place := func(ports int) func() map[int]int {
				d := SNMPData{Interfaces: map[int]WalkedInterface{}, BasePorts: map[int]int{}, LocPorts: map[int]ID{}}
				mapped := make([]LocalInterface, 0, ports)
				for i := 1; i <= ports; i++ {
					port := shape.port(i)
					d.Interfaces[100+i] = WalkedInterface{Descr: port, Name: port, MAC: hex.EncodeToString([]byte(shape.mac(i)))}
					d.BasePorts[i], d.LocPorts[i] = 100+i, shape.id(i, port)
					mapped = append(mapped, sentPort(100+i))
				}
				return func() map[int]int { return placedPorts(d, mapped, false) }
			}
			if shape.placed {
				require.Len(t, place(many)(), many, "each number placed by its port ID")
			} else {
				require.Empty(t, place(many)(), "no number placed: each port ID finds every port")
			}

			few := many / runs
			var small, large time.Duration
			ratio := bound
			// A loaded host can skew one measure, while a scan is over the bound every time.
			for try := 0; try < 3 && ratio >= bound; try++ {
				small, large = timedPlacements(place, few, runs), timedPlacements(place, many, 1)
				for range 2 {
					small = min(small, timedPlacements(place, few, runs))
					large = min(large, timedPlacements(place, many, 1))
				}
				ratio = float64(large) / float64(small)
			}
			assert.Less(t, ratio, bound, "one placement of %d ports took %v, %d of %d took %v", many, large, runs, few, small)
		})
	}
}

// Of two or more LLDP ports that lead to one interface none is placed. A port ID that one of
// them has to itself still names the interface when it is a whole name or the MAC of it.
func TestPlaceLocalPortsTellsTheSharedPortIDs(t *testing.T) {
	name := func(text string) ID { return ID{Subtype: PortSubtypeInterfaceName, Value: text} }
	number := func(text string) ID { return ID{Subtype: PortSubtypeLocal, Value: text} }
	mac := ID{Subtype: PortSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x12"}
	macText := ID{Subtype: PortSubtypeMAC, Value: "00:00:5E:00:53:12"}
	sentTwo := []LocalInterface{sentPort(2), sentPort(5)}
	for _, tt := range []struct {
		name      string
		port      WalkedInterface // with ifIndex 2, beside a port "5"
		ids       map[int]ID
		byIfIndex bool
		placed    map[int]int
		sharedIDs []ID
	}{
		{name: "like the name of another", port: named("Port2"), ids: map[int]ID{2: name("Port2"), 9: name("PortE2")}, sharedIDs: []ID{name("PortE2")}},
		{name: "like its ifName alone", port: WalkedInterface{Descr: "uplink", Name: "Port2"}, ids: map[int]ID{2: name("Port2"), 9: name("PortE2")}, sharedIDs: []ID{name("PortE2")}},
		{name: "like its ifDescr alone", port: WalkedInterface{Descr: "Port2", Name: "uplink"}, ids: map[int]ID{2: name("Port2"), 9: name("PortE2")}, sharedIDs: []ID{name("PortE2")}},
		{name: "both only like it", port: named("Port2"), ids: map[int]ID{8: name("Po2"), 9: name("PortE2")}, sharedIDs: []ID{name("Po2"), name("PortE2")}},
		{name: "a name and a number", port: named("Port2"), ids: map[int]ID{2: number("5"), 5: name("5"), 9: name("Port2")}, placed: map[int]int{9: 2}, sharedIDs: []ID{number("5"), name("5")}},
		{name: "in another case", port: named("Port2"), ids: map[int]ID{2: name("Port2"), 9: name("port2 ")}, sharedIDs: []ID{name("Port2"), name("port2 ")}},
		{name: "the two names of the interface", port: WalkedInterface{Descr: "GigabitEthernet1/0/2", Name: "Gi1/0/2"}, ids: map[int]ID{2: name("Gi1/0/2"), 9: name("GigabitEthernet1/0/2")}},
		{name: "one MAC", port: WalkedInterface{Name: "Port2", MAC: "00005e005312"}, ids: map[int]ID{2: mac, 9: mac}, sharedIDs: []ID{mac, mac}},
		{name: "one MAC, once as text", port: WalkedInterface{Name: "Port2", MAC: "00005e005312"}, ids: map[int]ID{2: mac, 9: macText}, sharedIDs: []ID{mac, macText}},
		{name: "the name and the MAC", port: WalkedInterface{Name: "Port2", MAC: "00005e005312"}, ids: map[int]ID{2: name("Port2"), 9: mac}},
		{name: "by its number, with a text that names nothing", port: named("Port2"), ids: map[int]ID{2: number("uplink"), 9: name("Port2")}, byIfIndex: true},
		{name: "each its own", port: named("Port2"), ids: map[int]ID{2: name("Port2"), 5: name("5")}, placed: map[int]int{2: 2, 5: 5}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := SNMPData{Interfaces: map[int]WalkedInterface{2: tt.port, 5: named("5")}, LocPorts: tt.ids}
			placed, shared := PlaceLocalPorts(d, sentTwo, tt.byIfIndex)
			if tt.placed == nil {
				tt.placed = map[int]int{}
			}
			assert.Equal(t, tt.placed, placed)
			assert.Equal(t, tt.sharedIDs, shared)
		})
	}
}

// Port IDs that differ only in case name the same interfaces. Each is looked
// up once, and what is kept of it is what the steps read, not a list of every
// interface it names: placing them allocates no more than placing as many port
// IDs that are compared with every interface alike but name none.
func TestPlaceLocalPortsKeepsNoListPerPortID(t *testing.T) {
	const ports = 512
	allocated := func(id func(i int) string) uint64 {
		d := SNMPData{Interfaces: map[int]WalkedInterface{}, LocPorts: map[int]ID{}}
		mapped := make([]LocalInterface, 0, ports)
		for i := 1; i <= ports; i++ {
			d.Interfaces[100+i] = WalkedInterface{Descr: "Ethernet Interface", Name: "Ethernet Interface"}
			d.LocPorts[i] = ID{Subtype: PortSubtypeLocal, Value: id(i)}
			mapped = append(mapped, sentPort(100+i))
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		placed := placedPorts(d, mapped, false)
		runtime.ReadMemStats(&after)
		require.Empty(t, placed, "no port ID names one interface")
		return after.TotalAlloc - before.TotalAlloc
	}
	naming := allocated(func(i int) string { return caseVariant("Ethernet Interface", i) })
	// Other leading letters before the same text: filed with the interfaces, but
	// no name of theirs.
	none := allocated(func(i int) string { return caseVariant("Xthernet Interface", i) })
	assert.Less(t, naming, none+1<<18, "%d port IDs naming every interface allocated %d bytes, as many naming none %d", ports, naming, none)
}
