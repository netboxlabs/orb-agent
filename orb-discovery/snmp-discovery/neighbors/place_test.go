package neighbors

import (
	"encoding/hex"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sentPort(ifIndex int) LocalInterface {
	return LocalInterface{IfIndex: ifIndex, Type: "1000base-t", Sent: true}
}

func named(name string) WalkedInterface { return WalkedInterface{Descr: name, Name: name} }

func TestPlaceLocalPorts(t *testing.T) {
	const mac = "00005e005311"
	macID := ID{Subtype: PortSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x11"}

	t.Run("port name rule", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{40: named("GigabitEthernet0/16/0/0")},
			LocPorts:   map[int]ID{3: {Subtype: 5, Value: "Gi0/16/0/0"}},
		}
		assert.Equal(t, map[int]int{3: 40}, PlaceLocalPorts(d, []LocalInterface{sentPort(40)}, false))
	})

	t.Run("both names beat one", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{
				10: {Descr: "Te1/4", Name: "Te1/4"},
				11: {Descr: "TenGigabitEthernet1/4-mpls layer", Name: "Te1/4"},
			},
			LocPorts: map[int]ID{8: {Subtype: 5, Value: "Te1/4"}},
		}
		assert.Equal(t, map[int]int{8: 10}, PlaceLocalPorts(d, []LocalInterface{sentPort(10), sentPort(11)}, false))
	})

	t.Run("port ids whose names differ only in their letters", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{10: named("GigabitEthernet0/1"), 11: named("TenGigabitEthernet0/1")},
			LocPorts:   map[int]ID{1: {Subtype: 5, Value: "Gi0/1"}, 2: {Subtype: 5, Value: "Te0/1"}},
		}
		assert.Equal(t, map[int]int{1: 10, 2: 11}, PlaceLocalPorts(d, []LocalInterface{sentPort(10), sentPort(11)}, false))
	})

	t.Run("interface not sent", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{40: named("GigabitEthernet0/16/0/0")},
			LocPorts:   map[int]ID{3: {Subtype: 5, Value: "Gi0/16/0/0"}},
		}
		assert.Empty(t, PlaceLocalPorts(d, nil, false))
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
		assert.Equal(t, map[int]int{5: 5}, PlaceLocalPorts(d, sent, false))
		assert.Equal(t, map[int]int{5: 5, 6: 6}, PlaceLocalPorts(d, sent, true))
	})

	t.Run("mac port id", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		sent := []LocalInterface{{IfIndex: 2, Type: "1000base-t", Sent: true}}
		assert.Equal(t, map[int]int{4: 2}, PlaceLocalPorts(d, sent, false))
	})

	t.Run("mac shared with a vlan interface", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 9: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		sent := []LocalInterface{
			{IfIndex: 2, Type: "1000base-t", Sent: true},
			{IfIndex: 9, Type: "virtual", Sent: true},
		}
		assert.Equal(t, map[int]int{4: 2}, PlaceLocalPorts(d, sent, false))
	})

	t.Run("mac shared by two ports", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 3: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		sent := []LocalInterface{
			{IfIndex: 2, Type: "1000base-t", Sent: true},
			{IfIndex: 3, Type: "1000base-t", Sent: true},
		}
		assert.Empty(t, PlaceLocalPorts(d, sent, false))
	})

	t.Run("mac shared with a port that is not sent", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 3: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		mapped := []LocalInterface{sentPort(2), {IfIndex: 3, Type: "1000base-t"}}
		assert.Empty(t, PlaceLocalPorts(d, mapped, false))
	})

	t.Run("mac shared with a vlan interface that is not sent", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 9: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		mapped := []LocalInterface{sentPort(2), {IfIndex: 9, Type: "virtual"}}
		assert.Equal(t, map[int]int{4: 2}, PlaceLocalPorts(d, mapped, false))
	})

	t.Run("mac shared with an interface of no known type", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 9: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		assert.Empty(t, PlaceLocalPorts(d, []LocalInterface{sentPort(2)}, false))
	})

	t.Run("mac of a port that is not sent ties the number", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 6: named("Ethernet6"), 9: {MAC: mac}},
			LocPorts:   map[int]ID{2: macID},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		mapped := []LocalInterface{{IfIndex: 2, Type: "1000base-t"}, sentPort(6), {IfIndex: 9, Type: "virtual"}}
		assert.Equal(t, map[int]int{6: 6}, PlaceLocalPorts(d, mapped, false))
	})

	t.Run("mac of a vlan interface alone ties the number", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: {MAC: mac}, 6: named("Ethernet6")},
			LocPorts:   map[int]ID{5: macID},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		mapped := []LocalInterface{{IfIndex: 5, Type: "virtual", Sent: true}, sentPort(6)}
		assert.Equal(t, map[int]int{6: 6}, PlaceLocalPorts(d, mapped, false))
	})

	t.Run("number of an interface that is not sent", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{9: named("Ethernet9")},
			Rem:        []RemRow{{PortNum: 9, HasPortNum: true}},
		}
		assert.Empty(t, PlaceLocalPorts(d, []LocalInterface{{IfIndex: 9, Type: "1000base-t"}}, true))
	})

	t.Run("mac of an interface that is not sent", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{7: {MAC: mac}},
			LocPorts:   map[int]ID{3: macID},
		}
		assert.Empty(t, PlaceLocalPorts(d, []LocalInterface{sentPort(3)}, true))
	})

	t.Run("number is the ifIndex by vendor", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{513: named("Ethernet513"), 518: named("Ethernet518")},
			LocPorts: map[int]ID{
				513: {Subtype: 7, Value: "513"},
				518: {Subtype: 7, Value: "518"},
			},
		}
		sent := []LocalInterface{sentPort(513), sentPort(518)}
		assert.Equal(t, map[int]int{513: 513, 518: 518}, PlaceLocalPorts(d, sent, true))
		assert.Empty(t, PlaceLocalPorts(d, sent, false))
	})

	t.Run("ifIndex proven", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5"), 6: named("Ethernet6")},
			LocPorts:   map[int]ID{5: {Subtype: 5, Value: "Ethernet5"}},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		sent := []LocalInterface{sentPort(5), sentPort(6)}
		assert.Equal(t, map[int]int{5: 5, 6: 6}, PlaceLocalPorts(d, sent, false))
	})

	t.Run("bridge port proven", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{101: named("Ethernet1"), 102: named("Ethernet2")},
			BasePorts:  map[int]int{1: 101, 2: 102},
			LocPorts:   map[int]ID{1: {Subtype: 5, Value: "Ethernet1"}},
			Rem:        []RemRow{{PortNum: 2, HasPortNum: true}},
		}
		sent := []LocalInterface{sentPort(101), sentPort(102)}
		assert.Equal(t, map[int]int{1: 101, 2: 102}, PlaceLocalPorts(d, sent, false))
	})

	t.Run("no proof", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{6: named("Ethernet6")},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		assert.Empty(t, PlaceLocalPorts(d, []LocalInterface{sentPort(6)}, false))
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
		assert.Equal(t, map[int]int{5: 5, 7: 9}, PlaceLocalPorts(d, sent, false))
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
		assert.Equal(t, map[int]int{1: 101, 7: 109}, PlaceLocalPorts(d, sent, false))
	})

	t.Run("two numbers on one interface", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}},
			LocPorts:   map[int]ID{3: macID, 4: macID},
		}
		sent := []LocalInterface{{IfIndex: 2, Type: "1000base-t", Sent: true}}
		assert.Empty(t, PlaceLocalPorts(d, sent, false))
	})

	t.Run("row without a port number", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5")},
			LocPorts:   map[int]ID{5: {Subtype: 5, Value: "Ethernet5"}},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: false}},
		}
		sent := []LocalInterface{sentPort(5), sentPort(6)}
		assert.Equal(t, map[int]int{5: 5}, PlaceLocalPorts(d, sent, false))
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
		assert.Equal(t, map[int]int{5: 5, 6: 6}, PlaceLocalPorts(d, sent, false))
		delete(d.LocPorts, 5)
		assert.Empty(t, PlaceLocalPorts(d, sent, false))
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
		assert.Equal(t, map[int]int{5: 5, 6: 6}, PlaceLocalPorts(d, sent, false))
		delete(d.LocPorts, 5)
		assert.Empty(t, PlaceLocalPorts(d, sent, false))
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
		assert.Equal(t, map[int]int{5: 5}, PlaceLocalPorts(d, sent, false))
	})
}

// Port 5 proves both numberings at once. A number the bridge port table maps
// to another interface is then not placed, since the device has not shown
// which reading holds; a number the table does not have is an ifIndex.
func TestBothNumberingsProvenAndDisagreeing(t *testing.T) {
	tests := []struct {
		name        string
		bridgePort6 int
		want        map[int]int
	}{
		{"the bridge table maps 6 to another interface", 7, map[int]int{5: 5, 8: 8}},
		{"the bridge table maps 6 to itself", 6, map[int]int{5: 5, 6: 6, 8: 8}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := SNMPData{
				Interfaces: map[int]WalkedInterface{
					5: named("Ethernet5"), 6: named("Ethernet6"), 7: named("Ethernet7"), 8: named("Ethernet8"),
				},
				BasePorts: map[int]int{5: 5, 6: tt.bridgePort6},
				LocPorts:  map[int]ID{5: {Subtype: 5, Value: "Ethernet5"}},
				Rem:       []RemRow{{PortNum: 6, HasPortNum: true}, {PortNum: 8, HasPortNum: true}},
			}
			sent := []LocalInterface{sentPort(5), sentPort(6), sentPort(7), sentPort(8)}
			assert.Equal(t, tt.want, PlaceLocalPorts(d, sent, false))
		})
	}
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
	for state, tc := range map[string]struct {
		change func(d *SNMPData)
		want   bool
	}{
		"the table has no row for the port":             {func(*SNMPData) {}, true},
		"the device has no table":                       {func(d *SNMPData) { d.BasePorts = nil }, true},
		"the port gives no ID":                          {func(d *SNMPData) { delete(d.LocPorts, 3) }, true},
		"the other ports' ID is the MAC of two ports":   {func(d *SNMPData) { d.LocPorts[1], d.LocPorts[2] = macID, macID }, true},
		"the table has a row for the port":              {func(d *SNMPData) { d.BasePorts[3] = 13 }, false},
		"the port's ID finds its interface":             {func(d *SNMPData) { d.LocPorts[3] = name("Ethernet13") }, false},
		"the port hears nothing":                        {func(d *SNMPData) { d.Rem[0].PortNum = 1 }, false},
		"the neighbor is on no port number":             {func(d *SNMPData) { d.Rem[0].HasPortNum = false }, false},
		"no port's ID finds an interface":               {func(d *SNMPData) { d.LocPorts[1], d.LocPorts[2] = alias, alias }, false},
		"the number of another port is not its ifIndex": {func(d *SNMPData) { d.LocPorts[2] = name("Ethernet13") }, false},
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
	}
	for _, shape := range shapes {
		t.Run(shape.name, func(t *testing.T) {
			place := func(ports int) func() map[int]int {
				d := SNMPData{Interfaces: map[int]WalkedInterface{}, LocPorts: map[int]ID{}}
				mapped := make([]LocalInterface, 0, ports)
				for i := 1; i <= ports; i++ {
					port := shape.port(i)
					d.Interfaces[100+i] = WalkedInterface{Descr: port, Name: port, MAC: hex.EncodeToString([]byte(shape.mac(i)))}
					d.LocPorts[i] = shape.id(i, port)
					mapped = append(mapped, sentPort(100+i))
				}
				return func() map[int]int { return PlaceLocalPorts(d, mapped, false) }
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
		placed := PlaceLocalPorts(d, mapped, false)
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
