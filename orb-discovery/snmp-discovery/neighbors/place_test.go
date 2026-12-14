package neighbors

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func sentPort(ifIndex int) SentInterface {
	return SentInterface{IfIndex: ifIndex, Type: "1000base-t"}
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
		assert.Equal(t, map[int]int{3: 40}, PlaceLocalPorts(d, []SentInterface{sentPort(40)}, false))
	})

	t.Run("both names beat one", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{
				10: {Descr: "Te1/4", Name: "Te1/4"},
				11: {Descr: "TenGigabitEthernet1/4-mpls layer", Name: "Te1/4"},
			},
			LocPorts: map[int]ID{8: {Subtype: 5, Value: "Te1/4"}},
		}
		assert.Equal(t, map[int]int{8: 10}, PlaceLocalPorts(d, []SentInterface{sentPort(10), sentPort(11)}, false))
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
		sent := []SentInterface{sentPort(3), sentPort(5), sentPort(6)}
		assert.Equal(t, map[int]int{5: 5}, PlaceLocalPorts(d, sent, false))
		assert.Equal(t, map[int]int{5: 5, 6: 6}, PlaceLocalPorts(d, sent, true))
	})

	t.Run("mac port id", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		sent := []SentInterface{{IfIndex: 2, Type: "1000base-t", MAC: mac}}
		assert.Equal(t, map[int]int{4: 2}, PlaceLocalPorts(d, sent, false))
	})

	t.Run("mac shared with a vlan interface", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 9: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		sent := []SentInterface{
			{IfIndex: 2, Type: "1000base-t", MAC: mac},
			{IfIndex: 9, Type: "virtual", MAC: mac},
		}
		assert.Equal(t, map[int]int{4: 2}, PlaceLocalPorts(d, sent, false))
	})

	t.Run("mac shared by two ports", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}, 3: {MAC: mac}},
			LocPorts:   map[int]ID{4: macID},
		}
		sent := []SentInterface{
			{IfIndex: 2, Type: "1000base-t", MAC: mac},
			{IfIndex: 3, Type: "1000base-t", MAC: mac},
		}
		assert.Empty(t, PlaceLocalPorts(d, sent, false))
	})

	t.Run("mac of an interface that is not sent", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{7: {MAC: mac}},
			LocPorts:   map[int]ID{3: macID},
		}
		assert.Empty(t, PlaceLocalPorts(d, []SentInterface{sentPort(3)}, true))
	})

	t.Run("number is the ifIndex by vendor", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{513: named("Ethernet513"), 518: named("Ethernet518")},
			LocPorts: map[int]ID{
				513: {Subtype: 7, Value: "513"},
				518: {Subtype: 7, Value: "518"},
			},
		}
		sent := []SentInterface{sentPort(513), sentPort(518)}
		assert.Equal(t, map[int]int{513: 513, 518: 518}, PlaceLocalPorts(d, sent, true))
		assert.Empty(t, PlaceLocalPorts(d, sent, false))
	})

	t.Run("ifIndex proven", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5"), 6: named("Ethernet6")},
			LocPorts:   map[int]ID{5: {Subtype: 5, Value: "Ethernet5"}},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		sent := []SentInterface{sentPort(5), sentPort(6)}
		assert.Equal(t, map[int]int{5: 5, 6: 6}, PlaceLocalPorts(d, sent, false))
	})

	t.Run("bridge port proven", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{101: named("Ethernet1"), 102: named("Ethernet2")},
			BasePorts:  map[int]int{1: 101, 2: 102},
			LocPorts:   map[int]ID{1: {Subtype: 5, Value: "Ethernet1"}},
			Rem:        []RemRow{{PortNum: 2, HasPortNum: true}},
		}
		sent := []SentInterface{sentPort(101), sentPort(102)}
		assert.Equal(t, map[int]int{1: 101, 2: 102}, PlaceLocalPorts(d, sent, false))
	})

	t.Run("no proof", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{6: named("Ethernet6")},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: true}},
		}
		assert.Empty(t, PlaceLocalPorts(d, []SentInterface{sentPort(6)}, false))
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
		sent := []SentInterface{sentPort(5), sentPort(6), sentPort(9)}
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
		sent := []SentInterface{sentPort(101), sentPort(102), sentPort(109)}
		assert.Equal(t, map[int]int{1: 101, 7: 109}, PlaceLocalPorts(d, sent, false))
	})

	t.Run("two numbers on one interface", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{2: {MAC: mac}},
			LocPorts:   map[int]ID{3: macID, 4: macID},
		}
		sent := []SentInterface{{IfIndex: 2, Type: "1000base-t", MAC: mac}}
		assert.Empty(t, PlaceLocalPorts(d, sent, false))
	})

	t.Run("row without a port number", func(t *testing.T) {
		d := SNMPData{
			Interfaces: map[int]WalkedInterface{5: named("Ethernet5")},
			LocPorts:   map[int]ID{5: {Subtype: 5, Value: "Ethernet5"}},
			Rem:        []RemRow{{PortNum: 6, HasPortNum: false}},
		}
		sent := []SentInterface{sentPort(5), sentPort(6)}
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
		sent := []SentInterface{sentPort(5), sentPort(6)}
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
		sent := []SentInterface{sentPort(5), sentPort(6)}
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
		sent := []SentInterface{sentPort(5), sentPort(6)}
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
			sent := []SentInterface{sentPort(5), sentPort(6), sentPort(7), sentPort(8)}
			assert.Equal(t, tt.want, PlaceLocalPorts(d, sent, false))
		})
	}
}
