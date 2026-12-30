package neighbors

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"maps"
	"math/rand/v2"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func noParent(string) string { return "" }

// testRecord is a read of a device with one port that hears each of hears,
// a system name and a port, on that port. The rows give the chassis ID the
// read of the device they name gives as its own.
func testRecord(device, name, port, mac string, payload any, hears ...[2]string) Record {
	rec := Record{
		Names:      []string{name},
		ChassisID:  chassisOf(name),
		LLDPRead:   true,
		Interfaces: []Interface{{Device: device, Name: port, Type: "1000base-t", MAC: mac, Payload: payload}},
	}
	for _, h := range hears {
		rec.Neighbors = append(rec.Neighbors, Neighbor{
			LocalPort: port, ChassisID: chassisOf(h[0]), SystemName: h[0], PortID: &ID{Value: h[1]},
		})
	}
	return rec
}

// chassisOf is the chassis ID of the device named name: a MAC made from the
// name.
func chassisOf(name string) *ID {
	h := fnv.New32a()
	h.Write([]byte(name))
	return &ID{Subtype: ChassisSubtypeMAC, Value: string(binary.BigEndian.AppendUint32([]byte{0x02, 0x00}, h.Sum32()))}
}

// withoutChassisIDs is rec with rows that give no chassis ID.
func withoutChassisIDs(rec Record) Record {
	for i := range rec.Neighbors {
		rec.Neighbors[i].ChassisID = nil
	}
	return rec
}

var (
	hearsA = [2]string{"sw-a", "Ethernet1"}
	hearsB = [2]string{"sw-b", "Ethernet7"}
)

func recordA(payload any, hears ...[2]string) Record {
	return testRecord("dev-a", "sw-a", "Ethernet1", "00005e005311", payload, hears...)
}

func recordB(payload any, hears ...[2]string) Record {
	return testRecord("dev-b", "sw-b", "Ethernet7", "00005e005327", payload, hears...)
}

// ends is a link without its payloads.
type ends struct {
	A, B      [2]string
	Confirmed string
	Why       string
}

var (
	abBothEnds = ends{A: [2]string{"dev-a", "Ethernet1"}, B: [2]string{"dev-b", "Ethernet7"}, Confirmed: ConfirmedBothEnds}
	abOneEnd   = ends{
		A: [2]string{"dev-a", "Ethernet1"}, B: [2]string{"dev-b", "Ethernet7"},
		Confirmed: ConfirmedOneEnd, Why: WhyFarPortSilent,
	}
)

func linksOf(res Result) []ends {
	var out []ends
	for _, l := range res.Links {
		out = append(out, ends{
			A: [2]string{l.A.Device, l.A.Port}, B: [2]string{l.B.Device, l.B.Port},
			Confirmed: l.Confirmed, Why: l.Why,
		})
	}
	return out
}

func reasonsOf(res Result) []string {
	var out []string
	for _, n := range res.NoCable {
		out = append(out, n.LocalPort+" "+n.Reason)
	}
	return out
}

func TestPutReturnsLinkWithSecondEnd(t *testing.T) {
	s := NewStore(noParent, Options{})

	res := s.Put("t1", recordA(nil, hearsB))
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonDeviceNotFound}, reasonsOf(res))

	res = s.Put("t2", recordB(nil, hearsA))
	assert.Equal(t, []ends{abBothEnds}, linksOf(res))
	assert.Equal(t, []ends{abBothEnds}, linksOf(s.Match("t1")))
}

func TestPutReplacesRecord(t *testing.T) {
	s := NewStore(noParent, Options{})
	s.Put("t1", recordA(nil, hearsB))
	require.Equal(t, []ends{abBothEnds}, linksOf(s.Put("t2", recordB(nil, hearsA))))

	assert.Empty(t, s.Put("t1", recordA(nil)).Links)
	assert.Equal(t, []ends{abOneEnd}, linksOf(s.Match("t2")))
}

// Two records of one device that find the heard port on different
// interfaces leave the far port unknown.
func TestCopiesThatFindTwoPortsGiveNoCable(t *testing.T) {
	s := NewStore(noParent, Options{})
	s.Put("t2", recordB(nil))
	moved := testRecord("dev-b", "sw-b", "Ethernet8", "00005e005328", nil)
	moved.Interfaces[0].PortID = &ID{Value: "Ethernet7"}
	s.Put("t4", moved)

	res := s.Put("t1", recordA(nil, hearsB))
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonPortAmbiguous}, reasonsOf(res))
}

// Two reads of sw-a hear one neighbor on Ethernet1, t1 giving its chassis ID
// as text and t2 as a MAC, so the rows join and the neighbor is looked for by
// t1's. Of two reads of sw-b, t3 gives a locally assigned chassis ID with that
// text and t4 has the MAC on an interface, and they put port ID 513 on
// different ports: the rows together find it on Ethernet7, t2's own row on
// Ethernet8, and t2 names the port as ambiguous.
func TestAReadWhoseOwnRowLeadsToAnotherPortOfTheFarDevice(t *testing.T) {
	macOfB := string([]byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x52})
	chassisOfB := string([]byte{0x00, 0x00, 0x5e, 0x00, 0x53, 0x02})
	port513 := &ID{Subtype: PortSubtypeLocal, Value: "513"}
	readOfA := func(chassis *ID) Record {
		return Record{
			Names: []string{"sw-a"}, ChassisID: chassisOf("sw-a"), LLDPRead: true,
			Interfaces: []Interface{{Device: "dev-a", Name: "Ethernet1", Type: "1000base-t", MAC: "00005e005311"}},
			Neighbors:  []Neighbor{{LocalPort: "Ethernet1", ChassisID: chassis, PortID: port513}},
		}
	}
	s := NewStore(noParent, Options{})
	s.Put("t3", Record{
		Names: []string{"sw-b"}, ChassisID: &ID{Subtype: 7, Value: "00:00:5e:00:53:52"}, LLDPRead: true,
		Interfaces: []Interface{
			{Device: "dev-b", Name: "Ethernet7", Type: "1000base-t", MAC: "00005e005327", PortID: port513},
			{Device: "dev-b", Name: "Ethernet8", Type: "1000base-t", MAC: "00005e005328"},
		},
		Neighbors: []Neighbor{{LocalPort: "Ethernet7", ChassisID: chassisOf("sw-a"), SystemName: "sw-a", PortID: &ID{Value: "Ethernet1"}}},
	})
	s.Put("t4", Record{
		Names: []string{"sw-b"}, ChassisID: &ID{Subtype: ChassisSubtypeMAC, Value: chassisOfB}, LLDPRead: true,
		Interfaces: []Interface{
			{Device: "dev-b", Name: "Ethernet7", Type: "1000base-t", MAC: "00005e005327"},
			{Device: "dev-b", Name: "Ethernet8", Type: "1000base-t", MAC: "00005e005328", PortID: port513},
			{Device: "dev-b", Name: "vlan1", Type: "virtual", MAC: "00005e005352"},
		},
	})
	s.Put("t1", readOfA(&ID{Value: "00:00:5e:00:53:52"}))

	res := s.Put("t2", readOfA(&ID{Subtype: ChassisSubtypeMAC, Value: macOfB}))
	assert.Equal(t, []string{"Ethernet1 " + ReasonPortAmbiguous}, reasonsOf(res))
}

// Two records of one device that hear a neighbor without a chassis ID
// differently hear two neighbors.
func TestCopiesJoinOnlyEqualRowsWithoutChassisID(t *testing.T) {
	otherPort := withoutChassisIDs(recordA(nil, [2]string{"sw-b", "Ethernet8"}))
	otherDesc := withoutChassisIDs(recordA(nil, hearsB))
	otherDesc.Neighbors[0].PortDesc = "to sw-a"
	for name, copyOfA := range map[string]Record{"port id": otherPort, "description": otherDesc} {
		t.Run(name, func(t *testing.T) {
			s := NewStore(noParent, Options{})
			s.Put("t2", recordB(nil))
			s.Put("t1", withoutChassisIDs(recordA(nil, hearsB)))

			res := s.Put("t4", copyOfA)
			assert.Empty(t, res.Links)
			assert.Equal(t, []string{"Ethernet1 " + ReasonSeveralNeighbors}, reasonsOf(res))
		})
	}
}

// Port IDs that count as none, empty or the zero MAC (six zero bytes or text
// under the MAC subtype, or text with no subtype), are compared as none: two
// records of one device that hear rows without a chassis ID that differ only
// there hear one neighbor.
func TestCopiesJoinRowsWithoutChassisIDWhosePortIDsCountAsNone(t *testing.T) {
	zeroMAC := &ID{Subtype: PortSubtypeMAC, Value: "\x00\x00\x00\x00\x00\x00"}
	for name, ids := range map[string][2]*ID{
		"empty under two subtypes":                       {{Subtype: PortSubtypeInterfaceName}, {Subtype: PortSubtypeLocal}},
		"the zero MAC and none":                          {zeroMAC, nil},
		"zero MAC text under the MAC subtype and none":   {{Subtype: PortSubtypeMAC, Value: "00:00:00:00:00:00"}, nil},
		"zero MAC text with no subtype and the zero MAC": {{Value: "00:00:00:00:00:00"}, zeroMAC},
	} {
		t.Run(name, func(t *testing.T) {
			first := withoutChassisIDs(recordA(nil, hearsB))
			first.Neighbors[0].PortID = ids[0]
			second := withoutChassisIDs(recordA(nil, hearsB))
			second.Neighbors[0].PortID = ids[1]
			s := NewStore(noParent, Options{})
			s.Put("t2", recordB(nil))
			s.Put("t1", first)

			res := s.Put("t4", second)
			assert.Empty(t, res.Links)
			assert.Equal(t, []string{"Ethernet1 " + ReasonPortNotFound}, reasonsOf(res))
		})
	}
}

// A port ID that only looks like the zero MAC, six zero bytes with no subtype
// or zero MAC text under a subtype that is no MAC, is a port ID: rows without
// a chassis ID that differ there hear two neighbors.
func TestCopiesKeepApartRowsWithoutChassisIDWhosePortIDsOnlyLookLikeTheZeroMAC(t *testing.T) {
	for name, id := range map[string]*ID{
		"six zero bytes with no subtype":        {Value: "\x00\x00\x00\x00\x00\x00"},
		"zero MAC text under the name subtype":  {Subtype: PortSubtypeInterfaceName, Value: "00:00:00:00:00:00"},
		"zero MAC text under the local subtype": {Subtype: PortSubtypeLocal, Value: "00:00:00:00:00:00"},
	} {
		t.Run(name, func(t *testing.T) {
			first := withoutChassisIDs(recordA(nil, hearsB))
			first.Neighbors[0].PortID = id
			second := withoutChassisIDs(recordA(nil, hearsB))
			second.Neighbors[0].PortID = nil
			s := NewStore(noParent, Options{})
			s.Put("t2", recordB(nil))
			s.Put("t1", first)

			res := s.Put("t4", second)
			assert.Empty(t, res.Links)
			assert.Equal(t, []string{"Ethernet1 " + ReasonSeveralNeighbors}, reasonsOf(res))
		})
	}
}

// macDevice is a device whose reads give a MAC chassis ID, as six bytes, and
// two ports that give their names as port IDs.
type macDevice struct {
	device, name string
	chassis      *ID
	macs         [2]string
}

var (
	devA = macDevice{"dev-a", "sw-a", &ID{Subtype: ChassisSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x01"}, [2]string{"00005e005311", "00005e005312"}}
	devB = macDevice{"dev-b", "sw-b", &ID{Subtype: ChassisSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x02"}, [2]string{"00005e005321", "00005e005322"}}
	devC = macDevice{"dev-c", "sw-c", &ID{Subtype: ChassisSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x03"}, [2]string{"00005e005331", "00005e005332"}}
	devD = macDevice{"dev-d", "sw-d", &ID{Subtype: ChassisSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x04"}, [2]string{"00005e005341", "00005e005342"}}
)

// read is a read of d's Ethernet1 and Ethernet2; hears gives the row a port hears.
func (d macDevice) read(hears map[string]Neighbor) Record {
	rec := Record{Names: []string{d.name}, ChassisID: d.chassis, LLDPRead: true}
	for i, mac := range d.macs {
		local := fmt.Sprintf("Ethernet%d", i+1)
		rec.Interfaces = append(rec.Interfaces, Interface{
			Device: d.device, Name: local, Type: "1000base-t", MAC: mac,
			PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: local},
		})
		if row, ok := hears[local]; ok {
			row.LocalPort, row.LocalDevice = local, d.device
			rec.Neighbors = append(rec.Neighbors, row)
		}
	}
	return rec
}

// on is the row a port hears from port of d.
func (d macDevice) on(port string) Neighbor {
	return Neighbor{ChassisID: d.chassis, SystemName: d.name, PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: port}}
}

// A cable moved between two reads leaves an old row on one side and a fresh
// one on the other. The two disagree on where the near port is plugged, so
// no cable goes out until the other side is read again.
func TestAMovedCableWaitsForBothReads(t *testing.T) {
	s := NewStore(noParent, Options{})

	// B is read while its Ethernet1 is plugged into A's Ethernet1.
	res := s.Put("t2", devB.read(map[string]Neighbor{"Ethernet1": devA.on("Ethernet1")}))
	assert.Empty(t, res.Links)

	// The cable moves to A's Ethernet2, then A is read.
	res = s.Put("t1", devA.read(map[string]Neighbor{"Ethernet2": devB.on("Ethernet1")}))
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet2 " + ReasonContradicted}, reasonsOf(res))
	res = s.Match("t2")
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonContradicted}, reasonsOf(res))

	// B is read again and now hears A's Ethernet2.
	res = s.Put("t2", devB.read(map[string]Neighbor{"Ethernet1": devA.on("Ethernet2")}))
	moved := []ends{{A: [2]string{"dev-a", "Ethernet2"}, B: [2]string{"dev-b", "Ethernet1"}, Confirmed: ConfirmedBothEnds}}
	assert.Equal(t, moved, linksOf(res))
	assert.Equal(t, moved, linksOf(s.Match("t1")))
	assert.Empty(t, res.NoCable)
}

// A cable moved from B to a third device C after A's read: C's fresher row
// says where A's port is plugged, so B's silent port gets no cable on A's
// old word.
func TestACableMovedToAThirdDeviceWaits(t *testing.T) {
	s := NewStore(noParent, Options{})

	// A is read while its Ethernet1 is plugged into B's Ethernet1, which hears nothing.
	res := s.Put("t1", devA.read(map[string]Neighbor{"Ethernet1": devB.on("Ethernet1")}))
	assert.Empty(t, res.Links)

	// The B end moves to C's Ethernet1, then C is read.
	res = s.Put("t3", devC.read(map[string]Neighbor{"Ethernet1": devA.on("Ethernet1")}))
	assert.Empty(t, res.Links)

	// B is read, its Ethernet1 silent.
	res = s.Put("t2", devB.read(nil))
	assert.Empty(t, res.Links)
	assert.Empty(t, s.Match("t1").Links)

	// A is read again and now hears C's Ethernet1.
	res = s.Put("t1", devA.read(map[string]Neighbor{"Ethernet1": devC.on("Ethernet1")}))
	moved := []ends{{A: [2]string{"dev-a", "Ethernet1"}, B: [2]string{"dev-c", "Ethernet1"}, Confirmed: ConfirmedBothEnds}}
	assert.Equal(t, moved, linksOf(res))
	assert.Equal(t, moved, linksOf(s.Match("t3")))
}

// B's end moved from A to a shared segment, where C's port hears both B and D:
// that row puts B's port somewhere other than A's, so A's old word waits.
func TestAOneEndLinkWaitsWhenItsFarPortIsHeardOnASharedSegment(t *testing.T) {
	s := NewStore(noParent, Options{})

	// A is read while its Ethernet1 is plugged into B's Ethernet1.
	res := s.Put("t1", devA.read(map[string]Neighbor{"Ethernet1": devB.on("Ethernet1")}))
	assert.Empty(t, res.Links)

	// B's end moves to a segment that C's and D's Ethernet1 are on too, then C is read.
	segment := devC.read(map[string]Neighbor{"Ethernet1": devB.on("Ethernet1")})
	also := devD.on("Ethernet1")
	also.LocalPort, also.LocalDevice = "Ethernet1", devC.device
	segment.Neighbors = append(segment.Neighbors, also)
	res = s.Put("t3", segment)
	assert.Empty(t, res.Links)

	// B is read before anything reaches its Ethernet1.
	res = s.Put("t2", devB.read(nil))
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonContradicted}, reasonsOf(s.Match("t1")))

	// D leaves the segment, and A and C are read again.
	s.Put("t1", devA.read(nil))
	res = s.Put("t3", devC.read(map[string]Neighbor{"Ethernet1": devB.on("Ethernet1")}))
	assert.Equal(t, []ends{{
		A: [2]string{"dev-b", "Ethernet1"}, B: [2]string{"dev-c", "Ethernet1"},
		Confirmed: ConfirmedOneEnd, Why: WhyFarPortSilent,
	}}, linksOf(res))
}

// B's end moved from A to C, which places none of its rows: C's row on no
// port still puts A's port somewhere other than B's, so A's old word waits.
func TestAOneEndLinkWaitsWhenAnUnplacedRowHearsItsNearPort(t *testing.T) {
	s := NewStore(noParent, Options{})

	// A is read while its Ethernet1 is plugged into B's Ethernet1.
	res := s.Put("t1", devA.read(map[string]Neighbor{"Ethernet1": devB.on("Ethernet1")}))
	assert.Empty(t, res.Links)

	// B's end moves to C's Ethernet1, then C is read.
	res = s.Put("t3", unplacedRead(devC, devA.on("Ethernet1")))
	assert.Empty(t, res.Links)

	// B is read, its Ethernet1 silent.
	res = s.Put("t2", devB.read(nil))
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonContradicted}, reasonsOf(s.Match("t1")))

	// A is read again and now hears C's Ethernet1.
	res = s.Put("t1", devA.read(map[string]Neighbor{"Ethernet1": devC.on("Ethernet1")}))
	assert.Equal(t, []ends{{
		A: [2]string{"dev-a", "Ethernet1"}, B: [2]string{"dev-c", "Ethernet1"},
		Confirmed: ConfirmedOneEnd, Why: WhyFarDeviceUnplaced,
	}}, linksOf(res))
}

// The same move when C already has a second cable to A: C's two rows on no
// port name one device, and each still puts its own port of A in place.
func TestAOneEndLinkWaitsWhenUnplacedRowsHearItsNearPortAndAParallelOne(t *testing.T) {
	s := NewStore(noParent, Options{})
	aToC := ends{
		A: [2]string{"dev-a", "Ethernet2"}, B: [2]string{"dev-c", "Ethernet2"},
		Confirmed: ConfirmedOneEnd, Why: WhyFarDeviceUnplaced,
	}

	// A is read while its Ethernet1 is plugged into B's Ethernet1 and its Ethernet2 into C's.
	res := s.Put("t1", devA.read(map[string]Neighbor{"Ethernet1": devB.on("Ethernet1"), "Ethernet2": devC.on("Ethernet2")}))
	assert.Empty(t, res.Links)

	// B's end moves to C's Ethernet1, then C is read. Its rows on no port prove
	// nothing; A's row on Ethernet2 sends the link to C.
	res = s.Put("t3", unplacedRead(devC, devA.on("Ethernet1"), devA.on("Ethernet2")))
	assert.Empty(t, res.Links)
	assert.Equal(t, []ends{aToC}, linksOf(s.Match("t1")))

	// B is read, its Ethernet1 silent.
	res = s.Put("t2", devB.read(nil))
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonContradicted}, reasonsOf(s.Match("t1")))
	assert.Equal(t, []ends{aToC}, linksOf(s.Match("t1")))

	// A is read again and now hears C on both ports.
	res = s.Put("t1", devA.read(map[string]Neighbor{"Ethernet1": devC.on("Ethernet1"), "Ethernet2": devC.on("Ethernet2")}))
	assert.Equal(t, []ends{{
		A: [2]string{"dev-a", "Ethernet1"}, B: [2]string{"dev-c", "Ethernet1"},
		Confirmed: ConfirmedOneEnd, Why: WhyFarDeviceUnplaced,
	}, aToC}, linksOf(res))
}

// A's end moved from B to C, which places none of its rows: C's row on no
// port puts B's port somewhere other than A's, so A's old word waits.
func TestAOneEndLinkWaitsWhenAnUnplacedRowHearsItsFarPort(t *testing.T) {
	s := NewStore(noParent, Options{})

	// A is read while its Ethernet1 is plugged into B's Ethernet1.
	res := s.Put("t1", devA.read(map[string]Neighbor{"Ethernet1": devB.on("Ethernet1")}))
	assert.Empty(t, res.Links)

	// A's end moves to C's Ethernet1, then C is read.
	res = s.Put("t3", unplacedRead(devC, devB.on("Ethernet1")))
	assert.Empty(t, res.Links)

	// B is read before anything reaches its Ethernet1.
	res = s.Put("t2", devB.read(nil))
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonContradicted}, reasonsOf(s.Match("t1")))

	// A is read again, its Ethernet1 silent, and then B, which now hears C.
	s.Put("t1", devA.read(nil))
	res = s.Put("t2", devB.read(map[string]Neighbor{"Ethernet1": devC.on("Ethernet1")}))
	assert.Equal(t, []ends{{
		A: [2]string{"dev-b", "Ethernet1"}, B: [2]string{"dev-c", "Ethernet1"},
		Confirmed: ConfirmedOneEnd, Why: WhyFarDeviceUnplaced,
	}}, linksOf(res))
}

// unplacedRead is a read of d that places none of its rows.
func unplacedRead(d macDevice, rows ...Neighbor) Record {
	rec := d.read(nil)
	rec.Unplaced = rows
	return rec
}

// honestStore stores one read of each device of a random wiring in which
// every row is current: direct cables, each port on at most one, some ends
// that hear nothing, some devices that place none of their rows, stacks of
// two members under one record, and as many parallel cables as the shuffle
// gives. It returns the links a placed row reports, with the confirmation and
// why each should get.
func honestStore(rng *rand.Rand) (*Store, []ends, honestShape) {
	type end struct{ d, m, p int }
	const ports = 3
	devices := 3 + rng.IntN(4)
	members, places := make([]int, devices), make([]bool, devices)
	var shape honestShape
	var all []end
	for d := range devices {
		members[d], places[d] = 1, rng.IntN(4) > 0
		if rng.IntN(5) == 0 {
			members[d] = 2
			shape.stacks++
		}
		if !places[d] {
			shape.unplacing++
		}
		for m := range members[d] {
			for p := 1; p <= ports; p++ {
				all = append(all, end{d, m, p})
			}
		}
	}
	device := func(e end) string {
		if members[e.d] == 1 {
			return fmt.Sprintf("dev-%d", e.d)
		}
		return fmt.Sprintf("dev-%d-%d", e.d, e.m+1)
	}
	name := func(e end) string {
		if members[e.d] == 1 {
			return fmt.Sprintf("Ethernet%d", e.p)
		}
		return fmt.Sprintf("Ethernet%d/%d", e.m+1, e.p)
	}
	chassis := func(d int) *ID {
		return &ID{Subtype: ChassisSubtypeMAC, Value: fmt.Sprintf("00:00:5e:00:53:%02x", d+1)}
	}

	peer, hears := map[end]end{}, map[end]bool{}
	between := map[[2]int]int{}
	rng.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	for i := 0; i+1 < len(all); i += 2 {
		a, b := all[i], all[i+1]
		if a.d == b.d && a.m == b.m || rng.IntN(4) == 0 {
			continue
		}
		peer[a], peer[b] = b, a
		hears[a], hears[b] = rng.IntN(4) > 0, rng.IntN(4) > 0
		pair := [2]int{min(a.d, b.d), max(a.d, b.d)}
		if between[pair]++; a.d != b.d && between[pair] == 2 {
			shape.parallel++
		}
	}

	recs := make([]Record, devices)
	for d := range devices {
		recs[d] = Record{Names: []string{fmt.Sprintf("sw-%d", d)}, ChassisID: chassis(d), LLDPRead: true}
	}
	unplacedTo := map[[2]int]int{}
	for _, e := range slices.SortedFunc(slices.Values(all), func(x, y end) int {
		return cmp.Or(x.d-y.d, x.m-y.m, x.p-y.p)
	}) {
		rec := &recs[e.d]
		rec.Interfaces = append(rec.Interfaces, Interface{
			Device: device(e), Name: name(e), Type: "1000base-t",
			PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: name(e)},
		})
		far, cabled := peer[e]
		if !cabled || !hears[e] {
			continue
		}
		row := Neighbor{ChassisID: chassis(far.d), SystemName: fmt.Sprintf("sw-%d", far.d), PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: name(far)}}
		if places[e.d] {
			row.LocalPort, row.LocalDevice = name(e), device(e)
			rec.Neighbors = append(rec.Neighbors, row)
		} else {
			rec.Unplaced = append(rec.Unplaced, row)
			to := [2]int{e.d, far.d}
			if unplacedTo[to]++; e.d != far.d && unplacedTo[to] == 2 {
				shape.unplacedTwice++
			}
		}
	}

	var want []ends
	for a, b := range peer {
		reports := func(e end) bool { return hears[e] && places[e.d] }
		if a.d > b.d || a.d == b.d && (a.m > b.m || a.m == b.m && a.p > b.p) || !reports(a) && !reports(b) {
			continue
		}
		l := ends{A: [2]string{device(a), name(a)}, B: [2]string{device(b), name(b)}, Confirmed: ConfirmedBothEnds}
		if !reports(a) || !reports(b) {
			silent := b
			if !reports(a) {
				silent = a
			}
			l.Confirmed, l.Why = ConfirmedOneEnd, WhyFarPortSilent
			if len(recs[silent.d].Unplaced) > 0 {
				l.Why = WhyFarDeviceUnplaced
			}
		}
		if l.B[0] < l.A[0] || l.B[0] == l.A[0] && l.B[1] < l.A[1] {
			l.A, l.B = l.B, l.A
		}
		want = append(want, l)
	}
	slices.SortFunc(want, func(x, y ends) int {
		return cmp.Or(strings.Compare(x.A[0], y.A[0]), strings.Compare(x.A[1], y.A[1]),
			strings.Compare(x.B[0], y.B[0]), strings.Compare(x.B[1], y.B[1]))
	})

	s := NewStore(noParent, Options{})
	for _, d := range rng.Perm(devices) {
		s.Put(fmt.Sprintf("r%d", d), recs[d])
	}
	return s, want, shape
}

// honestShape counts what a store of honestStore holds. unplacedTwice counts
// devices that place nothing and hear two ports of one other device, whose
// rows on no port the store joins into one neighbor.
type honestShape struct{ stacks, unplacing, parallel, unplacedTwice int }

// Reads of an honest wiring, each taken after the wiring, send exactly the
// cables a placed row reports: the rules that hold a one-end link back on
// another row's word find no such row when every row is current.
func TestFreshHonestStoresLoseNoCable(t *testing.T) {
	var total honestShape
	var oneEnd, bothEnds, unplacedWhy int
	for seed := range uint64(300) {
		s, want, shape := honestStore(rand.New(rand.NewPCG(seed, 11)))
		var got []ends
		seen := map[ends]bool{}
		for _, key := range slices.Sorted(maps.Keys(s.records)) {
			for _, l := range linksOf(s.Match(key)) {
				if !seen[l] {
					seen[l] = true
					got = append(got, l)
				}
			}
		}
		slices.SortFunc(got, func(x, y ends) int {
			return cmp.Or(strings.Compare(x.A[0], y.A[0]), strings.Compare(x.A[1], y.A[1]),
				strings.Compare(x.B[0], y.B[0]), strings.Compare(x.B[1], y.B[1]))
		})
		require.Equal(t, want, got, "seed %d", seed)
		total.stacks += shape.stacks
		total.unplacing += shape.unplacing
		total.parallel += shape.parallel
		total.unplacedTwice += shape.unplacedTwice
		for _, l := range want {
			switch {
			case l.Confirmed == ConfirmedBothEnds:
				bothEnds++
			case l.Why == WhyFarDeviceUnplaced:
				unplacedWhy++
			default:
				oneEnd++
			}
		}
	}
	// The wirings reach every kind of device and link, not only plain ones.
	assert.Positive(t, total.stacks)
	assert.Positive(t, total.unplacing)
	assert.Positive(t, total.parallel)
	assert.Positive(t, total.unplacedTwice)
	assert.Positive(t, bothEnds)
	assert.Positive(t, oneEnd)
	assert.Positive(t, unplacedWhy)
}

func TestRemoveDropsLinks(t *testing.T) {
	s := NewStore(noParent, Options{})
	s.Put("t1", recordA(nil, hearsB))
	require.Equal(t, []ends{abBothEnds}, linksOf(s.Put("t2", recordB(nil, hearsA))))

	s.Remove("t2")
	res := s.Match("t1")
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonDeviceNotFound}, reasonsOf(res))
	assert.Equal(t, Result{}, s.Match("t2"))

	s.Remove("t9")
	assert.Equal(t, res, s.Match("t1"))
}

// entriesOf lists an index as sorted "kind text name -> key" lines.
func entriesOf(ix map[lookup]map[string]struct{}) []string {
	var out []string
	for l, keys := range ix {
		for key := range keys {
			out = append(out, fmt.Sprintf("%d %q %q -> %s", l.kind, l.text, l.name, key))
		}
	}
	slices.Sort(out)
	return out
}

// entriesFiledFor lists, the same way, what the stored records are filed under.
func entriesFiledFor(records map[string]*Record) []string {
	ix := map[lookup]map[string]struct{}{}
	for key, rec := range records {
		for _, l := range lookupsOf(rec) {
			if ix[l] == nil {
				ix[l] = map[string]struct{}{}
			}
			ix[l][key] = struct{}{}
		}
	}
	return entriesOf(ix)
}

func TestRemoveIsExactAfterTheRecordChanged(t *testing.T) {
	changes := []struct {
		name    string
		put     func(t *testing.T, s *Store) // puts t1, then changes what the caller still holds
		next    func() Record                // a record whose Put reads what t1 was filed under
		reasons []string
	}{
		{
			name: "name",
			put: func(_ *testing.T, s *Store) {
				a := recordA(nil)
				s.Put("t1", a)
				a.Names[0] = "sw-z"
			},
			next:    func() Record { return recordB(nil, hearsA) },
			reasons: []string{"Ethernet7 " + ReasonDeviceNotFound},
		},
		{
			name: "heard chassis ID",
			put: func(t *testing.T, s *Store) {
				a := recordA(nil)
				a.Neighbors = []Neighbor{{
					LocalPort: "Ethernet1",
					ChassisID: &ID{Subtype: ChassisSubtypeMAC, Value: "00:00:5e:00:53:02"},
					PortID:    &ID{Value: "Ethernet7"},
				}}
				res := s.Put("t1", a)
				require.Len(t, res.NoCable, 1)
				// The ID a result hands back is the caller's own.
				*res.NoCable[0].Heard.ChassisID = ID{Value: "changed"}
			},
			next: func() Record {
				b := recordB(nil)
				b.ChassisID = &ID{Subtype: ChassisSubtypeMAC, Value: "00:00:5e:00:53:02"}
				return b
			},
		},
	}
	ways := []struct {
		name  string
		leave func(s *Store)
	}{
		{"removed", func(s *Store) { s.Remove("t1") }},
		{"replaced", func(s *Store) { s.Put("t1", testRecord("dev-c", "sw-c", "Ethernet3", "00005e005333", nil)) }},
	}
	for _, c := range changes {
		for _, w := range ways {
			t.Run(c.name+" changed, then "+w.name, func(t *testing.T) {
				s := NewStore(noParent, Options{})
				c.put(t, s)
				w.leave(s)

				var res Result
				require.NotPanics(t, func() { res = s.Put("t2", c.next()) })
				assert.Empty(t, res.Links)
				assert.Equal(t, c.reasons, reasonsOf(res))
				assert.Equal(t, entriesFiledFor(s.records), entriesOf(s.index), "the index holds more than the stored records")
			})
		}
	}
}

func TestPayloadsComeBackUntouched(t *testing.T) {
	pa, pb := &struct{ n int }{1}, &struct{ n int }{2}
	s := NewStore(noParent, Options{})
	a, b := recordA(pa, hearsB), recordB(pb, hearsA)

	s.Put("t1", a)
	res := s.Put("t2", b)
	require.Len(t, res.Links, 1)
	assert.Same(t, pa, res.Links[0].A.Payload)
	assert.Same(t, pb, res.Links[0].B.Payload)

	res = s.Match("t1")
	require.Len(t, res.Links, 1)
	assert.Same(t, pa, res.Links[0].A.Payload)
	assert.Same(t, pb, res.Links[0].B.Payload)

	s.Put("t2", b)
	assert.Equal(t, recordA(pa, hearsB), a)
	assert.Equal(t, recordB(pb, hearsA), b)
}

func TestPayloadComesFromTheRecordBeingPut(t *testing.T) {
	p1, p4, pb := &struct{ n int }{1}, &struct{ n int }{4}, &struct{ n int }{2}
	s := NewStore(noParent, Options{})
	s.Put("t1", recordA(p1, hearsB))
	s.Put("t2", recordB(pb, hearsA))

	res := s.Put("t4", recordA(p4, hearsB))
	require.Equal(t, []ends{abBothEnds}, linksOf(res))
	assert.Same(t, p4, res.Links[0].A.Payload)
	assert.Same(t, pb, res.Links[0].B.Payload)

	res = s.Put("t2", recordB(pb, hearsA))
	require.Equal(t, []ends{abBothEnds}, linksOf(res))
	assert.Same(t, p1, res.Links[0].A.Payload)
	assert.Same(t, pb, res.Links[0].B.Payload)
}

func TestStoreSurvivesAPanicInMatching(t *testing.T) {
	s := NewStore(func(string) string { panic("parent name") }, Options{})
	// A local port no interface is named reaches parentName.
	bad := recordA(nil)
	bad.Neighbors = []Neighbor{{LocalPort: "Ethernet9", SystemName: "sw-b"}}
	require.Panics(t, func() { s.Put("t1", bad) })

	returned := make(chan Result, 1)
	go func() {
		s.Remove("t1")
		returned <- s.Put("t2", recordB(nil, hearsA))
	}()
	select {
	case res := <-returned:
		assert.Equal(t, []string{"Ethernet7 " + ReasonDeviceNotFound}, reasonsOf(res))
	case <-time.After(5 * time.Second):
		t.Fatal("the store stayed locked after a panic in matching")
	}
	assert.Equal(t, Result{}, s.Match("t1"))
}

func TestPutDoesNotScanTheStore(t *testing.T) {
	s := NewStore(noParent, Options{})
	for i := range 1000 {
		rec := testRecord(fmt.Sprintf("dev-%04d", i), fmt.Sprintf("sw-%04d", i), "Ethernet1", "", nil)
		rec.Neighbors = []Neighbor{{
			LocalPort:  "Ethernet1",
			ChassisID:  &ID{Value: fmt.Sprintf("chassis-%04d", i)},
			SystemName: fmt.Sprintf("gone-%04d", i),
		}}
		s.Put(fmt.Sprintf("r%04d", i), rec)
	}

	s.examined = 0
	res := s.Put("new", testRecord("dev-new", "sw-new", "Ethernet1", "", nil, [2]string{"sw-0500", "Ethernet1"}))
	// The far port hears someone else: the Put did reach the record it hears.
	require.Equal(t, []string{"Ethernet1 " + ReasonContradicted}, reasonsOf(res))
	assert.Less(t, s.examined, 20, "a Put in a store of 1000 records examined %d of them", s.examined)
}

// joinRows groups rows as a scan would: rows whose chassis IDs SameID calls
// the same, directly or through other rows, are one neighbor led by the first
// of them; with equal set, a row without one joins the first neighbor started
// by an equal row that has no row of the same record, and without it, it is a
// neighbor of its own. The rows give one MAC in every form, IDs that are no MAC,
// IDs that are None, and equal rows without a chassis ID, in many orders, in
// three records and in one alone.
func TestJoinRowsGroupsRowsAsAScanWould(t *testing.T) {
	var rows []Neighbor
	for _, v := range []string{
		"\x00\x00\x5e\x00\x53\x01", "00:00:5e:00:53:01", "00-00-5E-00-53-01", "0000.5e00.5301",
		"00005e005301", "00:00:5e:00:53:02", "\x00\x00\x00\x00\x00\x00", "", "sw-a",
	} {
		for _, sub := range []int{0, 1, ChassisSubtypeMAC, 5, 7} {
			rows = append(rows, Neighbor{
				SystemName: "sw-b", ChassisID: &ID{sub, v},
				PortID: &ID{sub, "Ethernet7"}, PortDesc: v,
			})
		}
	}
	for _, name := range []string{"sw-b", "sw-b", "sw-c"} {
		rows = append(rows, Neighbor{SystemName: name, PortID: &ID{Value: "Ethernet7"}}, Neighbor{SystemName: name})
	}

	samePortID := func(a, b *ID) bool {
		if a == nil || b == nil {
			return a == nil && b == nil
		}
		return *a == *b
	}
	scanAdd := func(n *neighbor, ref rowRef, row Neighbor) {
		n.rows = append(n.rows, ref)
		if row.SystemName != "" && !slices.Contains(n.heard.SystemNames, row.SystemName) {
			n.heard.SystemNames = append(n.heard.SystemNames, row.SystemName)
		}
		if row.PortID != nil && !slices.Contains(n.heard.PortIDs, *row.PortID) {
			n.heard.PortIDs = append(n.heard.PortIDs, *row.PortID)
		}
		if row.PortDesc != "" && !slices.Contains(n.heard.PortDescs, row.PortDesc) {
			n.heard.PortDescs = append(n.heard.PortDescs, row.PortDesc)
		}
	}
	scan := func(rows []rowAt, equal bool) []*neighbor {
		group := make([]int, len(rows))
		for i := range group {
			group[i] = i
		}
		for joined := true; joined; {
			joined = false
			for i, a := range rows {
				for j, b := range rows {
					if a.row.ChassisID == nil || b.row.ChassisID == nil || group[i] == group[j] ||
						!SameID(*a.row.ChassisID, *b.row.ChassisID, ChassisSubtypeMAC) {
						continue
					}
					from, to := max(group[i], group[j]), min(group[i], group[j])
					for k := range group {
						if group[k] == from {
							group[k] = to
						}
					}
					joined = true
				}
			}
		}
		var ns []*neighbor
		led := map[int]*neighbor{}
		for i, r := range rows {
			var n *neighbor
			if r.row.ChassisID != nil {
				n = led[group[i]]
			} else if equal {
				for _, m := range ns {
					if m.heard.ChassisID == nil && m.first.SystemName == r.row.SystemName && m.first.PortDesc == r.row.PortDesc &&
						samePortID(m.first.PortID, r.row.PortID) &&
						!slices.ContainsFunc(m.rows, func(x rowRef) bool { return x.key == r.ref.key }) {
						n = m
						break
					}
				}
			}
			if n == nil {
				n = newNeighbor(r.row)
				ns = append(ns, n)
				if r.row.ChassisID != nil {
					led[group[i]] = n
				}
			}
			scanAdd(n, r.ref, r.row)
		}
		return ns
	}

	rng := rand.New(rand.NewPCG(1, 2))
	for round := range 50 {
		order := slices.Clone(rows)
		if round > 0 {
			rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		}
		back := slices.Clone(order)
		slices.Reverse(back)

		// Each record gives its rows in turn, as neighborsOf gives them.
		var all []rowAt
		for r, read := range [][]Neighbor{order, back, order[:len(order)/2]} {
			for i, row := range read {
				all = append(all, rowAt{ref: rowRef{key: fmt.Sprintf("t%d", r), i: i}, row: row})
			}
		}
		// One record alone too: there no later record's rows join what its own
		// rows left apart.
		for _, rows := range [][]rowAt{all, all[:len(order)]} {
			for _, equal := range []bool{true, false} {
				want, got := scan(rows, equal), joinRows(rows, equal, newNeighbor)
				require.Len(t, got, len(want), "round %d, %d rows, equal %v", round, len(rows), equal)
				for i := range want {
					require.Equal(t, want[i].heard, got[i].heard, "round %d, %d rows, equal %v, neighbor %d", round, len(rows), equal, i)
					require.Equal(t, want[i].rows, got[i].rows, "round %d, %d rows, equal %v, neighbor %d", round, len(rows), equal, i)
				}
			}
		}
	}
}

// timedPuts times n Puts of rows rows back to back, each with a store built
// before the clock starts.
func timedPuts(put func(rows int) func() Result, rows, n int) time.Duration {
	puts := make([]func() Result, n)
	for i := range puts {
		puts[i] = put(rows)
	}
	runtime.GC()
	start := time.Now()
	for _, p := range puts {
		p()
	}
	return time.Since(start)
}

// A Put's work grows with the rows as the rows do, not as their square: 64
// Puts of a 64th of the rows take about as long as one Put of them all. Both
// sides span the same time, so a loaded host slows both alike. Each shape
// builds a store of rows rows and returns the Put to time.
func TestPutWorkGrowsWithTheRows(t *testing.T) {
	chassis := func(i int) *ID { return &ID{Subtype: 7, Value: fmt.Sprintf("chassis-%05d", i)} }
	shapes := []struct {
		name  string
		put   func(rows int) func() Result
		check func(t *testing.T, res Result, rows int) // that the shape reaches what it is meant to
		// rows is the size of the large Put when fewer rows than MaxRemoteRows
		// already show a scan put back; the shape then stays quick under the race
		// detector.
		rows int
	}{
		{
			name: "distinct chassis IDs on one port",
			put: func(rows int) func() Result {
				s := NewStore(noParent, Options{})
				rec := recordA(nil)
				for i := range rows {
					rec.Neighbors = append(rec.Neighbors, Neighbor{LocalPort: "Ethernet1", ChassisID: chassis(i)})
				}
				return func() Result { return s.Put("t1", rec) }
			},
			check: func(t *testing.T, res Result, rows int) {
				assert.Len(t, res.NoCable, rows)
			},
		},
		{
			// Every other row names its port by device and name, the others by
			// name alone.
			name: "one row on each of as many ports",
			put: func(rows int) func() Result {
				s := NewStore(noParent, Options{})
				rec := Record{Names: []string{"sw-a"}, ChassisID: chassisOf("sw-a"), LLDPRead: true}
				for i := range rows {
					p := fmt.Sprintf("Ethernet%d", i+1)
					rec.Interfaces = append(rec.Interfaces, Interface{Device: "dev-a", Name: p, Type: "1000base-t"})
					row := Neighbor{LocalPort: p, ChassisID: chassis(i)}
					if i%2 == 1 {
						row.LocalDevice = "dev-a"
					}
					rec.Neighbors = append(rec.Neighbors, row)
				}
				return func() Result { return s.Put("t1", rec) }
			},
			check: func(t *testing.T, res Result, rows int) {
				require.Len(t, res.NoCable, rows)
				for i, nc := range res.NoCable {
					assert.Equal(t, fmt.Sprintf("Ethernet%d %s", i+1, ReasonDeviceNotFound), nc.LocalPort+" "+nc.Reason)
				}
			},
		},
		{
			name: "unplaced rows of distinct chassis IDs, then a record that hears them",
			put: func(rows int) func() Result {
				s := NewStore(noParent, Options{})
				rec := recordA(nil)
				for i := range rows {
					rec.Unplaced = append(rec.Unplaced, Neighbor{ChassisID: chassis(i)})
				}
				s.Put("t1", rec)
				return func() Result { return s.Put("t2", recordB(nil, hearsA)) }
			},
			check: func(t *testing.T, res Result, _ int) {
				want := abOneEnd
				want.Why = WhyFarDeviceUnplaced
				assert.Equal(t, []ends{want}, linksOf(res))
			},
		},
		{
			name: "one chassis ID under distinct names and port IDs on one port",
			put: func(rows int) func() Result {
				s := NewStore(noParent, Options{})
				rec := recordA(nil)
				for i := range rows {
					rec.Neighbors = append(rec.Neighbors, Neighbor{
						LocalPort:  "Ethernet1",
						ChassisID:  &ID{Subtype: 7, Value: "chassis-x"},
						SystemName: fmt.Sprintf("sw-%05d", i),
						PortID:     &ID{Subtype: PortSubtypeInterfaceName, Value: fmt.Sprintf("Ethernet%d", i)},
					})
				}
				return func() Result { return s.Put("t1", rec) }
			},
			check: func(t *testing.T, res Result, rows int) {
				require.Len(t, res.NoCable, 1)
				assert.Len(t, res.NoCable[0].Heard.SystemNames, rows)
				assert.Len(t, res.NoCable[0].Heard.PortIDs, rows)
			},
		},
		{
			name: "no chassis ID and distinct names on one port",
			put: func(rows int) func() Result {
				s := NewStore(noParent, Options{})
				rec := recordA(nil)
				for i := range rows {
					rec.Neighbors = append(rec.Neighbors, Neighbor{LocalPort: "Ethernet1", SystemName: fmt.Sprintf("sw-%05d", i)})
				}
				return func() Result { return s.Put("t1", rec) }
			},
			check: func(t *testing.T, res Result, rows int) {
				assert.Len(t, res.NoCable, rows)
			},
		},
		{
			name: "one chassis MAC on one port, each row proving the link",
			put: func(rows int) func() Result {
				s := NewStore(noParent, Options{})
				s.Put("t2", recordB(nil))
				rec := recordA(nil)
				for i := range rows {
					rec.Neighbors = append(rec.Neighbors, Neighbor{
						LocalPort: "Ethernet1", ChassisID: chassisOf("sw-b"), SystemName: "sw-b",
						PortID:   &ID{Subtype: PortSubtypeInterfaceName, Value: "Ethernet7"},
						PortDesc: fmt.Sprintf("note %d", i),
					})
				}
				return func() Result { return s.Put("t1", rec) }
			},
			check: func(t *testing.T, res Result, _ int) {
				assert.Equal(t, []ends{abOneEnd}, linksOf(res))
			},
		},
		{
			// Half the rows give sw-b's MAC as text and prove the link; the others
			// give its six bytes, which also find a read of sw-b that gave them
			// without a subtype. Each row finds the far port by its MAC and has a
			// description of its own, so each read the rows find is looked at once
			// with all of them.
			name: "one chassis MAC in two forms on one port, beside a read that gave it without a subtype",
			put: func(rows int) func() Result {
				s := NewStore(noParent, Options{})
				s.Put("t2", recordB(nil, hearsA))
				bare := recordB(nil)
				bare.ChassisID = &ID{Value: chassisOf("sw-b").Value}
				s.Put("t3", bare)
				text := ID{Subtype: ChassisSubtypeMAC, Value: fmt.Sprintf("%x", chassisOf("sw-b").Value)}
				rec := recordA(nil)
				for i := range rows {
					id := chassisOf("sw-b")
					if i%2 == 0 {
						id = &text
					}
					rec.Neighbors = append(rec.Neighbors, Neighbor{
						LocalPort: "Ethernet1", ChassisID: id, SystemName: "sw-b",
						PortID:   &ID{Subtype: PortSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x27"},
						PortDesc: fmt.Sprintf("note %d", i),
					})
				}
				return func() Result { return s.Put("t1", rec) }
			},
			check: func(t *testing.T, res Result, _ int) {
				assert.Equal(t, []ends{abBothEnds}, linksOf(res))
			},
		},
		{
			// A name of letters only matches only itself: each row names one
			// port of sw-b, whose ports all have such names.
			name: "rows naming far ports whose names are letters only",
			put: func(rows int) func() Result {
				lettered := func(i int) string {
					name := []byte("port")
					for ; i > 0; i /= 26 {
						name = append(name, byte('a'+i%26))
					}
					return string(name)
				}
				s := NewStore(noParent, Options{})
				far := Record{Names: []string{"sw-b"}, ChassisID: chassisOf("sw-b"), LLDPRead: true}
				near := Record{Names: []string{"sw-a"}, ChassisID: chassisOf("sw-a"), LLDPRead: true}
				for i := 1; i <= rows; i++ {
					far.Interfaces = append(far.Interfaces, Interface{Device: "dev-b", Name: lettered(i), Type: "1000base-t"})
					p := fmt.Sprintf("Ethernet%d", i)
					near.Interfaces = append(near.Interfaces, Interface{Device: "dev-a", Name: p, Type: "1000base-t"})
					near.Neighbors = append(near.Neighbors, Neighbor{
						LocalPort: p, ChassisID: chassisOf("sw-b"), SystemName: "sw-b",
						PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: lettered(i)},
					})
				}
				s.Put("t2", far)
				return func() Result { return s.Put("t1", near) }
			},
			check: func(t *testing.T, res Result, rows int) {
				assert.Len(t, res.Links, rows)
			},
			rows: 4096,
		},
		{
			// Every port of both devices also gives one generic text as a name,
			// and each row gives that text as its description. Each row finds its
			// far port by the far device's own port ID, so its description is
			// read, and it names every far port.
			name: "rows whose description every far port gives as a name",
			put: func(rows int) func() Result {
				const generic = "Ethernet Interface"
				device := func(name, other string) Record {
					rec := Record{Names: []string{name}, ChassisID: chassisOf(name), LLDPRead: true}
					for i := 1; i <= rows; i++ {
						p := fmt.Sprintf("Ethernet%d", i)
						number := &ID{Subtype: PortSubtypeLocal, Value: fmt.Sprint(i)}
						rec.Interfaces = append(rec.Interfaces, Interface{Device: name, Name: p, AltNames: []string{generic}, Type: "1000base-t", PortID: number})
						rec.Neighbors = append(rec.Neighbors, Neighbor{
							LocalPort: p, ChassisID: chassisOf(other), SystemName: other, PortID: number, PortDesc: generic,
						})
					}
					return rec
				}
				s := NewStore(noParent, Options{})
				s.Put("t2", device("sw-b", "sw-a"))
				return func() Result { return s.Put("t1", device("sw-a", "sw-b")) }
			},
			check: func(t *testing.T, res Result, rows int) {
				assert.Len(t, res.Links, rows)
			},
			rows: 4096,
		},
		{
			// Half the ports of both devices give one generic text as a name,
			// and sixty others each a longer run of its letters. The rows on
			// the first half give sixty texts in turn as their descriptions,
			// each between the generic one and one of the longer ones, so that
			// it fits the first half and that port: sixty sets of half the far
			// ports, each read over and over. Their finds name about 30 times
			// the far device's interfaces, so a bound on kept finds below that
			// makes the Put start over again and again.
			name: "rows whose descriptions cycle through sixty texts each naming half the far ports",
			put: func(rows int) func() Result {
				const generic, cycle = "Ethernet Interface", 60
				longer := func(i int, more string) string {
					return "Ethernet" + string([]byte{'a' + byte(i/26), 'a' + byte(i%26)}) + more + " Interface"
				}
				device := func(name, other string) Record {
					rec := Record{Names: []string{name}, ChassisID: chassisOf(name), LLDPRead: true}
					for i := 1; i <= rows; i++ {
						p := fmt.Sprintf("Ethernet%d", i)
						number := &ID{Subtype: PortSubtypeLocal, Value: fmt.Sprint(i)}
						alt, desc := fmt.Sprintf("Other%d", i), ""
						switch {
						case i <= rows/2:
							alt, desc = generic, longer((i-1)%cycle, "")
						case i <= rows/2+cycle:
							alt = longer(i-rows/2-1, "x")
						}
						rec.Interfaces = append(rec.Interfaces, Interface{Device: name, Name: p, AltNames: []string{alt}, Type: "1000base-t", PortID: number})
						rec.Neighbors = append(rec.Neighbors, Neighbor{
							LocalPort: p, ChassisID: chassisOf(other), SystemName: other, PortID: number, PortDesc: desc,
						})
					}
					return rec
				}
				s := NewStore(noParent, Options{})
				s.Put("t2", device("sw-b", "sw-a"))
				return func() Result { return s.Put("t1", device("sw-a", "sw-b")) }
			},
			check: func(t *testing.T, res Result, rows int) {
				assert.Len(t, res.Links, rows)
			},
			rows: 1024,
		},
	}
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			sh.check(t, sh.put(MaxRemoteRows/64)(), MaxRemoteRows/64)
			assertLinearPuts(t, sh.put, cmp.Or(sh.rows, MaxRemoteRows))
		})
	}
}

// assertLinearPuts checks that 64 Puts of a 64th of many take about as long
// as one Put of many. Linear work gives a ratio near 1, a scan put back about
// 10 or more.
func assertLinearPuts(t *testing.T, put func(n int) func() Result, many int) {
	t.Helper()
	const puts, bound = 64, 5.0
	few := many / puts
	var small, large time.Duration
	ratio := bound
	// A loaded host can skew one measure, while a scan is over the bound every time.
	for try := 0; try < 3 && ratio >= bound; try++ {
		small, large = timedPuts(put, few, puts), timedPuts(put, many, 1)
		for range 2 {
			small = min(small, timedPuts(put, few, puts))
			large = min(large, timedPuts(put, many, 1))
		}
		ratio = float64(large) / float64(small)
	}
	assert.Less(t, ratio, bound, "one Put of %d took %v, %d Puts of %d took %v", many, large, puts, few, small)
}

// assertSameWork checks that a Put of shape b takes about as long as a Put of
// shape a. Work that does not depend on what tells the shapes apart gives a
// ratio near 1.
func assertSameWork(t *testing.T, put func(n int) func() Result, a, b int) {
	t.Helper()
	const bound = 5.0
	var ta, tb time.Duration
	ratio := bound
	// A loaded host can skew one measure, while extra work is over the bound every time.
	for try := 0; try < 3 && ratio >= bound; try++ {
		ta, tb = timedPuts(put, a, 1), timedPuts(put, b, 1)
		for range 2 {
			ta = min(ta, timedPuts(put, a, 1))
			tb = min(tb, timedPuts(put, b, 1))
		}
		ratio = float64(tb) / float64(ta)
	}
	assert.Less(t, ratio, bound, "a Put of shape %d took %v, of shape %d %v", b, tb, a, ta)
}

// hearer is a read of a device with 48 ports: the first hears the port named
// port of the device named name, the others hear devices outside the store.
func hearer(i int, name, port string) Record {
	device := fmt.Sprintf("dev-h%04d", i)
	rec := Record{Names: []string{fmt.Sprintf("sw-h%04d", i)}, LLDPRead: true}
	for p := 1; p <= 48; p++ {
		local := fmt.Sprintf("Ethernet%d", p)
		rec.Interfaces = append(rec.Interfaces, Interface{Device: device, Name: local, Type: "1000base-t"})
		row := Neighbor{LocalPort: local, SystemName: fmt.Sprintf("out-%04d-%02d", i, p), PortID: &ID{Value: "Ethernet1"}}
		if p == 1 {
			row.ChassisID, row.SystemName, row.PortID = chassisOf(name), name, &ID{Value: port}
		}
		rec.Neighbors = append(rec.Neighbors, row)
	}
	return rec
}

// coreRecord is a read of a device with ports Ethernet1 to Ethernet<ports> and
// virtual sub-interfaces of them, which no cable can end on.
func coreRecord(ports, virtual int) Record {
	rec := Record{Names: []string{"sw-core"}, ChassisID: chassisOf("sw-core"), LLDPRead: true}
	for p := 1; p <= ports; p++ {
		rec.Interfaces = append(rec.Interfaces, Interface{Device: "dev-core", Name: fmt.Sprintf("Ethernet%d", p), Type: "1000base-t"})
	}
	for i := range virtual {
		parent := fmt.Sprintf("Ethernet%d", i%ports+1)
		rec.Interfaces = append(rec.Interfaces, Interface{
			Device: "dev-core", Name: fmt.Sprintf("%s.%d", parent, i+1), Type: "virtual", Parent: parent,
		})
	}
	return rec
}

// Two reads of one device that disagree on whether an interface is a port:
// the read that does not take it for one places no row on it and sends
// nothing, and the read that does still sends the link its row proves.
func TestALinkStaysOnAnInterfaceAnotherReadTakesForAPort(t *testing.T) {
	s := NewStore(noParent, Options{})
	s.Put("t1", recordA(nil, hearsB))
	s.Put("t2", recordB(nil))
	virtual := recordA(nil, hearsB)
	virtual.Interfaces[0].Type = "virtual"
	res := s.Put("t4", virtual)
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonLocalPortNotSent}, reasonsOf(res))
	assert.Equal(t, []ends{abOneEnd}, linksOf(s.Match("t1")))
}

// A Put of a record reads as many records whether it has few interfaces that
// cannot be cabled or many: no link can end on one, so none is looked up.
func TestPutWorkDoesNotGrowWithInterfacesNoCableEndsOn(t *testing.T) {
	examined := func(virtual int) int {
		s := NewStore(noParent, Options{})
		for h := range 50 {
			s.Put(fmt.Sprintf("h%04d", h), hearer(h, "sw-core", fmt.Sprintf("Ethernet%d", h+1)))
		}
		s.examined = 0
		s.Put("core", coreRecord(4, virtual))
		examined := s.examined
		for h := range 4 {
			require.Len(t, s.Match(fmt.Sprintf("h%04d", h)).Links, 1, "each of the first four hearers makes a link")
		}
		return examined
	}
	few, many := examined(4), examined(4000)
	assert.Equal(t, few, many, "a Put with 4 virtual interfaces examined %d records, with 4000 examined %d", few, many)
}

// A Put of a device that many records hear grows with them as they do, not
// as their square, with a port of the device for each. The device is read
// last, so the store is built without matching against it.
func TestPutWorkGrowsWithTheHearers(t *testing.T) {
	build := func(n int) (*Store, Record) {
		s := NewStore(noParent, Options{})
		for h := range n {
			s.Put(fmt.Sprintf("h%04d", h), hearer(h, "sw-core", fmt.Sprintf("Ethernet%d", h+1)))
		}
		return s, coreRecord(n, 0)
	}
	s, core := build(8)
	s.Put("core", core)
	for h := range 8 {
		links := s.Match(fmt.Sprintf("h%04d", h)).Links
		require.Len(t, links, 1)
		assert.Equal(t, ConfirmedOneEnd, links[0].Confirmed)
	}
	assertLinearPuts(t, func(n int) func() Result {
		s, core := build(n)
		return func() Result { return s.Put("core", core) }
	}, 256)
}

// accessChassis is the chassis MAC of access switch i.
func accessChassis(i int) *ID {
	return &ID{Subtype: ChassisSubtypeMAC, Value: string([]byte{0x02, 0x00, 0x00, 0x01, byte(i >> 8), byte(i)})}
}

// accessSwitch is a read of access switch i, with ports Ethernet1 and
// Ethernet2 and a vlan1 whose MAC is its chassis MAC. A read one hears the
// core on Ethernet1, at the core's port Ethernet<i+1>; when the neighbor walk
// failed (read false), the read has no chassis ID either.
func accessSwitch(i int, read bool) Record {
	device := fmt.Sprintf("dev-acc%04d", i)
	rec := Record{Names: []string{fmt.Sprintf("sw-acc%04d", i)}, LLDPRead: read, Interfaces: []Interface{
		{Device: device, Name: "Ethernet1", Type: "1000base-t"},
		{Device: device, Name: "Ethernet2", Type: "1000base-t"},
		{Device: device, Name: "vlan1", Type: "virtual", MAC: fmt.Sprintf("%x", accessChassis(i).Value)},
	}}
	if read {
		rec.ChassisID = accessChassis(i)
		rec.Neighbors = []Neighbor{{
			LocalPort: "Ethernet1", ChassisID: chassisOf("sw-core"), SystemName: "sw-core",
			PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: fmt.Sprintf("Ethernet%d", i+1)},
		}}
	}
	return rec
}

// coreHearing is a read of a core switch whose port Ethernet<i+1> hears
// access switch i by its chassis MAC, name and port Ethernet1, for each of n.
func coreHearing(n int) Record {
	rec := Record{Names: []string{"sw-core"}, ChassisID: chassisOf("sw-core"), LLDPRead: true}
	for i := range n {
		p := fmt.Sprintf("Ethernet%d", i+1)
		rec.Interfaces = append(rec.Interfaces, Interface{Device: "dev-core", Name: p, Type: "1000base-t"})
		rec.Neighbors = append(rec.Neighbors, Neighbor{
			LocalPort: p, ChassisID: accessChassis(i), SystemName: fmt.Sprintf("sw-acc%04d", i),
			PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: "Ethernet1"},
		})
	}
	return rec
}

// A Put in a store where a core hears many access switches, each on a port of
// its own, grows with them as they do, not as their square, whether the core
// or one of the access switches is read last. Every third access switch was
// not read for its neighbors, so its link stands on the core's word.
func TestPutWorkGrowsWithTheDevicesACoreHears(t *testing.T) {
	build := func(n int) *Store {
		s := NewStore(noParent, Options{})
		for i := range n {
			s.Put(fmt.Sprintf("a%04d", i), accessSwitch(i, i%3 != 0))
		}
		return s
	}
	core := build(12).Put("core", coreHearing(12))
	require.Len(t, core.Links, 12)
	oneEnd := 0
	for _, l := range core.Links {
		if l.Confirmed == ConfirmedOneEnd {
			oneEnd++
		}
	}
	assert.Equal(t, 4, oneEnd, "the links to the access switches whose neighbors were not read")
	s := build(12)
	s.Put("core", coreHearing(12))
	assert.Equal(t, []ends{{A: [2]string{"dev-acc0001", "Ethernet1"}, B: [2]string{"dev-core", "Ethernet2"}, Confirmed: ConfirmedBothEnds}},
		linksOf(s.Put("a0001", accessSwitch(1, true))))

	t.Run("the core last", func(t *testing.T) {
		assertLinearPuts(t, func(n int) func() Result {
			s := build(n)
			return func() Result { return s.Put("core", coreHearing(n)) }
		}, 1024)
	})
	t.Run("an access switch last", func(t *testing.T) {
		assertLinearPuts(t, func(n int) func() Result {
			s := build(n)
			s.Put("core", coreHearing(n))
			return func() Result { return s.Put("a0001", accessSwitch(1, true)) }
		}, 1024)
	})
}

// A Put of a core whose interfaces all give its chassis MAC, as sub-interfaces
// and VLAN interfaces often do, and that as many devices hear one way, reads
// those devices once for the MAC, not once for each interface.
func TestPutWorkGrowsWithTheInterfacesThatShareOneMAC(t *testing.T) {
	coreMAC := &ID{Subtype: ChassisSubtypeMAC, Value: "\x02\x00\x5e\x00\x53\x01"}
	core := func(n int) Record {
		rec := Record{Names: []string{"sw-core"}, ChassisID: coreMAC, LLDPRead: true}
		for i := range n {
			rec.Interfaces = append(rec.Interfaces, Interface{Device: "dev-core", Name: fmt.Sprintf("Ethernet%d", i+1), Type: "1000base-t", MAC: "02005e005301"})
		}
		return rec
	}
	leaf := func(i int) Record {
		name := fmt.Sprintf("sw-l%04d", i)
		return Record{
			Names: []string{name}, ChassisID: chassisOf(name), LLDPRead: true,
			Interfaces: []Interface{{Device: fmt.Sprintf("dev-l%04d", i), Name: "Ethernet1", Type: "1000base-t"}},
			Neighbors: []Neighbor{{
				LocalPort: "Ethernet1", ChassisID: coreMAC,
				PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: fmt.Sprintf("Ethernet%d", i+1)},
			}},
		}
	}
	build := func(n int) *Store {
		s := NewStore(noParent, Options{})
		for i := range n {
			s.Put(fmt.Sprintf("l%04d", i), leaf(i))
		}
		return s
	}
	s := build(12)
	s.Put("core", core(12))
	res := s.Put("l0001", leaf(1))
	require.Len(t, res.Links, 1)
	assert.Equal(t, End{Device: "dev-core", Port: "Ethernet2"}, res.Links[0].A)

	examined := func(n int) int {
		s := build(n)
		s.examined = 0
		s.Put("core", core(n))
		return s.examined
	}
	few, many := examined(256), examined(1024)
	assert.Less(t, many, 8*few, "a Put of a core of 256 such interfaces read %d records, of 1024 %d", few, many)
	assertLinearPuts(t, func(n int) func() Result {
		s := build(n)
		return func() Result { return s.Put("core", core(n)) }
	}, 1024)
}

// A Put of one of many devices that gave one chassis ID, which a core hears
// each of on a port of its own, grows with them as they do, not as their
// square, in time and in the records it reads. The core's row on the far port
// gives the chassis ID, which finds them all, so it leads to no one device and
// denies the link.
func TestPutWorkGrowsWithTheDevicesThatGaveOneChassisID(t *testing.T) {
	shared := ID{Subtype: 7, Value: "lldp"}
	member := func(i int) Record {
		return Record{
			Names: []string{fmt.Sprintf("sw-m%04d", i)}, ChassisID: &shared, LLDPRead: true,
			Interfaces: []Interface{{Device: fmt.Sprintf("dev-m%04d", i), Name: "Ethernet1", Type: "1000base-t"}},
			Neighbors: []Neighbor{{
				LocalPort: "Ethernet1", ChassisID: chassisOf("sw-core"), SystemName: "sw-core",
				PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: fmt.Sprintf("Ethernet%d", i+1)},
			}},
		}
	}
	build := func(n int) *Store {
		s := NewStore(noParent, Options{})
		for i := range n {
			s.Put(fmt.Sprintf("m%04d", i), member(i))
		}
		core := Record{Names: []string{"sw-core"}, ChassisID: chassisOf("sw-core"), LLDPRead: true}
		for i := range n {
			p := fmt.Sprintf("Ethernet%d", i+1)
			core.Interfaces = append(core.Interfaces, Interface{Device: "dev-core", Name: p, Type: "1000base-t"})
			core.Neighbors = append(core.Neighbors, Neighbor{
				LocalPort: p, ChassisID: &shared, SystemName: fmt.Sprintf("sw-m%04d", i),
				PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: "Ethernet1"},
			})
		}
		s.Put("core", core)
		return s
	}
	res := build(12).Put("m0001", member(1))
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonContradicted}, reasonsOf(res))

	examined := func(n int) int {
		s := build(n)
		s.examined = 0
		s.Put("m0001", member(1))
		return s.examined
	}
	few, many := examined(256), examined(1024)
	assert.Less(t, many, 8*few, "a Put among 256 such devices read %d records, among 1024 %d", few, many)
	assertLinearPuts(t, func(n int) func() Result {
		s := build(n)
		return func() Result { return s.Put("m0001", member(1)) }
	}, 1024)
}

// formsOfOneMAC returns every chassis ID that is the MAC 00:00:5e:00:53:ab: six
// bytes under the MAC subtype, and its text in each layout MACFromText takes,
// with each hex letter in either case, under the MAC subtype or none.
func formsOfOneMAC() []ID {
	const digits = "00005e0053ab"
	forms := []ID{{Subtype: ChassisSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\xab"}}
	var letters []int
	for i, c := range digits {
		if c >= 'a' {
			letters = append(letters, i)
		}
	}
	for mask := range 1 << len(letters) {
		d := []byte(digits)
		for j, i := range letters {
			if mask&(1<<j) != 0 {
				d[i] = d[i] - 'a' + 'A'
			}
		}
		s := string(d)
		pairs := []string{s[0:2], s[2:4], s[4:6], s[6:8], s[8:10], s[10:12]}
		for _, text := range []string{strings.Join(pairs, ":"), strings.Join(pairs, "-"), s[0:4] + "." + s[4:8] + "." + s[8:12], s} {
			for _, subtype := range []int{0, ChassisSubtypeMAC} {
				forms = append(forms, ID{Subtype: subtype, Value: text})
			}
		}
	}
	return forms
}

// A Put's work does not grow with the forms in which one neighbor's rows give
// its chassis MAC. The rows of one neighbor give one MAC, but its text has a
// form for each layout and for each case of each hex letter, as many forms as
// rows for a MAC with enough letters: the rows must not be followed together
// once per form. Each row here finds the far port by its MAC and has a
// description of its own, and the far port hears the link back, so every row
// proves the link.
func TestPutWorkDoesNotGrowWithTheFormsOfAChassisMAC(t *testing.T) {
	forms := formsOfOneMAC()
	require.Len(t, forms, 65)
	for _, f := range forms {
		mac, ok := f.MAC(ChassisSubtypeMAC)
		require.True(t, ok && mac == "00005e0053ab", "%q is not the MAC", f.Value)
	}
	const rows = 2080
	swA := ID{Subtype: ChassisSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x01"}
	put := func(d int) func() Result {
		s := NewStore(noParent, Options{})
		chassis := forms[0]
		far := Record{Names: []string{"sw-b"}, ChassisID: &chassis, LLDPRead: true}
		for p := 1; p <= 48; p++ {
			far.Interfaces = append(far.Interfaces, Interface{
				Device: "dev-b", Name: fmt.Sprintf("Ethernet%d", p), Type: "1000base-t", MAC: fmt.Sprintf("00005e0053%02x", 0x40+p),
			})
		}
		far.Neighbors = []Neighbor{{
			LocalPort: "Ethernet7", ChassisID: &swA, SystemName: "sw-a",
			PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: "Ethernet1"},
		}}
		s.Put("t2", far)
		near := Record{
			Names: []string{"sw-a"}, ChassisID: &swA, LLDPRead: true,
			Interfaces: []Interface{{Device: "dev-a", Name: "Ethernet1", Type: "1000base-t", MAC: "00005e005311"}},
		}
		for i := range rows {
			id := forms[i%d]
			near.Neighbors = append(near.Neighbors, Neighbor{
				LocalPort: "Ethernet1", ChassisID: &id, SystemName: "sw-b",
				PortID:   &ID{Subtype: PortSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x47"},
				PortDesc: fmt.Sprintf("note %d", i),
			})
		}
		return func() Result { return s.Put("t1", near) }
	}
	for _, d := range []int{1, len(forms)} {
		links := put(d)().Links
		require.Len(t, links, 1, "rows in %d forms", d)
		assert.Equal(t, ConfirmedBothEnds, links[0].Confirmed, "rows in %d forms", d)
	}
	assertSameWork(t, put, 1, len(forms))
}

// claimsByScan finds the claims on a port by walking every row of the records
// that have it and of their hearers, as the matcher once did. A claim is a
// link that passed checks 1 and 2, on either of its ends, or one refused
// because another row puts one of its ports elsewhere, on its far end.
func claimsByScan(m *matcher, p port) []*candidate {
	var cs []*candidate
	looked := map[port]bool{}
	for _, key := range m.keysWithPort(p) {
		for _, h := range append([]string{key}, m.hearersOf(key)...) {
			v := m.view(h)
			for _, idx := range v.local {
				if idx == unresolved || looked[portOf(v.rec, idx)] {
					continue
				}
				looked[portOf(v.rec, idx)] = true
				c := m.candidate(portOf(v.rec, idx))
				switch {
				case c == nil:
				case c.reason == "" && (c.near == p || c.far == p), c.deniedElsewhere && c.far == p:
					cs = append(cs, c)
				}
			}
		}
	}
	return cs
}

// claimTexts describes claims by their two ends, reason and confirmation, sorted.
func claimTexts(cs []*candidate) []string {
	var out []string
	for _, c := range cs {
		out = append(out, fmt.Sprintf("%s:%s -> %s:%s %q %s %s", c.near.device, c.near.name, c.far.device, c.far.name, c.reason, c.confirmed, c.why))
	}
	slices.Sort(out)
	return out
}

// randomStore fills a store from a random wiring of a few devices: links that
// both ends report, one end or neither, ports that hear two neighbors, stale
// rows, rows that name a device by name alone, rows on no port, copies of a
// device under its chassis ID or none, two devices under one chassis ID, and
// one device that many records hear.
func randomStore(rng *rand.Rand) *Store {
	s := NewStore(noParent, Options{RequireBothEnds: rng.IntN(4) == 0})
	const ports = 4
	devices, hearers := 3+rng.IntN(4), 2+rng.IntN(12)
	chassis := func(d int) *ID { return &ID{Subtype: ChassisSubtypeMAC, Value: fmt.Sprintf("00:00:5e:00:53:%02x", d)} }
	portName := func(p int) string { return fmt.Sprintf("Ethernet%d", p) }
	toward := func(d, p int) Neighbor {
		row := Neighbor{SystemName: fmt.Sprintf("sw-%d", d), PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: portName(p)}}
		if rng.IntN(4) > 0 {
			row.ChassisID = chassis(d)
		}
		return row
	}
	anyPort := func() (int, int) { return rng.IntN(devices + 1), 1 + rng.IntN(ports) } // device "devices" is outside the store

	type end struct{ d, p int }
	heard := map[end][]Neighbor{}
	var all []end
	for d := range devices {
		for p := 1; p <= ports; p++ {
			all = append(all, end{d, p})
		}
	}
	rng.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
	for i := 0; i+1 < len(all); i += 2 {
		a, b := all[i], all[i+1]
		switch rng.IntN(10) {
		case 0, 1, 2, 3:
			heard[a] = append(heard[a], toward(b.d, b.p))
			heard[b] = append(heard[b], toward(a.d, a.p))
		case 4, 5, 6:
			heard[a] = append(heard[a], toward(b.d, b.p))
		case 7, 8:
			heard[b] = append(heard[b], toward(a.d, a.p))
		}
	}
	for _, e := range all {
		if rng.IntN(6) == 0 {
			heard[e] = append(heard[e], toward(anyPort()))
		}
	}

	record := func(d int, copyOf bool) Record {
		device := fmt.Sprintf("dev-%d", d)
		rec := Record{Names: []string{fmt.Sprintf("sw-%d", d)}, LLDPRead: rng.IntN(8) > 0}
		switch rng.IntN(6) {
		case 0, 1, 2:
			rec.ChassisID = chassis(d)
		case 3:
			if !copyOf {
				rec.ChassisID = chassis((d + 1) % devices)
			}
		}
		for p := 1; p <= ports; p++ {
			rec.Interfaces = append(rec.Interfaces, Interface{Device: device, Name: portName(p), Type: "1000base-t", MAC: fmt.Sprintf("00005e53%02x%02x", d, p)})
		}
		rec.Interfaces = append(rec.Interfaces,
			Interface{Device: device, Name: "Ethernet1.100", Type: "virtual", Parent: "Ethernet1"},
			Interface{Device: device, Name: "Port-channel1", Type: "lag"})
		if !rec.LLDPRead {
			return rec
		}
		for p := 1; p <= ports; p++ {
			for _, row := range heard[end{d, p}] {
				if copyOf && rng.IntN(3) == 0 {
					row = toward(anyPort()) // a stale row
				}
				row.LocalPort = portName(p)
				rec.Neighbors = append(rec.Neighbors, row)
			}
		}
		if rng.IntN(4) == 0 {
			rec.Unplaced = append(rec.Unplaced, toward(anyPort()))
		}
		if rng.IntN(4) == 0 {
			row := toward(anyPort())
			row.LocalPort = "Ethernet9"
			rec.Neighbors = append(rec.Neighbors, row)
		}
		return rec
	}

	puts := map[string]Record{}
	for d := range devices {
		puts[fmt.Sprintf("r%d", d)] = record(d, false)
		if rng.IntN(4) == 0 {
			puts[fmt.Sprintf("c%d", d)] = record(d, true)
		}
	}
	for h := range hearers {
		rec := Record{
			Names:      []string{fmt.Sprintf("sw-h%d", h)},
			LLDPRead:   true,
			Interfaces: []Interface{{Device: fmt.Sprintf("dev-h%d", h), Name: "Ethernet1", Type: "1000base-t"}},
		}
		row := toward(0, 1+rng.IntN(ports))
		row.LocalPort = "Ethernet1"
		rec.Neighbors = append(rec.Neighbors, row)
		puts[fmt.Sprintf("h%d", h)] = rec
	}
	keys := slices.Sorted(maps.Keys(puts))
	rng.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
	for _, key := range keys {
		s.Put(key, puts[key])
	}
	return s
}

// The claims the matcher finds on a port are the claims a walk of every row of
// the records that have it and of their hearers finds.
func TestClaimsAreFoundAsAScanWould(t *testing.T) {
	var claims, bothEnds, oneEnd, deniedElsewhere, refused, several int
	for seed := range uint64(60) {
		s := randomStore(rand.New(rand.NewPCG(seed, 7)))
		m, ref := newMatcher(s), newMatcher(s)
		for _, key := range slices.Sorted(maps.Keys(s.records)) {
			for _, f := range s.records[key].Interfaces {
				p := port{f.Device, f.Name}
				want := claimTexts(claimsByScan(ref, p))
				require.Equal(t, want, claimTexts(m.claimsOn(p)), "seed %d, %s %s:%s", seed, key, p.device, p.name)
				claims += len(want)
			}
		}
		for _, ns := range ref.ports {
			if len(ns) > 1 {
				several++
			}
		}
		for _, c := range ref.candidates {
			switch {
			case c == nil:
			case c.confirmed == ConfirmedBothEnds:
				bothEnds++
			case c.confirmed == ConfirmedOneEnd:
				oneEnd++
			case c.deniedElsewhere:
				deniedElsewhere++
			default:
				refused++
			}
		}
	}
	// The stores reach every kind of claim, not only empty ones.
	assert.Positive(t, claims)
	assert.Positive(t, bothEnds)
	assert.Positive(t, oneEnd)
	assert.Positive(t, deniedElsewhere)
	assert.Positive(t, refused)
	assert.Positive(t, several)
}

// touch reads every field of a result, so that the race detector sees each read.
func touch(res Result) int {
	n := 0
	for _, l := range res.Links {
		for _, e := range [2]End{l.A, l.B} {
			n += len(e.Device) + len(e.Port)
			if p, ok := e.Payload.(*struct{ n int }); ok {
				n += p.n
			}
		}
		n += len(l.Confirmed) + len(l.Why)
	}
	for _, c := range res.NoCable {
		n += len(c.LocalPort) + len(c.Reason)
		if id := c.Heard.ChassisID; id != nil {
			n += id.Subtype + len(id.Value)
		}
		for _, name := range c.Heard.SystemNames {
			n += len(name)
		}
		for _, id := range c.Heard.PortIDs {
			n += id.Subtype + len(id.Value)
		}
		for _, desc := range c.Heard.PortDescs {
			n += len(desc)
		}
	}
	return n
}

func TestStoreUnderRace(t *testing.T) {
	s := NewStore(noParent, Options{})
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("goroutine %d panicked: %v", g, r)
				}
			}()
			// A copy of A under a key of its own, so records come and go beside t1.
			copyKey := fmt.Sprintf("a%02d", g)
			read := 0
			for i := range 50 {
				read += touch(s.Put("t1", recordA(&struct{ n int }{i}, hearsB)))
				read += touch(s.Put(copyKey, recordA(&struct{ n int }{i}, hearsB)))
				read += touch(s.Put("t2", recordB(&struct{ n int }{i}, hearsA)))
				read += touch(s.Match("t1"))
				s.Remove([...]string{"t1", "t2", copyKey}[i%3])
				read += touch(s.Match(copyKey))
			}
			s.Remove(copyKey)
			assert.Positive(t, read)
		})
	}
	wg.Wait()

	s.Put("t1", recordA(nil, hearsB))
	assert.Equal(t, []ends{abBothEnds}, linksOf(s.Put("t2", recordB(nil, hearsA))))
}

// Hold stores a record without matching it; Match then says of it what Put
// would have.
func TestHoldStoresWithoutMatching(t *testing.T) {
	s := NewStore(noParent, Options{})
	s.Hold("t1", recordA(nil, hearsB))
	s.Hold("t2", recordB(nil, hearsA))
	assert.Zero(t, s.examined, "nothing was matched")
	assert.Equal(t, []ends{abBothEnds}, linksOf(s.Match("t1")))
	assert.Equal(t, []ends{abBothEnds}, linksOf(s.Match("t2")))
}

// MatchEach matches every key as the store stands for all of them, says which
// keys hold no record, and keeps a panic in one key's matching to that key.
// sw-c's row names a port of sw-d, which no other key's matching reads.
func TestMatchEach(t *testing.T) {
	parentOrPanic := func(name string) string {
		if name == "Ethernet9.9" {
			panic("parent of " + name)
		}
		return ""
	}
	s := NewStore(parentOrPanic, Options{})
	s.Hold("t1", recordA(nil, hearsB))
	s.Hold("t2", recordB(nil, hearsA))
	s.Hold("t3", testRecord("dev-c", "sw-c", "Ethernet3", "00005e005333", nil, [2]string{"sw-d", "Ethernet9.9"}))
	s.Hold("t4", testRecord("dev-d", "sw-d", "Ethernet9", "00005e005349", nil))

	got := s.MatchEach([]string{"t1", "gone", "t3", "t2"}, nil)
	require.Len(t, got, 4)
	assert.True(t, got[0].Stored)
	assert.Nil(t, got[0].Panic)
	assert.Equal(t, []ends{abBothEnds}, linksOf(got[0].Result))
	assert.False(t, got[1].Stored, "no record under the key")
	assert.True(t, got[2].Stored)
	assert.Equal(t, "parent of Ethernet9.9", got[2].Panic)
	assert.NotEmpty(t, got[2].Stack)
	assert.Equal(t, []ends{abBothEnds}, linksOf(got[3].Result))
}

// MatchEach calls locked once the store is locked and before it matches any
// key: a change that locked starts waits until the matching ends, and the
// matching does not see it. sw-c's row names a port of sw-d that sw-d does not
// have, so matching it asks for the name's parent.
func TestMatchEachCallsLockedBeforeMatching(t *testing.T) {
	asked := false
	s := NewStore(func(string) string { asked = true; return "" }, Options{})
	s.Hold("t1", recordA(nil, hearsB))
	s.Hold("t2", recordB(nil, hearsA))
	s.Hold("t3", testRecord("dev-c", "sw-c", "Ethernet3", "00005e005333", nil, [2]string{"sw-d", "Ethernet9.9"}))
	s.Hold("t4", testRecord("dev-d", "sw-d", "Ethernet9", "00005e005349", nil))

	calls := 0
	removed := make(chan struct{})
	got := s.MatchEach([]string{"t1", "t3"}, func() {
		calls++
		assert.False(t, asked, "a key was matched before locked was called")
		go func() {
			s.Remove("t2")
			close(removed)
		}()
		select {
		case <-removed:
			t.Error("the store changed once it was locked for the matching")
		case <-time.After(50 * time.Millisecond):
		}
	})
	require.Equal(t, 1, calls)
	<-removed
	assert.True(t, asked, "sw-c's row asks for a parent")
	assert.Equal(t, []ends{abBothEnds}, linksOf(got[0].Result), "sw-b's record taken out only once the matching ended")
	assert.Empty(t, linksOf(s.Match("t1")))
}

// MatchEach gives each key what Match gives it alone, whatever the order of the
// keys. sw-d's read was matched at an earlier pause. sw-c's row panics the
// matcher on sw-d's port, and sw-e's row names that port, so sw-e's matching
// reads sw-c's row and panics too: sw-c's read is taken out of the store, and
// sw-e's gets what Match gives it without sw-c's.
func TestMatchEachGivesWhatMatchGivesEachKey(t *testing.T) {
	parentOrPanic := func(name string) string {
		if name == "Ethernet9.9" {
			panic("parent of " + name)
		}
		return ""
	}
	world := func(withC bool) *Store {
		s := NewStore(parentOrPanic, Options{})
		s.Hold("t1", recordA(nil, hearsB))
		s.Hold("t2", recordB(nil, hearsA))
		if withC {
			s.Hold("t3", testRecord("dev-c", "sw-c", "Ethernet3", "00005e005333", nil, [2]string{"sw-d", "Ethernet9.9"}))
		}
		s.Hold("t4", testRecord("dev-d", "sw-d", "Ethernet9", "00005e005349", nil))
		s.Hold("t5", testRecord("dev-e", "sw-e", "Ethernet5", "00005e005355", nil, [2]string{"sw-d", "Ethernet9"}))
		return s
	}
	type outcome struct {
		links   []ends
		reasons []string
		panic   any
	}
	alone := func(s *Store, key string) (o outcome) {
		defer func() { o.panic = recover() }()
		res := s.Match(key)
		return outcome{links: linksOf(res), reasons: reasonsOf(res)}
	}
	keys := []string{"t3", "t5", "t1", "t2"}
	with, without := world(true), world(false)
	want := map[string]outcome{}
	for _, key := range keys {
		if want[key] = alone(with, key); want[key].panic != nil && key != "t3" {
			want[key] = alone(without, key)
		}
	}
	require.NotNil(t, want["t3"].panic, "sw-c's row panics")
	require.NotNil(t, alone(with, "t5").panic, "sw-e's matching reads sw-c's row")
	require.NotEmpty(t, want["t5"].links, "without sw-c's read, sw-e's row sends its link")
	for _, order := range [][]string{keys, {"t2", "t1", "t5", "t3"}, {"t1", "t3", "t2", "t5"}} {
		s := world(true)
		for i, m := range s.MatchEach(order, nil) {
			key := order[i]
			assert.True(t, m.Stored, "%s in %v", key, order)
			assert.Equal(t, want[key], outcome{links: linksOf(m.Result), reasons: reasonsOf(m.Result), panic: m.Panic}, "%s in %v", key, order)
		}
		assert.NotContains(t, s.records, "t3", "the read whose own record panics is out of the store")
		assert.Contains(t, s.records, "t5")
		assert.Contains(t, s.records, "t4", "a read not matched at this pause stays")
	}
}

// When the panic takes two pending reads together, sw-c's row and sw-d's port,
// the keys that panicked are matched again in their order as if each were
// stored then: sw-c's read, matched before sw-d's is back, is read whole, and
// sw-d's then panics and is left out. A key that only read the matcher a
// panic left half way, or that a pass after it reads from the first pass's
// caches, would be matched against what the store no longer holds.
func TestMatchEachMatchesPanickedKeysAgainInTheirOrder(t *testing.T) {
	parentOrPanic := func(name string) string {
		if name == "Ethernet9.9" {
			panic("parent of " + name)
		}
		return ""
	}
	world := func(withD bool) *Store {
		s := NewStore(parentOrPanic, Options{})
		s.Hold("t1", recordA(nil, hearsB))
		s.Hold("t2", recordB(nil, hearsA))
		s.Hold("t3", testRecord("dev-c", "sw-c", "Ethernet3", "00005e005333", nil, [2]string{"sw-d", "Ethernet9.9"}))
		if withD {
			s.Hold("t4", testRecord("dev-d", "sw-d", "Ethernet9", "00005e005349", nil))
		}
		return s
	}
	cOnly := world(false).Match("t3")
	for _, order := range [][]string{{"t3", "t4", "t1", "t2"}, {"t3", "t1", "t4", "t2"}, {"t1", "t3", "t2", "t4"}} {
		s := world(true)
		got := map[string]Matched{}
		for i, m := range s.MatchEach(order, nil) {
			got[order[i]] = m
		}
		assert.Nil(t, got["t3"].Panic, "%v", order)
		assert.Equal(t, linksOf(cOnly), linksOf(got["t3"].Result), "%v", order)
		assert.Equal(t, reasonsOf(cOnly), reasonsOf(got["t3"].Result), "%v", order)
		assert.NotNil(t, got["t4"].Panic, "%v", order)
		assert.Equal(t, []ends{abBothEnds}, linksOf(got["t1"].Result), "%v", order)
		assert.Equal(t, []ends{abBothEnds}, linksOf(got["t2"].Result), "%v", order)
		assert.Contains(t, s.records, "t3", "%v", order)
		assert.NotContains(t, s.records, "t4", "%v", order)
	}
}

// starStore holds a hub that hears n leaves, each on a port of its own, and the
// n leaves, each hearing the hub; it returns the store and every key.
func starStore(n int) (*Store, []string) {
	s := NewStore(noParent, Options{})
	hub := Record{Names: []string{"sw-hub"}, ChassisID: chassisOf("sw-hub"), LLDPRead: true}
	keys := []string{"hub"}
	for i := range n {
		leaf, p, key := fmt.Sprintf("sw-l%04d", i), fmt.Sprintf("Ethernet%d", i+1), fmt.Sprintf("l%04d", i)
		hub.Interfaces = append(hub.Interfaces, Interface{Device: "dev-hub", Name: p, Type: "1000base-t"})
		hub.Neighbors = append(hub.Neighbors, Neighbor{
			LocalPort: p, ChassisID: chassisOf(leaf), SystemName: leaf,
			PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: "Ethernet1"},
		})
		s.Hold(key, Record{
			Names: []string{leaf}, ChassisID: chassisOf(leaf), LLDPRead: true,
			Interfaces: []Interface{{Device: "dev-" + leaf, Name: "Ethernet1", Type: "1000base-t"}},
			Neighbors: []Neighbor{{
				LocalPort: "Ethernet1", ChassisID: chassisOf("sw-hub"), SystemName: "sw-hub",
				PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: p},
			}},
		})
		keys = append(keys, key)
	}
	s.Hold("hub", hub)
	return s, keys
}

// A pause matches its reads as one moment of the store, so a device heard by
// many reads is read once for all of them: the pause's work grows with the
// reads, not with their square.
func TestMatchEachWorkGrowsWithTheReads(t *testing.T) {
	examined := func(n int) int {
		s, keys := starStore(n)
		s.examined = 0
		links := 0
		for _, m := range s.MatchEach(keys, nil) {
			require.Nil(t, m.Panic)
			links += len(m.Links)
		}
		require.Equal(t, 2*n, links, "each link goes out with the read of each end")
		return s.examined
	}
	few, many := examined(64), examined(256)
	assert.Less(t, many, 6*few, "a pause over 64 hearers read %d records, over 256 %d", few, many)
}

// caseVariant gives the i-th text that differs from text only in the case of
// its first letters, so that every one of them names the same interfaces.
func caseVariant(text string, i int) string {
	b := []byte(text)
	for j := 0; i > 0 && j < len(b); j++ {
		if c := b[j] | 0x20; c >= 'a' && c <= 'z' {
			if i&1 == 1 {
				b[j] ^= 0x20
			}
			i >>= 1
		}
	}
	return string(b)
}

// heapInUse returns the bytes of the heap in use once the garbage is collected,
// which takes a second collection for what a sync.Pool held.
func heapInUse() uint64 {
	var ms runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// heapKept reports how much more heap is in use after f than before it.
func heapKept(f func()) uint64 {
	before := heapInUse()
	f()
	after := heapInUse()
	return after - min(after, before)
}

// Texts that name many different sets of ports, each of them large, keep finds
// that grow with the far device, not with the texts times their sets: half of
// its ports give one generic name, and each port of the other half a longer
// letter run of it. Each text is between the two, so it names the first half and
// one more port. On a device four times the size, the most the finds keep at
// once grows about four times; keeping every find would make it sixteen.
func TestDescriptionsNamingManyPortSetsKeepFindsBoundedByTheRecord(t *testing.T) {
	const generic = "Ethernet Interface"
	longer := func(i int, more string) string {
		return "Ethernet" + string([]byte{byte('a' + i/676%26), byte('a' + i/26%26), byte('a' + i%26)}) + more + " Interface"
	}
	mostKept := func(ports int) uint64 {
		rec := &Record{Names: []string{"sw-b"}, ChassisID: chassisOf("sw-b"), LLDPRead: true}
		for i := range ports {
			alt := generic
			if i >= ports/2 {
				alt = longer(i, "x")
			}
			rec.Interfaces = append(rec.Interfaces, Interface{Device: "dev-b", Name: fmt.Sprintf("Ethernet%d", i+1), AltNames: []string{alt}, Type: "1000base-t"})
		}
		m := newMatcher(NewStore(noParent, Options{}))
		require.False(t, m.namesOther(rec, generic, 0))
		before := heapInUse()
		var most uint64
		for i := ports / 2; i < ports; i++ {
			for _, named := range []int{0, i} {
				require.False(t, m.namesOther(rec, longer(i, ""), named), "%q names port %d among the others", longer(i, ""), named)
			}
			now := heapInUse()
			most = max(most, now-min(now, before))
		}
		runtime.KeepAlive(m)
		return most
	}
	small, large := mostKept(128), mostKept(512)
	assert.Less(t, large, 8*small, "the finds of 512 ports kept at most %d bytes at once, those of 128 ports %d", large, small)
}

// A matcher that has read other descriptions answers as a fresh one: finds
// shared among texts are shared only by texts that name the same ports.
func TestSharedDescriptionFindsAnswerAsFreshOnes(t *testing.T) {
	rec := &Record{Names: []string{"sw-b"}, ChassisID: chassisOf("sw-b"), LLDPRead: true}
	alts := map[int][]string{2: {"Uplink", "Trunk"}, 3: {"Uplink"}, 4: {"Trunk"}}
	for i := 1; i <= 5; i++ {
		rec.Interfaces = append(rec.Interfaces, Interface{Device: "dev-b", Name: fmt.Sprintf("Ethernet%d", i), AltNames: alts[i], Type: "1000base-t"})
	}
	texts := []string{"Uplink", "Trunk", "Ethernet1", "Ethernet2", "Ethernet3", "Ethernet4", "Ethernet5", "Other"}
	fresh := func(text string, found int) bool {
		return newMatcher(NewStore(noParent, Options{})).namesOther(rec, text, found)
	}
	for _, before := range texts {
		for _, text := range texts {
			for found := range rec.Interfaces {
				m := newMatcher(NewStore(noParent, Options{}))
				m.namesOther(rec, before, found)
				assert.Equal(t, fresh(text, found), m.namesOther(rec, text, found), "%q about %s after %q", text, rec.Interfaces[found].Name, before)
			}
		}
	}
}

// The same over sets of ports that differ a little, on a record whose indexes
// take more than one digit: a find is shared only by texts that name exactly
// the same ports. Besides near sets drawn at random, sets that a find keyed by
// less than every interface named would take for one: indexes 256 apart,
// 65,536 apart, and on both sides of 64, four indexes against four whose sums,
// sums of squares and sums of cubes are the same, and a text that names
// nothing against one that names only a unit of a port the record does not
// send.
func TestSharedDescriptionFindsAnswerAsFreshOnesOverNearSets(t *testing.T) {
	const ports = 40
	rng := rand.New(rand.NewPCG(32, 245))
	for range 400 {
		a, b := nearSets(rng, ports)
		assertSharedFindsAnswerAsFresh(t, namingSets(ports, a, b, nil), a, b)
	}
	for _, sets := range []struct {
		ports int
		a, b  []int
		units []int // units of a port the record does not send
	}{
		{ports: 300, a: []int{5, 6}, b: []int{261, 262}},
		{ports: 65600, a: []int{5, 6}, b: []int{65541, 65542}},
		{ports: 70, a: []int{63, 64}, b: []int{63, 65}},
		{ports: 12, a: []int{0, 4, 7, 11}, b: []int{1, 2, 9, 10}},
		{ports: 12, b: []int{11}, units: []int{11}},
	} {
		assertSharedFindsAnswerAsFresh(t, namingSets(sets.ports, sets.a, sets.b, sets.units), sets.a, sets.b)
	}
}

// namingSets is a record of sw-b with ports interfaces, of which "Uplink" names
// those at the indexes in a and "Trunk" those in b. The interfaces at the
// indexes in units are units of a port the record does not send.
func namingSets(ports int, a, b, units []int) *Record {
	rec := &Record{Names: []string{"sw-b"}, ChassisID: chassisOf("sw-b"), LLDPRead: true}
	for i := range ports {
		var alts []string
		if slices.Contains(a, i) {
			alts = append(alts, "Uplink")
		}
		if slices.Contains(b, i) {
			alts = append(alts, "Trunk")
		}
		f := Interface{Device: "dev-b", Name: fmt.Sprintf("Ethernet%d", i+1), AltNames: alts, Type: "1000base-t"}
		if slices.Contains(units, i) {
			f.Name, f.Parent, f.Type = fmt.Sprintf("Ethernet%d.100", ports+1), fmt.Sprintf("Ethernet%d", ports+1), "virtual"
		}
		rec.Interfaces = append(rec.Interfaces, f)
	}
	return rec
}

// assertSharedFindsAnswerAsFresh checks, each way round, that a matcher which
// has read one of "Uplink" and "Trunk" says of the other what a fresh one does,
// about every interface of rec.
func assertSharedFindsAnswerAsFresh(t *testing.T, rec *Record, a, b []int) {
	t.Helper()
	for _, texts := range [][2]string{{"Uplink", "Trunk"}, {"Trunk", "Uplink"}} {
		m, fresh := newMatcher(NewStore(noParent, Options{})), newMatcher(NewStore(noParent, Options{}))
		m.namesOther(rec, texts[0], 0)
		for found := range rec.Interfaces {
			require.Equal(t, fresh.namesOther(rec, texts[1], found), m.namesOther(rec, texts[1], found),
				"%q about %s after %q; Uplink names %v, Trunk %v", texts[1], rec.Interfaces[found].Name, texts[0], a, b)
		}
	}
}

// nearSets returns two different sets of indexes below n that differ a little:
// by one index more, one moved, two moved apart by one step, or three swapped
// for three with the same sum and sum of squares.
func nearSets(rng *rand.Rand, n int) (a, b []int) {
	for {
		a = rng.Perm(n)[:1+rng.IntN(14)]
		b = slices.Clone(a)
		switch rng.IntN(4) {
		case 0:
			b = append(b, rng.IntN(n))
		case 1:
			b[rng.IntN(len(b))] = rng.IntN(n)
		case 2:
			if i, j := rng.IntN(len(b)), rng.IntN(len(b)); i != j && b[i]+1 < n && b[j] > 0 {
				b[i]++
				b[j]--
			}
		case 3: // x, x+4 and x+5 against x+1, x+2 and x+6
			x := rng.IntN(n - 6)
			a = slices.DeleteFunc(a, func(i int) bool { return i >= x && i <= x+6 })
			b = append(slices.Clone(a), x+1, x+2, x+6)
			a = append(a, x, x+4, x+5)
		}
		slices.Sort(a)
		slices.Sort(b)
		b = slices.Compact(b)
		if !slices.Equal(a, b) {
			return a, b
		}
	}
}

// The descriptions a matcher has read keep memory with the ports they name,
// not with the texts: texts that differ only in case name the same ports, and
// share one find.
func TestDescriptionsNamingTheSamePortsShareOneFind(t *testing.T) {
	const ports, texts = 500, 512
	const generic = "Ethernet Interface"
	rec := &Record{Names: []string{"sw-b"}, ChassisID: chassisOf("sw-b"), LLDPRead: true}
	for i := 1; i <= ports; i++ {
		rec.Interfaces = append(rec.Interfaces, Interface{Device: "dev-b", Name: fmt.Sprintf("Ethernet%d", i), AltNames: []string{generic}, Type: "1000base-t"})
	}
	variants := make([]string, texts)
	for i := range variants {
		variants[i] = caseVariant(generic, i)
	}
	m := newMatcher(NewStore(noParent, Options{}))
	first := heapKept(func() { require.False(t, m.namesOther(rec, variants[0], 0)) })
	rest := heapKept(func() {
		for _, text := range variants[1:] {
			require.False(t, m.namesOther(rec, text, 0), "%q names port 0 among the others", text)
		}
	})
	runtime.KeepAlive(m)
	assert.Less(t, rest, first, "%d more texts naming the same %d ports kept %d bytes; the first, with the record's index, kept %d", texts-1, ports, rest, first)
}
