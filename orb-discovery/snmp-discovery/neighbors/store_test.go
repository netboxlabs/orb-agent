package neighbors

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func noParent(string) string { return "" }

// testRecord is a read of a device with one port that hears each of hears,
// a system name and a port, on that port.
func testRecord(device, name, port, mac string, payload any, hears ...[2]string) Record {
	rec := Record{
		Names:      []string{name},
		LLDPRead:   true,
		Interfaces: []Interface{{Device: device, Name: port, Type: "1000base-t", MAC: mac, Payload: payload}},
	}
	for _, h := range hears {
		rec.Neighbors = append(rec.Neighbors, Neighbor{LocalPort: port, SystemName: h[0], PortID: &ID{Value: h[1]}})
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
	require.Equal(t, []ends{abOneEnd}, linksOf(s.Put("t2", recordB(nil))))

	s.Put("t1", recordA(nil))
	assert.Empty(t, s.Match("t2").Links)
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

// Two records of one device that hear a neighbor without a chassis ID
// differently hear two neighbors.
func TestCopiesJoinOnlyEqualRowsWithoutChassisID(t *testing.T) {
	otherPort := recordA(nil, [2]string{"sw-b", "Ethernet8"})
	otherDesc := recordA(nil, hearsB)
	otherDesc.Neighbors[0].PortDesc = "to sw-a"
	for name, copyOfA := range map[string]Record{"port id": otherPort, "description": otherDesc} {
		t.Run(name, func(t *testing.T) {
			s := NewStore(noParent, Options{})
			s.Put("t2", recordB(nil))
			s.Put("t1", recordA(nil, hearsB))

			res := s.Put("t4", copyOfA)
			assert.Empty(t, res.Links)
			assert.Equal(t, []string{"Ethernet1 " + ReasonSeveralNeighbors}, reasonsOf(res))
		})
	}
}

// A cable moved between two reads leaves an old row on one side and a fresh
// one on the other. The two disagree on where the near port is plugged, so
// no cable goes out until the other side is read again.
func TestAMovedCableWaitsForBothReads(t *testing.T) {
	macA, macB := &ID{Subtype: ChassisSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x01"}, &ID{Subtype: ChassisSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x02"}
	portID := func(name string) *ID { return &ID{Subtype: PortSubtypeInterfaceName, Value: name} }
	read := func(device, name string, chassis *ID, macs []string, hears map[string]Neighbor) Record {
		rec := Record{Names: []string{name}, ChassisID: chassis, LLDPRead: true}
		for i, mac := range macs {
			port := fmt.Sprintf("Ethernet%d", i+1)
			rec.Interfaces = append(rec.Interfaces, Interface{Device: device, Name: port, Type: "1000base-t", MAC: mac, PortID: portID(port)})
			if row, ok := hears[port]; ok {
				row.LocalPort, row.LocalDevice = port, device
				rec.Neighbors = append(rec.Neighbors, row)
			}
		}
		return rec
	}
	readA := func(hears map[string]Neighbor) Record {
		return read("dev-a", "sw-a", macA, []string{"00005e005311", "00005e005312"}, hears)
	}
	readB := func(hears map[string]Neighbor) Record {
		return read("dev-b", "sw-b", macB, []string{"00005e005321", "00005e005322"}, hears)
	}
	s := NewStore(noParent, Options{})

	// B is read while its Ethernet1 is plugged into A's Ethernet1.
	res := s.Put("t2", readB(map[string]Neighbor{"Ethernet1": {ChassisID: macA, SystemName: "sw-a", PortID: portID("Ethernet1")}}))
	assert.Empty(t, res.Links)

	// The cable moves to A's Ethernet2, then A is read.
	res = s.Put("t1", readA(map[string]Neighbor{"Ethernet2": {ChassisID: macB, SystemName: "sw-b", PortID: portID("Ethernet1")}}))
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet2 " + ReasonContradicted}, reasonsOf(res))
	res = s.Match("t2")
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonContradicted}, reasonsOf(res))

	// B is read again and now hears A's Ethernet2.
	res = s.Put("t2", readB(map[string]Neighbor{"Ethernet1": {ChassisID: macA, SystemName: "sw-a", PortID: portID("Ethernet2")}}))
	moved := []ends{{A: [2]string{"dev-a", "Ethernet2"}, B: [2]string{"dev-b", "Ethernet1"}, Confirmed: ConfirmedBothEnds}}
	assert.Equal(t, moved, linksOf(res))
	assert.Equal(t, moved, linksOf(s.Match("t1")))
	assert.Empty(t, res.NoCable)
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

// A neighbor list files each row where the scans it replaced did: under the
// first neighbor whose first row has the row's chassis ID by SameID, or for a
// row without one, the first started by an equal row that has no row of the
// same record. The rows give one MAC in every form, IDs that are no MAC, IDs
// that are None, and equal rows without a chassis ID, in many orders.
func TestNeighborListFilesRowsAsAScanWould(t *testing.T) {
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
	scan := func(ns []*neighbor, key string, row Neighbor) *neighbor {
		for _, n := range ns {
			switch {
			case row.ChassisID != nil:
				if n.heard.ChassisID != nil && SameID(*n.heard.ChassisID, *row.ChassisID, ChassisSubtypeMAC) {
					return n
				}
			case n.heard.ChassisID == nil && n.first.SystemName == row.SystemName && n.first.PortDesc == row.PortDesc &&
				samePortID(n.first.PortID, row.PortID) &&
				!slices.ContainsFunc(n.rows, func(r rowRef) bool { return r.key == key }):
				return n
			}
		}
		return nil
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

	rng := rand.New(rand.NewPCG(1, 2))
	for round := range 50 {
		order := slices.Clone(rows)
		if round > 0 {
			rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		}
		back := slices.Clone(order)
		slices.Reverse(back)

		// Each record files its rows in turn, as neighborsOf files them.
		var scanned []*neighbor
		var l neighborList
		for r, read := range [][]Neighbor{order, back, order[:len(order)/2]} {
			key := fmt.Sprintf("t%d", r)
			for i, row := range read {
				ref := rowRef{key: key, i: i}
				want := scan(scanned, key, row)
				got := l.joinable(key, row)
				require.Equal(t, slices.Index(scanned, want), slices.Index(l.ns, got), "round %d, %s row %d: %+v", round, key, i, row)
				if want == nil {
					want, got = newNeighbor(row), newNeighbor(row)
					scanned = append(scanned, want)
					l.start(got, key)
				}
				scanAdd(want, ref, row)
				got.add(ref, row)
			}
		}
		require.Len(t, l.ns, len(scanned))
		for i := range scanned {
			require.Equal(t, scanned[i].heard, l.ns[i].heard, "round %d, neighbor %d", round, i)
			require.Equal(t, scanned[i].rows, l.ns[i].rows, "round %d, neighbor %d", round, i)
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
	}
	// Linear work gives a ratio near 1, a scan put back 16 or more.
	const few, puts, bound = MaxRemoteRows / 64, 64, 5.0
	for _, sh := range shapes {
		t.Run(sh.name, func(t *testing.T) {
			sh.check(t, sh.put(few)(), few)

			var small, large time.Duration
			ratio := bound
			// A loaded host can skew one measure, while a scan is over the bound every time.
			for try := 0; try < 3 && ratio >= bound; try++ {
				small, large = timedPuts(sh.put, few, puts), timedPuts(sh.put, MaxRemoteRows, 1)
				for range 2 {
					small = min(small, timedPuts(sh.put, few, puts))
					large = min(large, timedPuts(sh.put, MaxRemoteRows, 1))
				}
				ratio = float64(large) / float64(small)
			}
			assert.Less(t, ratio, bound, "one Put of %d rows took %v, %d Puts of %d rows took %v", MaxRemoteRows, large, puts, few, small)
		})
	}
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
			for i := range 200 {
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
