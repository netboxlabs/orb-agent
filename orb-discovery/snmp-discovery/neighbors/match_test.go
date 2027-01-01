package neighbors

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A match files the interfaces and rows of each record it reads, and merges
// what a set of records says once it has asked the set enough. These tests
// check that each lookup finds what reading every interface, row or record
// would.

// dotParent is the part of a name before its last dot.
func dotParent(name string) string {
	if i := strings.LastIndex(name, "."); i > 0 {
		return name[:i]
	}
	return ""
}

func oneOf[T any](rng *rand.Rand, xs ...T) T { return xs[rng.IntN(len(xs))] }

// Port names, MACs and port IDs in the forms the lookups must tell apart: case,
// space around, leading letters cut short, lanes, units, letters other than
// ASCII, none.
var (
	lookupNames = []string{
		"Ethernet1", "ethernet1", " Ethernet1 ", "Eth1", "Et1", "E1", "Ethernet2", "Ethernet1.100",
		"GigabitEthernet1/0/1", "Gi1/0/1", "gi1/0/1", "1/1/49", "1/1/49:1", "1/1/49:2", "mgmt", "MGMT", "mg",
		"Port-channel1", "Po1", "vlan1", "Vlan1", "\tvlan1", "", " ", "Éth1", "ÉTH1", "bridge1", "bridge1/Ethernet1",
	}
	lookupMACs = []string{"", "00005e005301", "00005e005302", zeroMACText}
	lookupIDs  = []string{
		"Ethernet1", "eth1", "Gi1/0/1", "1/1/49", "00:00:5e:00:53:01", "00005e005302", "\x00\x00\x5e\x00\x53\x01",
		"\x00\x00\x5e\x00\x53\x02", zeroMACText, "\x00\x00\x00\x00\x00\x00", "", "uplink",
		"bridge1/Ethernet1", "Bridge1/eth1", "Po1/1/1/49", "bridge1/Po1/Ethernet1", "bridge1/Po1/bridge1/Ethernet1", "Ethernet1/Po1", "bridge1/",
		"Ethernet1.100", "bridge1/Ethernet1.100", "bridge1/Po1/Eth1.200", "Po1/1/1/49:1", "bridge1/Po1.100",
		"Ethernet1.100/Ethernet2", "bridge1/Ethernet1.100/Ethernet2",
	}
)

func randomPortID(rng *rand.Rand) ID {
	return ID{
		Subtype: oneOf(rng, 0, PortSubtypeInterfaceAlias, PortSubtypePortComponent, PortSubtypeMAC, PortSubtypeInterfaceName, PortSubtypeLocal),
		Value:   oneOf(rng, lookupIDs...),
	}
}

// lookupRecord is a read of two devices with up to eight interfaces, each
// with a name, aliases, a parent, a MAC and a port ID drawn from those forms.
func lookupRecord(rng *rand.Rand) *Record {
	rec := &Record{}
	for i := range 1 + rng.IntN(8) {
		f := Interface{
			Device: oneOf(rng, "dev-a", "dev-b"), Name: oneOf(rng, lookupNames...),
			Type: oneOf(rng, "1000base-t", "1000base-t", "virtual", "lag", "bridge"), MAC: oneOf(rng, lookupMACs...), Payload: i,
		}
		for range rng.IntN(3) {
			f.AltNames = append(f.AltNames, oneOf(rng, lookupNames...))
		}
		if rng.IntN(3) > 0 {
			f.IfName = oneOf(rng, append([]string{f.Name}, f.AltNames...)...)
		}
		if rng.IntN(3) == 0 {
			f.Parent = oneOf(rng, lookupNames...)
		}
		if rng.IntN(2) == 0 {
			id := randomPortID(rng)
			f.PortID = &id
		}
		rec.Interfaces = append(rec.Interfaces, f)
	}
	return rec
}

// The lookups as the matcher made them before it filed interfaces: reading
// every interface of the record.

func scanWhere(rec *Record, keep func(Interface) bool) []int {
	var found []int
	for i, f := range rec.Interfaces {
		if keep(f) {
			found = append(found, i)
		}
	}
	return found
}

func scanToPort(rec *Record, i int) hit {
	f := rec.Interfaces[i]
	if CanCable(f.Type) {
		return hit{idx: i}
	}
	if f.Parent == "" || isLane(f.Name, f.Parent) {
		return noHit
	}
	parents := scanWhere(rec, func(g Interface) bool { return g.Device == f.Device && g.Name == f.Parent })
	if len(parents) != 1 || !CanCable(rec.Interfaces[parents[0]].Type) {
		return noHit
	}
	if a, b := macOf(f), macOf(rec.Interfaces[parents[0]]); a != "" && b != "" && a != b {
		return noHit
	}
	return hit{idx: parents[0], viaParent: true}
}

func scanNameGroup(rec *Record, text string, ports bool, on map[string]bool) []int {
	is := func(name string) bool { return equalFoldASCII(strings.TrimSpace(name), text) }
	fits := func(name string) bool { return PortNamesMatch(name, text) }
	some := func(f Interface, test func(string) bool) bool {
		return test(f.Name) || slices.ContainsFunc(f.AltNames, test)
	}
	all := func(f Interface) bool {
		return !some(f, func(n string) bool { return strings.TrimSpace(n) != "" && !fits(n) })
	}
	// Ports with that ifName are found together, unless they are all one interface in NetBox.
	named := scanWhere(rec, func(f Interface) bool {
		return ports && CanCable(f.Type) && (on == nil || on[f.Device]) && is(f.IfName)
	})
	one := true
	for _, i := range named {
		f, first := rec.Interfaces[i], rec.Interfaces[named[0]]
		one = one && !f.Unsent && f.Device == first.Device && f.Name == first.Name
	}
	if !one {
		return named
	}
	tests := [...]func(Interface) bool{
		func(f Interface) bool { return is(f.IfName) && all(f) },
		func(f Interface) bool { return is(f.IfName) },
		func(f Interface) bool { return some(f, is) && all(f) },
		func(f Interface) bool { return some(f, is) },
		func(f Interface) bool { return some(f, fits) && all(f) },
		func(f Interface) bool { return some(f, fits) },
	}
	for _, test := range tests {
		if found := scanWhere(rec, func(f Interface) bool {
			return CanCable(f.Type) == ports && (on == nil || on[f.Device]) && test(f)
		}); len(found) > 0 {
			return found
		}
	}
	return nil
}

func scanNameGroups(rec *Record, text string, on map[string]bool) []int {
	for _, ports := range [...]bool{true, false} {
		if found := scanNameGroup(rec, text, ports, on); len(found) > 0 {
			return found
		}
	}
	return nil
}

func scanNameLookup(rec *Record, text string, on map[string]bool) ([]int, bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, false
	}
	if found := scanNameGroups(rec, text, on); len(found) > 0 {
		return found, false
	}
	if parent := dotParent(text); parent != "" && !isLane(text, parent) {
		return scanNameGroups(rec, strings.TrimSpace(parent), on), true
	}
	return nil, false
}

// scanPathLookup reads the whole text as a name, then what follows its first
// name, then what follows two: the first that names an interface or, when none
// does, the last whose parent does.
func scanPathLookup(rec *Record, text string) (found []int, viaParent bool) {
	for names := range 3 {
		parts := strings.SplitN(text, "/", names+1)
		if len(parts) <= names {
			break
		}
		var on map[string]bool
		if names > 0 {
			on = map[string]bool{"dev-a": true, "dev-b": true}
		}
		for _, name := range parts[:names] {
			for device := range on {
				on[device] = on[device] && len(scanWhere(rec, func(f Interface) bool {
					return f.Device == device && (f.Type == "bridge" || f.Type == "lag") && equalFoldASCII(strings.TrimSpace(f.Name), strings.TrimSpace(name))
				})) > 0
			}
		}
		at, up := scanNameLookup(rec, parts[names], on)
		if len(at) > 0 && !up {
			return at, false
		}
		if len(at) > 0 {
			found, viaParent = at, true
		}
	}
	return found, viaParent
}

func scanPortLookup(rec *Record, pid ID) ([]int, hit) {
	if found := scanWhere(rec, func(f Interface) bool {
		return f.PortID != nil && SameID(*f.PortID, pid, PortSubtypeMAC)
	}); len(found) > 0 {
		return found, hit{ownID: true}
	}
	if mac, isMAC := pid.MAC(PortSubtypeMAC); isMAC {
		if found := scanWhere(rec, func(f Interface) bool { return CanCable(f.Type) && macOf(f) == mac }); len(found) > 0 {
			return found, hit{byMAC: true}
		}
	}
	switch pid.Subtype {
	case 0, PortSubtypeInterfaceName, PortSubtypeLocal:
		found, viaParent := scanPathLookup(rec, pid.Value)
		if viaParent {
			found = slices.DeleteFunc(found, func(i int) bool { return !CanCable(rec.Interfaces[i].Type) })
		}
		return found, hit{viaParent: viaParent}
	}
	return nil, hit{}
}

// indexes is found with no index as nil, so that lookups that find nothing
// compare equal however they say it.
func indexes(found []int) []int {
	if len(found) == 0 {
		return nil
	}
	return found
}

func TestEntriesThatAreOneInterfaceInNetBox(t *testing.T) {
	port := &Interface{Device: "sw", Name: "et0/0", IfName: "et0/0", MAC: "020000000001"}
	assert.True(t, areOne(port, &Interface{Device: "sw", Name: "et0/0", AltNames: []string{"Switch port: 1"}}))
	for state, other := range map[string]*Interface{
		"no entry":       nil,
		"not sent":       {Device: "sw", Name: "et0/0", Unsent: true},
		"another name":   {Device: "sw", Name: "et0/1"},
		"another device": {Device: "sw-2", Name: "et0/0"},
	} {
		assert.False(t, areOne(port, other), state)
		assert.False(t, areOne(other, port), state)
	}
}

func TestInterfaceLookupsFindWhatAScanWould(t *testing.T) {
	var named, viaParent, ownID, byMAC, byPath, byPathParent, pastParent, ambiguous, payloads int
	for seed := range uint64(4000) {
		rng := rand.New(rand.NewPCG(seed, 11))
		rec := lookupRecord(rng)
		m := newMatcher(NewStore(dotParent, Options{}))
		for _, text := range lookupNames {
			found, via := m.nameLookup(rec, text)
			want, wantVia := scanNameLookup(rec, text, nil)
			require.Equal(t, indexes(want), indexes(found), "seed %d, name %q", seed, text)
			require.Equal(t, wantVia, via, "seed %d, name %q", seed, text)
			named += len(found)
			if via && len(found) > 0 {
				viaParent++
			}
			if text = strings.TrimSpace(text); text != "" {
				for _, ports := range []bool{true, false} {
					require.Equal(t, indexes(scanNameGroup(rec, text, ports, nil)), indexes(m.nameGroup(rec, text, ports, nil)),
						"seed %d, name %q, ports %v", seed, text, ports)
				}
			}
		}
		for range 24 {
			pid := randomPortID(rng)
			found, how := m.portLookup(rec, pid)
			want, wantHow := scanPortLookup(rec, pid)
			require.Equal(t, indexes(want), indexes(found), "seed %d, port ID %+q", seed, pid)
			require.Equal(t, wantHow, how, "seed %d, port ID %+q", seed, pid)
			if len(found) > 0 && how.ownID {
				ownID++
			}
			if len(found) > 0 && how.byMAC {
				byMAC++
			}
			if whole, via := m.nameLookup(rec, pid.Value); !how.ownID && !how.byMAC && len(found) > 0 {
				switch {
				case len(whole) == 0 && !how.viaParent:
					byPath++
				case len(whole) == 0:
					byPathParent++
				case via && !how.viaParent:
					pastParent++
				}
			}
			if len(found) > 1 {
				ambiguous++
			}
		}
		for i := range rec.Interfaces {
			require.Equal(t, scanToPort(rec, i), m.toPort(rec, i), "seed %d, interface %d", seed, i)
		}
		for _, device := range []string{"dev-a", "dev-b", "dev-c"} {
			for _, name := range lookupNames {
				p := port{device, name}
				at := scanWhere(rec, func(f Interface) bool { return f.Device == device && f.Name == name })
				require.Equal(t, indexes(at), indexes(m.interfacesAt(rec, p)), "seed %d, %s %q", seed, device, name)
				want, wantOK := any(nil), false
				if i := slices.IndexFunc(at, func(i int) bool { return CanCable(rec.Interfaces[i].Type) }); i >= 0 {
					want, wantOK = rec.Interfaces[at[i]].Payload, true
				}
				payload, ok := m.portPayload(rec, p)
				require.Equal(t, wantOK, ok, "seed %d, %s %q", seed, device, name)
				require.Equal(t, want, payload, "seed %d, %s %q", seed, device, name)
				if ok {
					payloads++
				}
			}
		}
	}
	// The records reach every way a lookup finds an interface.
	assert.Positive(t, named)
	assert.Positive(t, viaParent)
	assert.Positive(t, ownID)
	assert.Positive(t, byMAC)
	assert.Positive(t, byPath)
	assert.Positive(t, byPathParent)
	assert.Positive(t, pastParent)
	assert.Positive(t, ambiguous)
	assert.Positive(t, payloads)
}

// The names of a bridge and a bond before a port's change nothing about the ports
// that a name holds a link back from.
func TestAPathHoldsBackWhatItsNameWould(t *testing.T) {
	router := func(device string, ports ...string) (out []Interface) {
		out = []Interface{{Device: device, Name: "bridge1", Type: "bridge"}, {Device: device, Name: "bridge1.10", Type: "bridge"}, {Device: device, Name: "bond1", Type: "lag"}}
		for _, name := range ports {
			f := Interface{Device: device, Name: name, Type: "1000base-t"}
			if strings.Contains(name, ".") {
				f.Type = "virtual"
			}
			out = append(out, f)
		}
		return out
	}
	held := 0
	for _, rec := range []*Record{
		{Interfaces: router("dev-a", "ether1", "ether2")},
		{Interfaces: router("dev-a", "ether1", "ether2", "ether2.100")},
		{Interfaces: slices.Concat(router("dev-a", "ether2.100"), router("dev-b", "ether1", "ether2"))},
	} {
		m := newMatcher(NewStore(dotParent, Options{}))
		for _, name := range []string{"ether2", "ether2.100", "ether2.100.7", "ether3", "ether3.100", "bond1", "bond1.100", "bridge1", ""} {
			want := m.holdPorts(rec, ID{Subtype: PortSubtypeInterfaceName, Value: name})
			held += len(want)
			for _, path := range []string{"bridge1/", "bridge1.10/", "bond1/", "bridge1/bond1/", "bridge1.10/bond1/"} {
				got := m.holdPorts(rec, ID{Subtype: PortSubtypeInterfaceName, Value: path + name})
				assert.Equal(t, indexes(want), indexes(got), "%q before %q, %d interfaces", path, name, len(rec.Interfaces))
			}
		}
	}
	assert.Equal(t, 7, held)

	// The bridge has no part in a port of another device.
	rec := &Record{Interfaces: slices.Concat(router("dev-a"), []Interface{{Device: "dev-b", Name: "ether2", Type: "1000base-t"}})}
	m := newMatcher(NewStore(dotParent, Options{}))
	assert.Empty(t, m.holdPorts(rec, ID{Subtype: PortSubtypeInterfaceName, Value: "bridge1/ether2.100.7"}))

	// A name with a slash, read as a path too, keeps the port that all of it names.
	rec = &Record{Interfaces: []Interface{{Device: "dev-a", Name: "1", Type: "lag"}, {Device: "dev-a", Name: "1/2", Type: "1000base-t"}}}
	m = newMatcher(NewStore(dotParent, Options{}))
	for _, name := range []string{"1/2", "1/2.100", "1/2.100.7"} {
		assert.Equal(t, []int{1}, m.holdPorts(rec, ID{Subtype: PortSubtypeInterfaceName, Value: name}), "%q", name)
	}

	// The way up from a unit two devices have leads to the port of one, though the
	// other alone has the unit between.
	rec = &Record{Interfaces: []Interface{
		{Device: "dev-a", Name: "ether2.100.7", Type: "virtual"},
		{Device: "dev-a", Name: "ether2.100", Type: "virtual"},
		{Device: "dev-b", Name: "ether2.100.7", Type: "virtual"},
		{Device: "dev-b", Name: "ether2", Type: "1000base-t"},
	}}
	m = newMatcher(NewStore(dotParent, Options{}))
	assert.Equal(t, []int{3}, m.holdPorts(rec, ID{Subtype: PortSubtypeInterfaceName, Value: "ether2.100.7"}))
}

// hearerStore is a store of a few records whose chassis IDs, names, interface
// MACs and rows, on a port or on none, give one device in many forms.
func hearerStore(rng *rand.Rand) *Store {
	ids := []*ID{
		nil,
		{Subtype: ChassisSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x01"},
		{Subtype: ChassisSubtypeMAC, Value: "00:00:5e:00:53:01"},
		{Value: "00-00-5E-00-53-01"},
		{Value: "\x00\x00\x5e\x00\x53\x01"},
		{Subtype: 7, Value: "00005e005301"},
		{Subtype: 7, Value: "chassis-1"},
		{Value: "chassis-1"},
		// Filed under the same value as others, and the same ID as none of them.
		{Subtype: 5, Value: "chassis-1"},
		{Subtype: 7, Value: "\x00\x00\x5e\x00\x53\x01"},
		{Subtype: ChassisSubtypeMAC, Value: "\x00\x00\x5e\x00\x53\x02"},
		{Subtype: ChassisSubtypeMAC, Value: "00:00:00:00:00:00"},
		{Value: ""},
	}
	names := []string{"sw-a", "SW-A", "sw-a.example.net", "sw-a.example", "core.sw-a", "sw-b", "sw-b.example.net", ""}
	row := func() Neighbor {
		return Neighbor{LocalPort: "Ethernet1", ChassisID: oneOf(rng, ids...), SystemName: oneOf(rng, names...)}
	}
	s := NewStore(noParent, Options{})
	for r := range 2 + rng.IntN(7) {
		rec := Record{ChassisID: oneOf(rng, ids...), LLDPRead: true}
		for range rng.IntN(3) {
			rec.Names = append(rec.Names, oneOf(rng, names...))
		}
		macs := []string{"", "00005e005301", "00005e005302", "00005e005303"}
		for p := range rng.IntN(4) {
			rec.Interfaces = append(rec.Interfaces, Interface{
				Device: fmt.Sprintf("dev-%d", r), Name: fmt.Sprintf("Ethernet%d", p+1), Type: "1000base-t",
				MAC: oneOf(rng, macs...), Unsent: rng.IntN(3) == 0,
			})
		}
		if rng.IntN(4) == 0 {
			rec.UnsentMACs = append(make([]string, 0, 8), oneOf(rng, macs[1:]...)) // with room, so that adding to it would change it
		}
		for range rng.IntN(5) {
			rec.Neighbors = append(rec.Neighbors, row())
		}
		for range rng.IntN(3) {
			rec.Unplaced = append(rec.Unplaced, row())
		}
		s.Hold(fmt.Sprintf("t%d", r), rec)
	}
	return s
}

// hearersByScan finds the hearers of a record by reading every row of every
// record in the store.
func hearersByScan(s *Store, key string) []string {
	rec := s.records[key]
	hears := func(n Neighbor) bool {
		if id := rec.ChassisID; id != nil && !id.None(ChassisSubtypeMAC) && n.ChassisID != nil && SameID(*n.ChassisID, *id, ChassisSubtypeMAC) {
			return true
		}
		if n.ChassisID != nil {
			if heard, ok := n.ChassisID.MAC(ChassisSubtypeMAC); ok && (slices.Contains(rec.UnsentMACs, heard) ||
				slices.ContainsFunc(rec.Interfaces, func(f Interface) bool { return macOf(f) == heard })) {
				return true
			}
		}
		return slices.ContainsFunc(rec.Names, func(name string) bool { return DeviceNamesMatch(n.SystemName, name) })
	}
	var keys []string
	for _, k := range slices.Sorted(maps.Keys(s.records)) {
		if r := s.records[k]; slices.ContainsFunc(r.Neighbors, hears) || slices.ContainsFunc(r.Unplaced, hears) {
			keys = append(keys, k)
		}
	}
	return keys
}

func TestHearersAreFoundAsAScanWould(t *testing.T) {
	hearers, filedOnly := 0, 0
	for seed := range uint64(3000) {
		s := hearerStore(rand.New(rand.NewPCG(seed, 13)))
		m := newMatcher(s)
		for _, key := range slices.Sorted(maps.Keys(s.records)) {
			want := hearersByScan(s, key)
			require.Equal(t, want, m.hearersOf(key), "seed %d, %s", seed, key)
			require.Equal(t, want, hearersByScan(s, key), "seed %d, %s: its record changed", seed, key)
			hearers += len(want)
			if id := s.records[key].ChassisID; id != nil && !id.None(ChassisSubtypeMAC) {
				filed := s.keysWhere(idLookups(heardIDIndex, heardMACIndex, *id), func(*Record) bool { return true })
				filedOnly += len(slices.DeleteFunc(filed, func(k string) bool { return slices.Contains(want, k) }))
			}
		}
	}
	assert.Positive(t, hearers)
	assert.Positive(t, filedOnly, "records filed under a chassis ID they heard none of the same")
}

// elsewhereByScan is putElsewhere as the matcher once worked it out: asking,
// record by record, every read of the same device as either port's records
// and each of their hearers.
func elsewhereByScan(m *matcher, near, far port) bool {
	nearKeys, farKeys := m.keysWithPort(near), m.keysWithPort(far)
	says := func(key string) bool {
		v := m.view(key)
		to := m.leadsTo(v)
		doubt, off := v.doubtTo, m.offTo(v)
		return slices.ContainsFunc(to[near], func(on port) bool { return on != far }) ||
			slices.ContainsFunc(doubt[near], func(on port) bool { return on != far }) ||
			off[near] && !slices.Contains(farKeys, key) ||
			slices.ContainsFunc(to[far], func(on port) bool { return on != near && len(m.neighborsOf(on)) > 1 }) ||
			slices.ContainsFunc(doubt[far], func(on port) bool { return on != near }) ||
			off[far] && !slices.Contains(nearKeys, key)
	}
	for _, keys := range [2][]string{m.family(nearKeys), m.family(farKeys)} {
		for _, key := range keys {
			if says(key) || slices.ContainsFunc(m.hearersOf(key), says) {
				return true
			}
		}
	}
	return false
}

func TestElsewhereIsFoundAsAScanWould(t *testing.T) {
	var elsewhere, not int
	for seed := range uint64(200) {
		s := randomStore(rand.New(rand.NewPCG(seed, 7)))
		m, ref := newMatcher(s), newMatcher(s)
		var ports []port
		for _, key := range slices.Sorted(maps.Keys(s.records)) {
			for _, f := range s.records[key].Interfaces {
				if p := (port{f.Device, f.Name}); CanCable(f.Type) && !slices.Contains(ports, p) {
					ports = append(ports, p)
				}
			}
		}
		for _, near := range ports {
			for _, far := range ports {
				if near == far {
					continue
				}
				want := elsewhereByScan(ref, near, far)
				require.Equal(t, want, m.putElsewhere(near, far), "seed %d, %v %v", seed, near, far)
				if want {
					elsewhere++
				} else {
					not++
				}
			}
		}
	}
	assert.Positive(t, elsewhere)
	assert.Positive(t, not)
}

// A record key may hold any byte. The records asked for one family are not
// those of another whose keys, written one after another, read the same: here
// the near device's two reads a and b, and the far device's one read whose key
// is a and b with a NUL between. The far device's hearers are asked, and the
// row on no port that names the far port holds the one-end link back.
func TestAskSetsOfFamiliesWhoseKeysReadAlikeStayApart(t *testing.T) {
	near := Record{
		Names: []string{"sw-x"}, ChassisID: chassisOf("sw-x"), LLDPRead: true,
		Interfaces: []Interface{{Device: "dev-x", Name: "Ethernet1", Type: "1000base-t"}},
		Neighbors: []Neighbor{{
			LocalPort: "Ethernet1", ChassisID: chassisOf("sw-y"), SystemName: "sw-y",
			PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: "Ethernet1"},
		}},
	}
	nearAgain := Record{
		Names: []string{"sw-x"}, ChassisID: chassisOf("sw-x"), LLDPRead: true,
		Interfaces: []Interface{{Device: "dev-x", Name: "Ethernet9", Type: "1000base-t"}},
	}
	far := Record{
		Names: []string{"sw-y"}, ChassisID: chassisOf("sw-y"), LLDPRead: true,
		Interfaces: []Interface{{Device: "dev-y", Name: "Ethernet1", Type: "1000base-t"}, {Device: "dev-y", Name: "Ethernet2", Type: "1000base-t"}},
	}
	third := Record{
		Names: []string{"sw-z"}, ChassisID: chassisOf("sw-z"), LLDPRead: true,
		Interfaces: []Interface{{Device: "dev-z", Name: "Ethernet1", Type: "1000base-t"}},
		Unplaced: []Neighbor{{
			ChassisID: chassisOf("sw-y"), SystemName: "sw-y",
			PortID: &ID{Subtype: PortSubtypeInterfaceName, Value: "Ethernet1"},
		}},
	}
	for _, farKey := range []string{"a\x00b", "ab"} {
		s := NewStore(noParent, Options{})
		s.Put(farKey, far)
		s.Put("b", nearAgain)
		s.Put("c", third)
		res := s.Put("a", near)
		assert.Empty(t, res.Links, "far key %q", farKey)
		assert.Equal(t, []string{"Ethernet1 " + ReasonContradicted}, reasonsOf(res), "far key %q", farKey)
	}
}

// asking yields, at each port, what its records say there, record by record,
// whether or not it has merged them. A set asked once reads each record once;
// a set asked about every port again and again reads about twice what its
// records say in all, not that times the number of asks.
func TestAskingReadsAboutWhatItsRecordsSay(t *testing.T) {
	const records, ports = 50, 40
	said := map[string]map[port][]int{}
	var keys []string
	for r := range records {
		key := fmt.Sprintf("r%02d", r)
		keys = append(keys, key)
		said[key] = map[port][]int{}
		for p := range ports {
			if (r+p)%3 != 0 {
				said[key][port{"dev-a", fmt.Sprintf("Ethernet%d", p)}] = []int{r*ports + p, -(r*ports + p)}
			}
		}
	}
	want := func(p int) []int {
		var ts []int
		for r := range records {
			if (r+p)%3 != 0 {
				ts = append(ts, r*ports+p, -(r*ports + p))
			}
		}
		return ts
	}
	reads := 0
	says := func(key string) map[port][]int {
		reads++
		return said[key]
	}

	once := &asking[int]{keys: keys}
	assert.Equal(t, want(1), slices.Collect(once.at(port{"dev-a", "Ethernet1"}, says)))
	assert.Equal(t, records, reads, "a set asked once reads each record once")
	reads = 0
	for range (&asking[int]{keys: keys}).at(port{"dev-a", "Ethernet3"}, says) {
		break
	}
	assert.Equal(t, 2, reads, "a set asked once by a caller that stops at what the second record says reads two")
	few := &asking[int]{keys: keys[:2]}
	for range 4 {
		for range few.at(port{"dev-a", "Ethernet1"}, says) {
			break
		}
	}
	assert.Nil(t, few.merged, "two records that say much are not merged after four asks that each read one")

	reads = 0
	often := &asking[int]{keys: keys}
	for round := range 10 {
		for p := range ports {
			at := often.at(port{"dev-a", fmt.Sprintf("Ethernet%d", p)}, says)
			for range at {
				break // a caller can stop early
			}
			require.Equal(t, want(p), slices.Collect(at), "round %d, port %d", round, p)
		}
	}
	size := 0
	for _, s := range said {
		size += len(s)
	}
	assert.LessOrEqual(t, reads, 2*size+3*records, "%d ports asked 20 times each, %d records saying %d in all", ports, records, size)

	// Callers that each stop at what one of the last records says read as
	// much as callers that read to the end.
	reads = 0
	late := &asking[int]{keys: keys}
	last := (records - 10) * ports
	for round := range 10 {
		for p := range ports {
			var got []int
			for t := range late.at(port{"dev-a", fmt.Sprintf("Ethernet%d", p)}, says) {
				got = append(got, t)
				if t >= last {
					break
				}
			}
			upTo := want(p)
			upTo = upTo[:slices.IndexFunc(upTo, func(t int) bool { return t >= last })+1]
			require.Equal(t, upTo, got, "round %d, port %d", round, p)
		}
	}
	assert.LessOrEqual(t, reads, 2*size+3*records, "%d ports asked 10 times each, each ask stopping late", ports)
}

// A walk that carries many MACs up a long chain ends with no more carried
// steps than its bound, so a match that walks many records does not keep
// every record's last walk at once.
// longWalkRecord is a port under a chain of chain units, with a name listed
// copies times at the bottom, each copy giving a MAC of its own: a row heard
// on that name carries every MAC up the chain.
func longWalkRecord(chain, copies int) *Record {
	// The port gives no MAC, so every MAC carried up from below reaches it.
	ifs := []Interface{{Device: "dev-a", Name: "Ethernet1", Type: "1000base-t"}}
	parent := "Ethernet1"
	for j := range chain {
		name := fmt.Sprintf("u%d", j)
		ifs = append(ifs, Interface{Device: "dev-a", Name: name, Type: "virtual", Parent: parent})
		parent = name
	}
	for k := range copies {
		ifs = append(ifs, Interface{Device: "dev-a", Name: "x", Type: "virtual", Parent: parent, MAC: fmt.Sprintf("0200000000%02x", k)})
	}
	return &Record{Interfaces: ifs}
}

func TestWalkEndsWithinItsCarriedBound(t *testing.T) {
	const copies = 30
	rec := longWalkRecord(30, copies)
	ifs := rec.Interfaces
	bound := 4*len(rec.Interfaces) + 64
	w := newMatcher(NewStore(noParent, Options{})).unitWalk(rec)

	place := w.heardAt(Neighbor{LocalDevice: "dev-a", LocalPort: "x"})
	require.Equal(t, 0, place.idx, "the row is heard on Ethernet1")
	assert.LessOrEqual(t, len(w.carried), bound, "after a row's walk")

	// Each copy's own walk, on a walk that has not seen the row, carries one
	// MAC; together they would pass the bound.
	w = newMatcher(NewStore(noParent, Options{})).unitWalk(rec)
	for i := len(ifs) - copies; i < len(ifs); i++ {
		require.Equal(t, 0, w.lead(i))
	}
	assert.LessOrEqual(t, len(w.carried), bound, "after every copy's own walk")
}

// A walk that ends far past its bound leaves its map, cleared, for the next
// walk of the match that starts with none, so a match that walks many such
// records reuses one map rather than growing a new one each time.
func TestALongWalksMapIsReused(t *testing.T) {
	m := newMatcher(NewStore(noParent, Options{}))
	row := Neighbor{LocalDevice: "dev-a", LocalPort: "x"}
	require.Equal(t, 0, m.unitWalk(longWalkRecord(30, 30)).heardAt(row).idx)
	require.NotNil(t, m.spare, "the long map is kept")
	assert.Empty(t, m.spare, "cleared")
	kept := reflect.ValueOf(m.spare).UnsafePointer()

	w := m.unitWalk(longWalkRecord(30, 30))
	require.Equal(t, 0, w.heardAt(row).idx)
	assert.Equal(t, kept, reflect.ValueOf(m.spare).UnsafePointer(), "the second long walk used the kept map")
	assert.LessOrEqual(t, len(w.carried), 4*len(w.rec.Interfaces)+64)
}

// A short walk that takes the long map keeps its few steps in a map of its
// own and gives the long one back, cleared, so the next long walk of the
// match reuses it.
func TestAShortWalkGivesTheLongMapBack(t *testing.T) {
	m := newMatcher(NewStore(noParent, Options{}))
	row := Neighbor{LocalDevice: "dev-a", LocalPort: "x"}
	require.Equal(t, 0, m.unitWalk(longWalkRecord(30, 30)).heardAt(row).idx)
	require.NotNil(t, m.spare, "the long map is kept")
	kept := reflect.ValueOf(m.spare).UnsafePointer()

	short := m.unitWalk(longWalkRecord(1, 1))
	require.Equal(t, 0, short.heardAt(row).idx)
	require.NotNil(t, m.spare, "the long map is given back")
	assert.Equal(t, kept, reflect.ValueOf(m.spare).UnsafePointer())
	assert.Empty(t, m.spare, "cleared")
	assert.NotEqual(t, kept, reflect.ValueOf(short.carried).UnsafePointer(), "the short walk keeps a map of its own")

	w := m.unitWalk(longWalkRecord(30, 30))
	require.Equal(t, 0, w.heardAt(row).idx)
	assert.Equal(t, kept, reflect.ValueOf(m.spare).UnsafePointer(), "the next long walk used the kept map")
}
