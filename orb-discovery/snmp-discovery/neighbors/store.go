package neighbors

import (
	"slices"
	"sync"
)

// Options tunes how a Store matches neighbors into links.
type Options struct {
	// RequireBothEnds refuses a link that only one of its ends reports.
	RequireBothEnds bool
}

// Store holds the records of one policy and matches their neighbors into
// links. It is safe for concurrent use.
type Store struct {
	mu         sync.Mutex
	parentName func(string) string
	opts       Options
	records    map[string]*Record
	index      map[lookup]map[string]struct{} // the keys of the records filed under each lookup
	// What each key was filed under when put: a caller may yet change the
	// record it holds, and removal must still find every entry.
	filed    map[string][]lookup
	examined int // records read through record; a test checks a Put reads few
}

// NewStore makes an empty store. parentName gives the parent of a
// sub-interface name, or "" when the name has none.
func NewStore(parentName func(string) string, opts Options) *Store {
	return &Store{
		parentName: parentName,
		opts:       opts,
		records:    map[string]*Record{},
		index:      map[lookup]map[string]struct{}{},
		filed:      map[string][]lookup{},
	}
}

// Put stores rec under key, replacing what was there, and returns what Match
// returns for it, in one locked step. rec must not be changed afterwards.
func (s *Store) Put(key string, rec Record) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(key)
	// Stored and filed before matching, so a panic in matching leaves a record Remove can drop.
	s.records[key], s.filed[key] = &rec, lookupsOf(&rec)
	for _, l := range s.filed[key] {
		keys := s.index[l]
		if keys == nil {
			keys = map[string]struct{}{}
			s.index[l] = keys
		}
		keys[key] = struct{}{}
	}
	return s.match(key)
}

// Remove drops the record stored under key, if there is one.
func (s *Store) Remove(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.drop(key)
}

// drop takes the record stored under key out of the store and its index.
func (s *Store) drop(key string) {
	for _, l := range s.filed[key] {
		delete(s.index[l], key)
		if len(s.index[l]) == 0 {
			delete(s.index, l)
		}
	}
	delete(s.filed, key)
	delete(s.records, key)
}

// Match returns the links and the refused neighbors of the record stored
// under key, as the store stands. An unknown key gives an empty Result.
func (s *Store) Match(key string) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.records[key]; !ok {
		return Result{}
	}
	return s.match(key)
}

// record is the one way a stored record is read.
func (s *Store) record(key string) *Record {
	s.examined++
	return s.records[key]
}

// indexKind says what a lookup finds a record by.
type indexKind uint8

const (
	chassisIDIndex     indexKind = iota // the record's own chassis ID, by value
	chassisMACIndex                     // the record's own chassis ID, as a MAC
	chassisAnyMACIndex                  // the record's own chassis ID, as the MAC it could be
	macIndex                            // the MAC of one of its interfaces
	nameIndex                           // one of its names, whole
	nameCutIndex                        // one of its names, cut before a dot
	interfaceIndex                      // one of its interfaces
	deviceIndex                         // the device of one of its interfaces
	heardIDIndex                        // the chassis ID of one of its rows, by value
	heardMACIndex                       // the chassis ID of one of its rows, as a MAC
	heardNameIndex                      // the system name of one of its rows, whole
	heardNameCutIndex                   // the system name of one of its rows, cut before a dot
)

// lookup is one thing a record is filed under in the store's index.
type lookup struct {
	kind indexKind
	text string
	name string // the interface name of an interfaceIndex lookup, whose text is the device
}

// lookupsOf returns every lookup a record is filed under.
func lookupsOf(rec *Record) []lookup {
	var ls []lookup
	if rec.ChassisID != nil {
		ls = append(ls, idLookups(chassisIDIndex, chassisMACIndex, *rec.ChassisID)...)
		if mac, ok := rec.ChassisID.anyMAC(ChassisSubtypeMAC); ok {
			ls = append(ls, lookup{kind: chassisAnyMACIndex, text: mac})
		}
	}
	for _, name := range rec.Names {
		ls = append(ls, nameFilings(nameIndex, nameCutIndex, name)...)
	}
	for _, f := range rec.Interfaces {
		ls = append(ls, lookup{kind: interfaceIndex, text: f.Device, name: f.Name}, lookup{kind: deviceIndex, text: f.Device})
		if mac := macOf(f); mac != "" {
			ls = append(ls, lookup{kind: macIndex, text: mac})
		}
	}
	// Rows on no port are filed too: they still say which port was heard.
	for _, rows := range [2][]Neighbor{rec.Neighbors, rec.Unplaced} {
		for _, row := range rows {
			if row.ChassisID != nil {
				ls = append(ls, idLookups(heardIDIndex, heardMACIndex, *row.ChassisID)...)
			}
			ls = append(ls, nameFilings(heardNameIndex, heardNameCutIndex, row.SystemName)...)
		}
	}
	return ls
}

// hasRow reports whether a row of rec, on a port or on none, is one keep accepts.
func hasRow(rec *Record, keep func(Neighbor) bool) bool {
	return slices.ContainsFunc(rec.Neighbors, keep) || slices.ContainsFunc(rec.Unplaced, keep)
}

// idLookups returns the value of a chassis ID and, when it is one, its MAC:
// two IDs SameID calls the same share one of them.
func idLookups(byValue, byMAC indexKind, id ID) []lookup {
	ls := []lookup{{kind: byValue, text: id.Value}}
	if mac, ok := id.MAC(ChassisSubtypeMAC); ok {
		ls = append(ls, lookup{kind: byMAC, text: mac})
	}
	return ls
}

// nameFilings returns what a name is filed under: itself, and itself cut
// before each dot, since the device name rule lets a name drop its domain.
func nameFilings(whole, cut indexKind, name string) []lookup {
	if name == "" {
		return nil
	}
	ls := []lookup{{kind: whole, text: foldASCII(name)}}
	for _, i := range dotCuts(name) {
		ls = append(ls, lookup{kind: cut, text: foldASCII(name[:i])})
	}
	return ls
}

// nameLookups returns where the names that match name by the device name rule
// are filed: name itself, a longer name cut to it, and each cut of name.
func nameLookups(whole, cut indexKind, name string) []lookup {
	if name == "" {
		return nil
	}
	folded := foldASCII(name)
	ls := []lookup{{kind: whole, text: folded}, {kind: cut, text: folded}}
	for _, i := range dotCuts(name) {
		ls = append(ls, lookup{kind: whole, text: foldASCII(name[:i])})
	}
	return ls
}

// dotCuts returns the positions of the dots in name that have text on both
// sides: where DeviceNamesMatch may find a domain.
func dotCuts(name string) []int {
	var cuts []int
	for i := 1; i < len(name)-1; i++ {
		if name[i] == '.' {
			cuts = append(cuts, i)
		}
	}
	return cuts
}

// keysWhere returns, in key order, the keys of the records filed under any of
// ls that keep accepts. The index only narrows the search: keep decides.
func (s *Store) keysWhere(ls []lookup, keep func(*Record) bool) []string {
	var keys []string
	for _, l := range ls {
		for k := range s.index[l] {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return slices.DeleteFunc(slices.Compact(keys), func(k string) bool { return !keep(s.record(k)) })
}

// keysWithChassisID returns the records whose own chassis ID is id.
func (s *Store) keysWithChassisID(id ID) []string {
	return s.keysWhere(idLookups(chassisIDIndex, chassisMACIndex, id), func(r *Record) bool {
		return r.ChassisID != nil && SameID(*r.ChassisID, id, ChassisSubtypeMAC)
	})
}

// keysWithMAC returns the records that have an interface with this MAC.
func (s *Store) keysWithMAC(mac string) []string {
	return s.keysWhere([]lookup{{kind: macIndex, text: mac}}, func(r *Record) bool {
		return slices.ContainsFunc(r.Interfaces, func(i Interface) bool { return macOf(i) == mac })
	})
}

// keysNamed returns the records one of whose names matches name by the device
// name rule.
func (s *Store) keysNamed(name string) []string {
	return s.keysWhere(nameLookups(nameIndex, nameCutIndex, name), func(r *Record) bool {
		return slices.ContainsFunc(r.Names, func(n string) bool { return DeviceNamesMatch(n, name) })
	})
}

// keysWithInterface returns the records that have an interface with this
// device and name.
func (s *Store) keysWithInterface(device, name string) []string {
	return s.keysWhere([]lookup{{kind: interfaceIndex, text: device, name: name}}, func(r *Record) bool {
		return slices.ContainsFunc(r.Interfaces, func(i Interface) bool {
			return i.Device == device && i.Name == name
		})
	})
}

// keysWithDevice returns the records that have an interface on this device.
func (s *Store) keysWithDevice(device string) []string {
	return s.keysWhere([]lookup{{kind: deviceIndex, text: device}}, func(r *Record) bool {
		return slices.ContainsFunc(r.Interfaces, func(i Interface) bool { return i.Device == device })
	})
}

// keysHearingID returns the records with a row whose chassis ID is id.
func (s *Store) keysHearingID(id ID) []string {
	return s.keysWhere(idLookups(heardIDIndex, heardMACIndex, id), func(r *Record) bool {
		return hasRow(r, func(n Neighbor) bool {
			return n.ChassisID != nil && SameID(*n.ChassisID, id, ChassisSubtypeMAC)
		})
	})
}

// keysHearingMAC returns the records with a row whose chassis ID is this MAC.
func (s *Store) keysHearingMAC(mac string) []string {
	return s.keysWhere([]lookup{{kind: heardMACIndex, text: mac}}, func(r *Record) bool {
		return hasRow(r, func(n Neighbor) bool {
			if n.ChassisID == nil {
				return false
			}
			heard, ok := n.ChassisID.MAC(ChassisSubtypeMAC)
			return ok && heard == mac
		})
	})
}

// keysHearingName returns the records with a row whose system name matches
// name by the device name rule.
func (s *Store) keysHearingName(name string) []string {
	return s.keysWhere(nameLookups(heardNameIndex, heardNameCutIndex, name), func(r *Record) bool {
		return hasRow(r, func(n Neighbor) bool { return DeviceNamesMatch(n.SystemName, name) })
	})
}
