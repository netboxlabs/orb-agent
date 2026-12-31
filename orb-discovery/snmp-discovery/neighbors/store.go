package neighbors

import (
	"runtime/debug"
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
	// Stored and filed before matching, so a panic in matching leaves a record Remove can drop.
	s.file(key, rec)
	return s.match(key)
}

// Hold stores rec under key, replacing what was there, without matching it.
// rec must not be changed afterwards.
func (s *Store) Hold(key string, rec Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.file(key, rec)
}

// file stores rec under key and files it in the index.
func (s *Store) file(key string, rec Record) {
	s.drop(key)
	s.records[key], s.filed[key] = &rec, lookupsOf(&rec)
	for _, l := range s.filed[key] {
		keys := s.index[l]
		if keys == nil {
			keys = map[string]struct{}{}
			s.index[l] = keys
		}
		keys[key] = struct{}{}
	}
}

// Matched is what MatchEach says of one key.
type Matched struct {
	Result
	Stored bool   // the key holds a record
	Panic  any    // what matching it panicked with, if it did
	Stack  []byte // where it panicked
}

// MatchEach returns what Match returns for each of keys, all of them as the
// store stands at one moment. locked, when not nil, is called once the store
// is locked and before any key is matched: nothing else changes the store
// from then until MatchEach returns, so a caller that holds changes back with
// a lock of its own can let go of it there. A panic in one key's matching is
// that key's alone: a record that panics the matcher panics every key whose
// matching reads it, so each key that panicked is taken out, then filed back
// and matched again on its own, one at a time. A key whose own record still
// panics is left out of the store; the others are matched without it.
func (s *Store) MatchEach(keys []string, locked func()) []Matched {
	s.mu.Lock()
	defer s.mu.Unlock()
	if locked != nil {
		locked()
	}
	out := make([]Matched, len(keys))
	// One matcher serves every key: the store does not change under the lock,
	// so what it learns of a record holds for each key. A panic can leave it
	// half way, so the key after one starts a fresh matcher.
	m := newMatcher(s)
	var panicked []int
	for i, key := range keys {
		if _, ok := s.records[key]; !ok {
			continue
		}
		out[i].Stored = true
		if !matchInto(&out[i], m, key) {
			panicked = append(panicked, i)
			m = newMatcher(s)
		}
	}
	if len(panicked) == 0 {
		return out
	}
	taken := map[string]*Record{}
	for _, i := range panicked {
		if rec, ok := s.records[keys[i]]; ok {
			taken[keys[i]] = rec
			s.drop(keys[i])
		}
	}
	first := map[string]int{}
	for _, i := range panicked {
		key := keys[i]
		if j, again := first[key]; again {
			out[i] = out[j]
			continue
		}
		first[key] = i
		s.file(key, *taken[key])
		out[i] = Matched{Stored: true}
		if !matchInto(&out[i], newMatcher(s), key) {
			s.drop(key)
		}
	}
	return out
}

// matchInto matches key with m into o, and reports false when the matching
// panicked, with the panic and its stack in o.
func matchInto(o *Matched, m *matcher, key string) (ok bool) {
	defer func() {
		if p := recover(); p != nil {
			o.Panic, o.Stack, ok = p, debug.Stack(), false
		}
	}()
	o.Result = m.result(key)
	return true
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
	macIndex                            // the MAC of one of its interfaces, as deviceMAC gives it
	unsentMACIndex                      // one of its unsentMACs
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
		if mac := deviceMAC(f); mac != "" {
			ls = append(ls, lookup{kind: macIndex, text: mac})
		}
	}
	for _, mac := range unsentMACs(rec) {
		ls = append(ls, lookup{kind: unsentMACIndex, text: mac})
	}
	// Rows on no port are filed too: they still say which port was heard.
	for _, rows := range [2][]Neighbor{rec.Neighbors, rec.Unplaced} {
		for _, row := range rows {
			ls = append(ls, rowLookups(row)...)
		}
	}
	return ls
}

// rowLookups returns what a record is filed under for one of its rows: the
// chassis ID and the system name it heard.
func rowLookups(row Neighbor) []lookup {
	var ls []lookup
	if row.ChassisID != nil {
		ls = append(ls, idLookups(heardIDIndex, heardMACIndex, *row.ChassisID)...)
	}
	return append(ls, nameFilings(heardNameIndex, heardNameCutIndex, row.SystemName)...)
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

// keysWithMAC returns the records that have an interface with this MAC, as deviceMAC gives it.
func (s *Store) keysWithMAC(mac string) []string {
	return s.keysWhere([]lookup{{kind: macIndex, text: mac}}, func(r *Record) bool {
		return slices.ContainsFunc(r.Interfaces, func(i Interface) bool { return deviceMAC(i) == mac })
	})
}

// keysWithUnsentMAC returns the records that have this MAC among their unsentMACs.
func (s *Store) keysWithUnsentMAC(mac string) []string {
	return s.keysWhere([]lookup{{kind: unsentMACIndex, text: mac}}, func(r *Record) bool {
		return slices.Contains(unsentMACs(r), mac)
	})
}

// keysNamed returns the records one of whose names matches name by the device
// name rule.
func (s *Store) keysNamed(name string) []string {
	return s.keysWhere(nameLookups(nameIndex, nameCutIndex, name), func(r *Record) bool {
		return slices.ContainsFunc(r.Names, func(n string) bool { return DeviceNamesMatch(n, name) })
	})
}

// keysWithDevice returns the records that have an interface on this device.
func (s *Store) keysWithDevice(device string) []string {
	return s.keysWhere([]lookup{{kind: deviceIndex, text: device}}, func(r *Record) bool {
		return slices.ContainsFunc(r.Interfaces, func(i Interface) bool { return i.Device == device })
	})
}
