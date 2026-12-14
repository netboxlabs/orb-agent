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
}

// NewStore makes an empty store. parentName gives the parent of a
// sub-interface name, or "" when the name has none.
func NewStore(parentName func(string) string, opts Options) *Store {
	return &Store{parentName: parentName, opts: opts, records: map[string]*Record{}}
}

// Put stores rec under key, replacing what was there, and returns what Match
// returns for it, in one locked step. rec must not be changed afterwards.
func (s *Store) Put(key string, rec Record) Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Stored before matching, so a panic in matching leaves a record Remove can drop.
	s.records[key] = &rec
	return s.match(key)
}

// Remove drops the record stored under key, if there is one.
func (s *Store) Remove(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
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

// record is the one way the matcher reads a stored record.
func (s *Store) record(key string) *Record {
	return s.records[key]
}

// keysWhere returns, in key order, the keys of the records keep accepts.
func (s *Store) keysWhere(keep func(*Record) bool) []string {
	var keys []string
	for k, r := range s.records {
		if keep(r) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

// keysWithChassisID returns the records whose own chassis ID is id.
func (s *Store) keysWithChassisID(id ID) []string {
	return s.keysWhere(func(r *Record) bool {
		return r.ChassisID != nil && SameID(*r.ChassisID, id, ChassisSubtypeMAC)
	})
}

// keysWithMAC returns the records that have an interface with this MAC.
func (s *Store) keysWithMAC(mac string) []string {
	return s.keysWhere(func(r *Record) bool {
		return slices.ContainsFunc(r.Interfaces, func(i Interface) bool { return macOf(i) == mac })
	})
}

// keysNamed returns the records one of whose names matches name by the device
// name rule.
func (s *Store) keysNamed(name string) []string {
	return s.keysWhere(func(r *Record) bool {
		return slices.ContainsFunc(r.Names, func(n string) bool { return DeviceNamesMatch(n, name) })
	})
}

// keysWithInterface returns the records that have an interface with this
// device and name.
func (s *Store) keysWithInterface(device, name string) []string {
	return s.keysWhere(func(r *Record) bool {
		return slices.ContainsFunc(r.Interfaces, func(i Interface) bool {
			return i.Device == device && i.Name == name
		})
	})
}

// keysWithDevice returns the records that have an interface on this device.
func (s *Store) keysWithDevice(device string) []string {
	return s.keysWhere(func(r *Record) bool {
		return slices.ContainsFunc(r.Interfaces, func(i Interface) bool { return i.Device == device })
	})
}

// keysHearingID returns the records with a row whose chassis ID is id.
func (s *Store) keysHearingID(id ID) []string {
	return s.keysWhere(func(r *Record) bool {
		return slices.ContainsFunc(r.Neighbors, func(n Neighbor) bool {
			return n.ChassisID != nil && SameID(*n.ChassisID, id, ChassisSubtypeMAC)
		})
	})
}

// keysHearingMAC returns the records with a row whose chassis ID is this MAC.
func (s *Store) keysHearingMAC(mac string) []string {
	return s.keysWhere(func(r *Record) bool {
		return slices.ContainsFunc(r.Neighbors, func(n Neighbor) bool {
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
	return s.keysWhere(func(r *Record) bool {
		return slices.ContainsFunc(r.Neighbors, func(n Neighbor) bool { return DeviceNamesMatch(n.SystemName, name) })
	})
}
