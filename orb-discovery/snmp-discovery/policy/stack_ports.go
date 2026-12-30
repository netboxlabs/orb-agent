package policy

import (
	"maps"
	"slices"
	"sync"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/mapping"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/neighbors"
)

// stackPorts keeps, by store key, what a policy's reads told of each device that
// lists a chassis, to know where NetBox has the ports of a stack.
type stackPorts struct {
	mu     sync.Mutex
	stacks map[string][]stackSeen // one for each device that answers there, as two that share an address do
}

// stackSeen is what the reads of one stack told. It has the devices by the number
// of the member, which stays when the stack gets another name, and the one that
// goes by the stack's own name by 0.
type stackSeen struct {
	names   []string                    // its system name, as in neighbors.Record
	id      *neighbors.ID               // the last chassis ID it gave of itself over LLDP, if any
	chassis map[int]string              // the serial number of the chassis each device is
	first   int                         // the member number of the one with the stack's own name
	taker   string                      // the serial number of the chassis that had that name in the last read, if with a higher number while a member was out
	told    bool                        // whether a read put a port on a member
	tells   bool                        // whether the last one did
	on      map[string][]int            // the devices each port name is on, sorted
	again   map[string]mapping.Unplaced // the ports that wait for one more read like the last
}

// stackView is what one read tells of a stack.
type stackView struct {
	numbers  map[string]int              // the number of each device of the record; one without a chassis has none
	chassis  map[int]string              // as in stackSeen; one for a device with a chassis that is no stack
	first    int                         // the member number of the one with the stack's own name
	placed   map[string]bool             // by port name, as in mapping.StackPlaces
	unplaced map[string]mapping.Unplaced // likewise
}

func stackViewOf(places mapping.StackPlaces) stackView {
	view := stackView{numbers: map[string]int{}, chassis: map[int]string{}, placed: places.Placed, unplaced: places.Unplaced}
	for device, member := range places.Members {
		number := member.Number
		if member.First {
			view.first, number = number, 0
		}
		view.numbers[mapping.DeviceKey(device)] = number
		view.chassis[number] = member.Serial
	}
	return view
}

// hold keeps cables off the ports of rec that may be on another member than this
// read puts them on. It returns how many there are, not counting those that only
// wait for the next read.
//
// A read lists the members it finds, and the first of them goes by the stack's
// own name. So while a member is out, a device can be another one than its name
// says. Its serial number tells, and then no cable goes to any of its ports. A
// chassis no read listed before may be another member too, when it has that name
// with a higher number than the first member's. If the next read has it there as
// well, it is the one that goes by the name now. But one with the number of a
// member, in the first read without the first, has only replaced that member.
//
// A port that nothing puts on a member is on the stack's own device. When an
// earlier read had it on another one, it still is there: this read lacks what
// tells the members of ports. So does one that puts no port on a member, after
// one that did. Then a port no read gave before may be another member's too.
// Others wait for two reads in a row that lack nothing and tell the same of the
// port. One astray may only have no optic, and one of an absent member is that
// member's once it joins, so both reads must hear a neighbor on it. One no read
// gave before, named for a member the read does not list, may be that of a
// member that joins.
//
// Until a read puts a port of a device on a member, all its ports are on the
// stack's own device.
func (s *stackPorts) hold(key string, view stackView, rec *neighbors.Record) (moved int) {
	endsCables := func(f neighbors.Interface) bool { return neighbors.CanCable(f.Type) && !f.HearsOnly }
	now := stackSeen{names: rec.Names, id: rec.ChassisID, chassis: maps.Clone(view.chassis), first: view.first, on: map[string][]int{}, again: map[string]mapping.Unplaced{}}
	above := map[string]string{} // the parent of each interface that is no port
	for _, f := range rec.Interfaces {
		if !neighbors.CanCable(f.Type) {
			above[f.Name] = f.Parent
		}
		if !endsCables(f) {
			continue
		}
		now.tells = now.tells || view.placed[f.Name]
		if device := view.numbers[f.Device]; !slices.Contains(now.on[f.Name], device) {
			now.on[f.Name] = append(now.on[f.Name], device)
		}
	}
	for _, on := range now.on {
		slices.Sort(on)
	}
	hears := map[string]bool{}
	for _, n := range rec.Neighbors {
		for name := n.LocalPort; name != "" && !hears[name]; name = above[name] {
			hears[name] = true
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	at := slices.IndexFunc(s.stacks[key], now.isOf)
	if at < 0 {
		if len(view.chassis) == 0 {
			return 0
		}
		if s.stacks == nil {
			s.stacks = map[string][]stackSeen{}
		}
		at = len(s.stacks[key])
		s.stacks[key] = append(s.stacks[key], stackSeen{})
	}
	was := s.stacks[key][at]
	now.told = was.told || now.tells
	if now.id == nil {
		now.id = was.id
	}

	known, present := serials(was.chassis), serials(view.chassis)
	out := false // a member is
	for serial := range known {
		out = out || !present[serial]
	}
	if out && view.first > was.first {
		now.taker = view.chassis[0]
	}
	taken := now.taker != "" && now.taker != was.taker
	borrowed := func(device int) bool { // the name of another member
		serial, before := view.chassis[device], was.chassis[device]
		return before != "" && (out && known[serial] && serial != before || device == 0 && taken)
	}

	isNew := func(device int) bool { return was.chassis[device] == "" }
	elsewhere := func(name string) bool { // by its name
		return view.unplaced[name] == mapping.Astray || view.unplaced[name] == mapping.Absent
	}
	misread := func(name string) bool {
		on, before := now.on[name], was.on[name]
		return view.unplaced[name] != 0 && (hears[name] || !elsewhere(name)) &&
			before != nil && !slices.Equal(on, before) && !slices.ContainsFunc(on, isNew)
	}
	lacking := was.tells && !now.tells
	for name := range now.on {
		lacking = lacking || misread(name)
	}

	held := map[string]bool{}
	for i := range rec.Interfaces {
		f := &rec.Interfaces[i]
		if !now.told || !endsCables(*f) {
			continue
		}
		unseen, why := was.on != nil && was.on[f.Name] == nil, view.unplaced[f.Name]
		switch {
		case borrowed(view.numbers[f.Device]), misread(f.Name):
			moved++
		case elsewhere(f.Name), unseen && why == mapping.Unlisted, unseen && lacking && why != 0:
			if lacking || elsewhere(f.Name) && !hears[f.Name] {
				break
			}
			now.again[f.Name] = why
			if was.again[f.Name] == why {
				continue
			}
		default:
			continue
		}
		f.HearsOnly, held[f.Name] = true, true
	}

	// What this read does not tell, or tells wrong, stays as it was.
	for device := range view.chassis {
		if borrowed(device) {
			delete(now.chassis, device)
		}
	}
	if now.chassis[0] == "" {
		now.first = was.first
	}
	if taken && was.taker == "" && was.chassis[view.first] != "" {
		now.chassis[view.first] = now.taker // it replaced that member
	}
	settled := serials(now.chassis)
	for device, serial := range was.chassis {
		if now.chassis[device] == "" && !settled[serial] {
			now.chassis[device] = serial
		}
	}
	// So does the member of a port this read lacks. One on the stack's own device may
	// be another member's when it is back, as a management port that moves is.
	away := func(device int) bool { return device != 0 || now.chassis[device] != view.chassis[device] }
	for name := range held {
		delete(now.on, name)
	}
	for name, on := range was.on {
		if held[name] || now.on[name] == nil && slices.ContainsFunc(on, away) {
			now.on[name] = on
		}
	}
	s.stacks[key][at] = now
	return moved
}

// isOf tells whether s is a read of the stack that was tells of: one with its
// name, its chassis ID or one of its chassis.
func (s stackSeen) isOf(was stackSeen) bool {
	if slices.Equal(s.names, was.names) || s.id != nil && was.id != nil && *s.id == *was.id {
		return true
	}
	known := serials(was.chassis)
	for _, serial := range s.chassis {
		if known[serial] {
			return true
		}
	}
	return false
}

// serials gives the serial numbers of chassis.
func serials(chassis map[int]string) map[string]bool {
	out := map[string]bool{}
	for _, serial := range chassis {
		out[serial] = true
	}
	return out
}
