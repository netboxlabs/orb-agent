package neighbors

import (
	"slices"
	"strings"
)

// LocalInterface is an interface this read mapped, by its ifIndex: the type
// it was given and whether the read sends it.
type LocalInterface struct {
	IfIndex int
	Type    string
	Sent    bool
}

// PlaceLocalPorts gives, for each LLDP local port number it can place, the
// ifIndex of the interface this read sends for it. numberIsIfIndex says the
// device is of a vendor whose LLDP port number is documented to be the ifIndex.
// A number the device's own data does not settle is left out.
func PlaceLocalPorts(d SNMPData, mapped []LocalInterface, numberIsIfIndex bool) map[int]int {
	byIndex := make(map[int]LocalInterface, len(mapped))
	for _, l := range mapped {
		if _, dup := byIndex[l.IfIndex]; !dup {
			byIndex[l.IfIndex] = l
		}
	}
	numbers := portNumbers(d)
	placed, tied, byValue := placeByID(d, numbers, byIndex)

	byValueRule := valueRule(d, tied, numberIsIfIndex)
	for _, n := range byValue {
		if ifIndex, ok := byValueRule(n); ok {
			if byIndex[ifIndex].Sent {
				placed[n] = ifIndex
			}
		}
	}

	return dropShared(placed)
}

// NeedsBasePorts reports whether PlaceLocalPorts may take the number of a port
// that hears a neighbor for an ifIndex only because the bridge port table gives
// no row for it. A read that lost rows of that table then has the neighbor on
// another interface.
func NeedsBasePorts(d SNMPData) bool {
	numbers := portNumbers(d)
	_, tied, byValue := placeByID(d, numbers, nil)
	if len(byValue) == len(numbers) {
		return false // no port ID to prove a number by
	}
	for n, ifIndex := range tied {
		if n != ifIndex {
			return false
		}
	}
	noRow := map[int]bool{}
	for _, n := range byValue {
		_, inTable := d.BasePorts[n]
		noRow[n] = !inTable
	}
	return slices.ContainsFunc(d.Rem, func(r RemRow) bool { return r.HasPortNum && noRow[r.PortNum] })
}

// portNumbers gives the LLDP port numbers of the device's own ports and of its
// neighbors' rows.
func portNumbers(d SNMPData) map[int]struct{} {
	numbers := map[int]struct{}{}
	for n := range d.LocPorts {
		numbers[n] = struct{}{}
	}
	for _, r := range d.Rem {
		if r.HasPortNum {
			numbers[r.PortNum] = struct{}{}
		}
	}
	return numbers
}

// placeByID runs steps 1 and 2: what the port IDs place, the one interface each
// tied its number to, sent or not, and the numbers they leave to step 3.
func placeByID(d SNMPData, numbers map[int]struct{}, mapped map[int]LocalInterface) (placed, tied map[int]int, byValue []int) {
	placed, tied = map[int]int{}, map[int]int{}
	walked := indexWalked(d)
	finds := portFinds{byName: map[string]pick{}, byMAC: map[string]macFind{}}
	for n := range numbers {
		id, ok := d.LocPorts[n]
		if !ok {
			byValue = append(byValue, n)
			continue
		}
		var settled bool
		switch id.Subtype {
		case PortSubtypeInterfaceName, PortSubtypeLocal:
			settled = placeByName(n, id, d, walked, finds, mapped, placed, tied)
		case PortSubtypeMAC:
			settled = placeByMAC(n, id, walked, finds, mapped, placed, tied)
		}
		if !settled {
			byValue = append(byValue, n)
		}
	}
	return placed, tied, byValue
}

// walkedIndex files the walked interfaces once per read, so each port ID looks
// only at those its name or MAC can match.
type walkedIndex struct {
	byName map[string][]int // by the nameKey of ifDescr and of ifName
	byMAC  map[string][]int
}

// portFinds keeps what each port ID value found, so numbers that give the same
// value look it up once. It keeps only what the steps read of a find, so
// values that name the same interfaces cost no more each than one that names
// one.
type portFinds struct {
	byName map[string]pick
	byMAC  map[string]macFind
}

// pick is what a lookup found: how many (two standing for two or more) and
// the first of them.
type pick struct {
	count int
	first int
}

func (p *pick) add(ifIndex int) {
	if p.count == 0 {
		p.first = ifIndex
	}
	p.count = min(p.count+1, 2)
}

type macFind struct {
	holders pick // walked interfaces with the address
	ports   pick // those of them that can carry a cable
}

func indexWalked(d SNMPData) walkedIndex {
	ix := walkedIndex{byName: map[string][]int{}, byMAC: map[string][]int{}}
	for ifIndex, w := range d.Interfaces {
		var filed []string
		for _, name := range []string{w.Descr, w.Name} {
			if strings.TrimSpace(name) == "" {
				continue
			}
			if key := nameKey(name); !slices.Contains(filed, key) {
				filed = append(filed, key)
				ix.byName[key] = append(ix.byName[key], ifIndex)
			}
		}
		if w.MAC != "" {
			ix.byMAC[w.MAC] = append(ix.byMAC[w.MAC], ifIndex)
		}
	}
	return ix
}

// placeByName is step 1. It reports whether the port ID settled the number.
func placeByName(n int, id ID, d SNMPData, walked walkedIndex, finds portFinds, mapped map[int]LocalInterface, placed, tied map[int]int) bool {
	found, seen := finds.byName[id.Value]
	if !seen {
		found = findByName(id.Value, d, walked)
		finds.byName[id.Value] = found
	}
	switch found.count {
	case 0:
		return false
	case 1:
		tied[n] = found.first
		if mapped[found.first].Sent {
			placed[n] = found.first
		}
	}
	return true
}

// findByName picks among the walked interfaces whose ifDescr and ifName both
// match the name or, when there are none, those whose one of them does.
func findByName(value string, d SNMPData, walked walkedIndex) pick {
	var both, one pick
	for _, ifIndex := range walked.byName[nameKey(value)] {
		w := d.Interfaces[ifIndex]
		descr := PortNamesMatch(value, w.Descr)
		name := PortNamesMatch(value, w.Name)
		switch {
		case descr && name:
			both.add(ifIndex)
		case descr || name:
			one.add(ifIndex)
		}
	}
	if both.count > 0 {
		return both
	}
	return one
}

// placeByMAC is step 2. It reports whether the port ID settled the number.
// Every walked interface with the address is a candidate, sent or not, unless
// it was mapped to a type that carries no cable: a port the read does not
// send may be the one the ID names.
func placeByMAC(n int, id ID, walked walkedIndex, finds portFinds, mapped map[int]LocalInterface, placed, tied map[int]int) bool {
	mac, ok := id.MAC(PortSubtypeMAC)
	if !ok || mac == zeroMACText {
		// No address to look for: the ID points nowhere, so the number goes by value.
		return false
	}
	found, seen := finds.byMAC[mac]
	if !seen {
		found = findByMAC(mac, walked, mapped)
		finds.byMAC[mac] = found
	}
	switch {
	case found.holders.count == 0:
		return false
	case found.ports.count == 1:
		tied[n] = found.ports.first
		if mapped[found.ports.first].Sent {
			placed[n] = found.ports.first
		}
	case found.ports.count == 0 && found.holders.count == 1:
		tied[n] = found.holders.first
	}
	return true
}

func findByMAC(mac string, walked walkedIndex, mapped map[int]LocalInterface) macFind {
	var found macFind
	for _, ifIndex := range walked.byMAC[mac] {
		found.holders.add(ifIndex)
		if CanCable(mapped[ifIndex].Type) {
			found.ports.add(ifIndex)
		}
	}
	return found
}

// valueRule is step 3: how a number with no port ID of its own is read. For a
// vendor whose numbers are ifIndexes, every number is one. Otherwise the
// numbers steps 1 and 2 tied to an interface are the proof: when each equals
// its interface's ifIndex, a number is an ifIndex; when the bridge port table
// maps each to its interface, the table gives a number's ifIndex. When both
// proofs stand, a number the table maps to another interface is not placed,
// since the device has not shown which reading holds. Without a proof,
// nothing is placed.
func valueRule(d SNMPData, tied map[int]int, numberIsIfIndex bool) func(int) (int, bool) {
	if numberIsIfIndex {
		return func(n int) (int, bool) { return n, true }
	}
	if len(tied) == 0 {
		return func(int) (int, bool) { return 0, false }
	}
	isIfIndex, isBasePort := true, true
	for n, ifIndex := range tied {
		isIfIndex = isIfIndex && n == ifIndex
		bp, ok := d.BasePorts[n]
		isBasePort = isBasePort && ok && bp == ifIndex
	}
	switch {
	case isIfIndex && isBasePort:
		return func(n int) (int, bool) {
			ifIndex, inTable := d.BasePorts[n]
			return n, !inTable || ifIndex == n
		}
	case isIfIndex:
		return func(n int) (int, bool) { return n, true }
	case isBasePort:
		return func(n int) (int, bool) { ifIndex, ok := d.BasePorts[n]; return ifIndex, ok }
	}
	return func(int) (int, bool) { return 0, false }
}

// dropShared leaves out every number whose interface another number also landed on.
func dropShared(placed map[int]int) map[int]int {
	uses := map[int]int{}
	for _, ifIndex := range placed {
		uses[ifIndex]++
	}
	out := map[int]int{}
	for n, ifIndex := range placed {
		if uses[ifIndex] == 1 {
			out[n] = ifIndex
		}
	}
	return out
}
