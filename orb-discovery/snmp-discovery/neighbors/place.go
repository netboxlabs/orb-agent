package neighbors

import "slices"

// SentInterface is an interface this read sends, by its ifIndex.
type SentInterface struct {
	IfIndex int
	Type    string
	MAC     string
}

// PlaceLocalPorts gives, for each LLDP local port number it can place, the
// ifIndex of the interface this read sends for it. numberIsIfIndex says the
// device is of a vendor whose LLDP port number is documented to be the ifIndex.
// A number the device's own data does not settle is left out.
func PlaceLocalPorts(d SNMPData, sent []SentInterface, numberIsIfIndex bool) map[int]int {
	sentByIndex := make(map[int]SentInterface, len(sent))
	for _, s := range sent {
		if _, dup := sentByIndex[s.IfIndex]; !dup {
			sentByIndex[s.IfIndex] = s
		}
	}

	numbers := map[int]struct{}{}
	for n := range d.LocPorts {
		numbers[n] = struct{}{}
	}
	for _, r := range d.Rem {
		if r.HasPortNum {
			numbers[r.PortNum] = struct{}{}
		}
	}

	placed := map[int]int{}
	tied := map[int]int{} // number -> the one interface steps 1 and 2 tied it to
	var byValue []int
	for n := range numbers {
		id, ok := d.LocPorts[n]
		if !ok {
			byValue = append(byValue, n)
			continue
		}
		var settled bool
		switch id.Subtype {
		case PortSubtypeInterfaceName, PortSubtypeLocal:
			settled = placeByName(n, id, d, sentByIndex, placed, tied)
		case PortSubtypeMAC:
			settled = placeByMAC(n, id, d, sent, placed, tied)
		}
		if !settled {
			byValue = append(byValue, n)
		}
	}

	byValueRule := valueRule(d, tied, numberIsIfIndex)
	for _, n := range byValue {
		if ifIndex, ok := byValueRule(n); ok {
			if _, isSent := sentByIndex[ifIndex]; isSent {
				placed[n] = ifIndex
			}
		}
	}

	return dropShared(placed)
}

// placeByName is step 1. It reports whether the port ID settled the number.
func placeByName(n int, id ID, d SNMPData, sent map[int]SentInterface, placed, tied map[int]int) bool {
	var both, one []int
	for ifIndex, w := range d.Interfaces {
		descr := PortNamesMatch(id.Value, w.Descr)
		name := PortNamesMatch(id.Value, w.Name)
		switch {
		case descr && name:
			both = append(both, ifIndex)
		case descr || name:
			one = append(one, ifIndex)
		}
	}
	found := both
	if len(found) == 0 {
		found = one
	}
	switch len(found) {
	case 0:
		return false
	case 1:
		tied[n] = found[0]
		if _, ok := sent[found[0]]; ok {
			placed[n] = found[0]
		}
	}
	return true
}

// placeByMAC is step 2. It reports whether the port ID settled the number.
func placeByMAC(n int, id ID, d SNMPData, sent []SentInterface, placed, tied map[int]int) bool {
	mac, ok := id.MAC(PortSubtypeMAC)
	if !ok || mac == zeroMACText {
		// No address to look for: the ID points nowhere, so the number goes by value.
		return false
	}
	var hits []int
	for _, s := range sent {
		if s.MAC == mac && CanCable(s.Type) && !slices.Contains(hits, s.IfIndex) {
			hits = append(hits, s.IfIndex)
		}
	}
	switch len(hits) {
	case 0:
		var walked []int
		for ifIndex, w := range d.Interfaces {
			if w.MAC == mac {
				walked = append(walked, ifIndex)
			}
		}
		if len(walked) == 0 {
			return false
		}
		if len(walked) == 1 {
			tied[n] = walked[0]
		}
		return true
	case 1:
		tied[n] = hits[0]
		placed[n] = hits[0]
	}
	return true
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
