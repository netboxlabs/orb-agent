package neighbors

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// LocalInterface is an interface this read mapped, by its ifIndex: the type
// it was given and its entry in the record of the read, nil when that has none.
type LocalInterface struct {
	IfIndex int
	Type    string
	Entry   *Interface
}

// PlaceLocalPorts gives, for each LLDP local port number it can place, the
// ifIndex of the interface on the record for it. numberIsIfIndex says the
// device is of a vendor whose LLDP port number is documented to be the ifIndex.
// A number the device's own data does not settle is left out. shared has the port
// IDs that lead to an interface but do not tell which LLDP port is on it (dropShared).
func PlaceLocalPorts(d SNMPData, mapped []LocalInterface, numberIsIfIndex bool) (placed map[int]int, shared []ID) {
	byIndex := make(map[int]LocalInterface, len(mapped))
	for _, l := range mapped {
		if _, dup := byIndex[l.IfIndex]; !dup {
			byIndex[l.IfIndex] = l
		}
	}
	numbers := portNumbers(d)
	placed, tied, byValue := placeByID(d, numbers, byIndex)

	if read := valueRule(d, byIndex, tied, numberIsIfIndex); read != nil {
		for _, n := range byValue {
			if ifIndex, ok := read(n); ok && byIndex[ifIndex].Entry != nil {
				placed[n] = ifIndex
			}
		}
	}

	return dropShared(d, placed)
}

// NeedsBasePorts reports whether a row the bridge port table has lost could put a
// port that hears a neighbor on another interface. It could when that port goes by
// step 3: the row says where its number leads, or that the numbers do not hold what
// the device seems to show (see valueRule). A row of a port LLDP does not list is left
// out of this, though without it the table can seem to list the same ports as LLDP.
//
// The types of the interfaces are not known here, and each passes for a port. One that a
// port ID finds, other than by its own name, can turn out to be a VLAN interface, and the
// port to go by step 3. That is of no matter when each ID finds the interface with its
// number, as on many hosts.
func NeedsBasePorts(d SNMPData) bool {
	numbers := portNumbers(d)
	_, tied, byValue := placeByID(d, numbers, nil)
	proofs := len(numbers) - len(byValue) // port IDs that can show their number to be an ifIndex
	own := 0                              // port IDs that find the interface with their number and no other
	byNumber, lost := map[int]bool{}, false
	for n := range numbers {
		found, sure := tied[n], false
		if found.count == 1 {
			sure = isOwnName(d.LocPorts[n].Value, d.Interfaces[found.first])
			switch {
			case found.byIndex:
				own++
			case sure:
				return false // the table alone places a number then, by a row it has
			default:
				proofs--
			}
		}
		byNumber[n] = !sure
		_, inTable := d.BasePorts[n]
		lost = lost || !inTable
	}
	if own == len(numbers) {
		return false // read as ifIndexes, the numbers lead to the same interfaces
	}
	// Where the table has rows, a port can stand apart for want of its own.
	apart := len(d.BasePorts) > 0 && len(withoutApart(d, nil)) < len(d.LocPorts)
	if proofs == 0 && !apart && numbering(d, nil, true, true) == nil {
		return false // nothing to prove a number by, even if every interface is a port
	}
	return lost && slices.ContainsFunc(d.Rem, func(r RemRow) bool { return r.HasPortNum && byNumber[r.PortNum] })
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

// placeByID runs steps 1 and 2: what the port IDs place, the one interface or the
// ports each tied its number to, sent or not, and the numbers they leave to step 3.
func placeByID(d SNMPData, numbers map[int]struct{}, mapped map[int]LocalInterface) (placed map[int]int, tied map[int]evidence, byValue []int) {
	placed, tied = map[int]int{}, map[int]evidence{}
	walked := indexWalked(d)
	finds := portFinds{byName: map[string]pick{}, byMAC: map[string]pick{}}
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
			settled = placeByMAC(n, id, d, walked, finds, mapped, placed, tied)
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
	byMAC  map[string]pick
}

// pick is what a lookup found: how many interfaces, the first and the last of them, how
// well they fit a name (see nameFit), and whether all of them are ports. one says that the
// first is the one to take, as there is no other or as they are one interface in NetBox.
type pick struct {
	count, first, last int
	fit                int
	ports, one         bool
}

// add counts an interface once, though the index can list it twice in a row.
func (p *pick) add(ifIndex int, port bool) {
	switch {
	case p.count == 0:
		p.first, p.ports = ifIndex, true
	case p.last == ifIndex:
		return
	}
	p.count, p.last, p.ports = p.count+1, ifIndex, p.ports && port
	p.one = p.count == 1
}

// offer adds an interface that fits a name as well as those found so far, and in their
// place one that fits better.
func (p *pick) offer(ifIndex, fit int, port bool) {
	if fit > p.fit {
		*p = pick{fit: fit}
	}
	if fit == p.fit {
		p.add(ifIndex, port)
	}
}

// evidence is what a port ID found, and whether one of these has the number for its
// ifIndex, or is the one the bridge port table gives for the number.
type evidence struct {
	pick
	byIndex, byTable bool
}

func evidenceOf(found pick, n int, d SNMPData, has func(ifIndex int) bool) evidence {
	bp, ok := d.BasePorts[n]
	return evidence{pick: found, byIndex: has(n), byTable: ok && has(bp)}
}

func indexWalked(d SNMPData) walkedIndex {
	ix := walkedIndex{byName: map[string][]int{}, byMAC: map[string][]int{}}
	for ifIndex, w := range d.Interfaces {
		for _, name := range [2]string{w.Descr, w.Name} {
			if strings.TrimSpace(name) != "" {
				key := nameKey(name)
				ix.byName[key] = append(ix.byName[key], ifIndex)
			}
		}
		if w.MAC != "" {
			ix.byMAC[w.MAC] = append(ix.byMAC[w.MAC], ifIndex)
		}
	}
	return ix
}

// placeByName is step 1. It reports whether the port ID settled the number. An
// interface that cannot carry a cable is the port only when the ID is its own name,
// as a LAG's can be. Otherwise the ID can be a port's label, so step 3 goes first.
func placeByName(n int, id ID, d SNMPData, walked walkedIndex, finds portFinds, mapped map[int]LocalInterface, placed map[int]int, tied map[int]evidence) bool {
	found, seen := finds.byName[id.Value]
	if !seen {
		found = findByName(id.Value, d, walked, mapped)
		finds.byName[id.Value] = found
	}
	if found.one && mapped[found.first].Entry != nil {
		placed[n] = found.first
	}
	if found.ports || found.count == 1 && isOwnName(id.Value, d.Interfaces[found.first]) {
		tied[n] = evidenceOf(found, n, d, func(ifIndex int) bool { return fitOf(id.Value, ifIndex, d, mapped) == found.fit })
		return true
	}
	return found.count > 1
}

// isOwnName says whether value is the whole name of the interface, with a letter or a dot in it.
// A port's label can match another interface's name: "1" that of VLAN 1's, "Port1" Po1.
func isOwnName(value string, w WalkedInterface) bool {
	return (sameName(w.Name, value) || sameName(w.Descr, value)) && strings.ContainsFunc(value, func(r rune) bool { return r == '.' || unicode.IsLetter(r) })
}

// findByName picks among the walked interfaces whose ifDescr and ifName fit the name best.
func findByName(value string, d SNMPData, walked walkedIndex, mapped map[int]LocalInterface) pick {
	named, found := walked.byName[nameKey(value)], pick{fit: 1}
	for _, ifIndex := range named {
		found.offer(ifIndex, fitOf(value, ifIndex, d, mapped), CanCable(mapped[ifIndex].Type))
	}
	if found.count < 2 {
		return found
	}
	// Ports with that ifName can be one interface in NetBox. It is the one then whose ifDescr
	// fits best too.
	best := pick{fit: 1}
	for _, ifIndex := range named {
		if fitOf(value, ifIndex, d, mapped) < found.fit {
			continue
		}
		if !areOne(mapped[ifIndex].Entry, mapped[found.first].Entry) {
			return found
		}
		w := d.Interfaces[ifIndex]
		best.offer(ifIndex, nameFit(value, w.Name, false, w.Descr, w.Name), true)
	}
	if best.one {
		found.first, found.one = best.first, true
	}
	return found
}

// fitOf is how well the names of a walked interface fit the name (see nameFit).
func fitOf(value string, ifIndex int, d SNMPData, mapped map[int]LocalInterface) int {
	w := d.Interfaces[ifIndex]
	return nameFit(value, w.Name, CanCable(mapped[ifIndex].Type), w.Descr, w.Name)
}

// placeByMAC is step 2. It reports whether the port ID settled the number.
// Every walked interface with the address is a candidate, sent or not, unless
// it was mapped to a type that carries no cable: a port the read does not
// send may be the one the ID names. An address that only a VLAN interface or a LAG
// has tells no more than one that no interface has. That of a sub-interface places the
// port there, but the number is not the sub-interface's.
func placeByMAC(n int, id ID, d SNMPData, walked walkedIndex, finds portFinds, mapped map[int]LocalInterface, placed map[int]int, tied map[int]evidence) bool {
	mac, ok := id.MAC(PortSubtypeMAC)
	if !ok || mac == zeroMACText {
		// No address to look for: the ID points nowhere, so the number goes by value.
		return false
	}
	found, seen := finds.byMAC[mac]
	if !seen {
		found = findByMAC(mac, d, walked, mapped)
		finds.byMAC[mac] = found
	}
	if found.count == 1 && mapped[found.first].Entry != nil {
		placed[n] = found.first
	}
	if found.ports {
		tied[n] = evidenceOf(found, n, d, func(ifIndex int) bool {
			return d.Interfaces[ifIndex].MAC == mac && CanCable(mapped[ifIndex].Type)
		})
	}
	return found.count > 0
}

// findByMAC picks among the ports with the address or, when there are none, the
// sub-interfaces: those with a dot in their name, which can be a port's too.
func findByMAC(mac string, d SNMPData, walked walkedIndex, mapped map[int]LocalInterface) pick {
	var ports, units pick
	for _, ifIndex := range walked.byMAC[mac] {
		switch w := d.Interfaces[ifIndex]; {
		case CanCable(mapped[ifIndex].Type):
			ports.add(ifIndex, true)
		case strings.Contains(cmp.Or(w.Name, w.Descr), "."):
			units.add(ifIndex, false)
		}
	}
	if ports.count > 0 {
		return ports
	}
	return units
}

// valueRule is step 3: how a number no port ID settled is read. For a vendor
// whose numbers are ifIndexes, every number is one. Otherwise the numbers steps
// 1 and 2 tied to an interface are the proof: when each equals its interface's
// ifIndex, a number is an ifIndex; when the bridge port table maps each to its
// interface, the table gives a number's ifIndex. For one tied to several ports, any of
// them will do, but more than two are no proof, since a device can call most of its ports
// alike. A number read as an ifIndex that the table maps to another interface is not
// placed, since the device has not shown which reading holds, unless the table does the
// same to two tied numbers. With none tied, or no proof among them, see numbering, which
// keeps to what those tied leave open. Without a proof it is nil, and nothing is placed.
func valueRule(d SNMPData, mapped map[int]LocalInterface, tied map[int]evidence, numberIsIfIndex bool) reading {
	if numberIsIfIndex {
		return itself
	}
	proven, isIfIndex, isBasePort, notTable := false, true, true, 0
	for n, found := range tied {
		proven = proven || found.count <= 2
		isIfIndex = isIfIndex && found.byIndex
		isBasePort = isBasePort && found.byTable
		if _, ok := d.BasePorts[n]; ok && !found.byTable {
			notTable++
		}
	}
	switch {
	case !proven:
		return numbering(d, mapped, isIfIndex, isBasePort)
	case isIfIndex && notTable > 1:
		return itself
	case isIfIndex:
		return unlessTable(d, itself)
	case isBasePort:
		return byTable(d)
	}
	return nil
}

// numbering is step 3 for a device none of whose port IDs proves a numbering. It
// reads the port IDs as ifIndexes, else the LLDP port numbers as ifIndexes, else those
// as bridge port numbers, as far as the IDs that several ports have leave these two open.
// A reading has to give each LLDP port a port that can carry a cable, and needs a proof.
// One that stands apart (withoutApart) can be left out.
//
// Port IDs are proven when they are too high for a count of the ports (beyondCount)
// and the table gives none of the ports another interface. LLDP port numbers that high
// are proven when the table has a row for each, or rows for two and none that gives
// another interface, or when the port IDs do not tell otherwise. Lower ones are when the
// table lists LLDP's ports and no other, or a LAG in place of some, and the port IDs do
// not tell otherwise. All others need the port IDs to prove them (idsAgree). So do
// numbers of any size that all are ports' ifIndexes, when the table gives one of these
// ports another interface.
func numbering(d SNMPData, mapped map[int]LocalInterface, canBeIfIndex, canBeBasePort bool) reading {
	ids, direct, table := unlessTable(d, byID(d)), unlessTable(d, itself), byTable(d)
	highIDs := func(d SNMPData) bool { return givesPorts(d, mapped, ids) && beyondCount(d, mapped, ids) }
	all := d // the port apart can have such an ID too
	d.LocPorts = withoutApart(d, mapped)
	if highIDs(all) || highIDs(d) {
		return ids
	}
	high := beyondCount(d, mapped, itself)
	two, same, lag := tableLists(d, mapped)
	doubt := canBeIfIndex && givesPorts(d, mapped, itself) && !givesPorts(d, mapped, direct)
	if doubt {
		direct, high, same = itself, false, false // the port IDs alone can prove it
	}
	switch {
	case canBeIfIndex && givesPorts(d, mapped, direct) && (high && two || idsAgree(d, mapped, direct, high || same && lag, doubt)):
		return direct
	case canBeBasePort && givesPorts(d, mapped, table) && (high || idsAgree(d, mapped, table, same, doubt)):
		return table
	}
	return nil
}

// reading gives the ifIndex an LLDP port number stands for, if it stands for one.
type reading func(n int) (ifIndex int, ok bool)

func itself(n int) (int, bool) { return n, true }

func byTable(d SNMPData) reading {
	return func(n int) (int, bool) { ifIndex, ok := d.BasePorts[n]; return ifIndex, ok }
}

// byID takes a port ID that is nothing but a number for the ifIndex.
func byID(d SNMPData) reading {
	return func(n int) (int, bool) {
		id := d.LocPorts[n]
		ifIndex, err := strconv.Atoi(strings.TrimSpace(id.Value))
		return ifIndex, err == nil && isLabel(id)
	}
}

// unlessTable leaves out the numbers the bridge port table maps to another interface.
func unlessTable(d SNMPData, read reading) reading {
	return func(n int) (int, bool) {
		ifIndex, ok := read(n)
		bp, inTable := d.BasePorts[n]
		return ifIndex, ok && (!inTable || bp == ifIndex)
	}
}

// isLabel says whether a port ID is text the device made up for the port. A MAC is not,
// whatever subtype its text comes with, and neither is a number in bytes: it has a NUL
// that ends no text.
func isLabel(id ID) bool {
	_, isMAC := MACFromText(id.Value)
	inBytes := strings.Contains(strings.TrimSuffix(id.Value, "\x00"), "\x00")
	return !isMAC && !inBytes && (id.Subtype == PortSubtypeInterfaceName || id.Subtype == PortSubtypeLocal)
}

// givesPorts says whether read gives every LLDP port an interface of the walk that
// can carry a cable.
func givesPorts(d SNMPData, mapped map[int]LocalInterface, read reading) bool {
	for n := range d.LocPorts {
		ifIndex, ok := read(n)
		if _, walked := d.Interfaces[ifIndex]; !ok || !walked || !CanCable(mapped[ifIndex].Type) {
			return false
		}
	}
	return true
}

// countEnd gives the highest number that a count of the ports gets to, from 1 or 2.
func countEnd(d SNMPData, mapped map[int]LocalInterface) int {
	ports := 0
	for _, l := range mapped {
		if CanCable(l.Type) {
			ports++
		}
	}
	return max(ports, len(d.LocPorts)) + 1
}

// beyondCount says whether two or more of the numbers read gives are higher than a
// count of the ports gets to. One alone can be a management port's, numbered apart.
func beyondCount(d SNMPData, mapped map[int]LocalInterface, read reading) bool {
	end, beyond := countEnd(d, mapped), 0
	for n := range d.LocPorts {
		if number, _ := read(n); number > end {
			beyond++
		}
	}
	return beyond > 1
}

// withoutApart gives LLDP's ports without the last one, when that is neither an interface
// of the walk nor in the bridge port table, and its number is higher than the next one's by
// more than there are ports. Some agents list a management port so.
func withoutApart(d SNMPData, mapped map[int]LocalInterface) map[int]ID {
	last, next := 0, 0
	for n := range d.LocPorts {
		last, next = max(last, n), max(next, min(last, n))
	}
	_, walked := d.Interfaces[last]
	_, inTable := d.BasePorts[last]
	if walked || inTable || last-next < countEnd(d, mapped) {
		return d.LocPorts
	}
	others := maps.Clone(d.LocPorts)
	delete(others, last)
	return others
}

// tableLists says what the bridge port table has rows for: two or more of LLDP's ports;
// then the same ports, no other of the walk that can carry a cable, so that both are likely
// to share their numbers, as LLDP-MIB asks of a bridge; and a LAG, which many devices list
// in place of its members. Without types (see NeedsBasePorts) a row of a port LLDP does
// not list can be a LAG's.
func tableLists(d SNMPData, mapped map[int]LocalInterface) (two, same, lag bool) {
	rows, others := 0, false
	for n, ifIndex := range d.BasePorts {
		if _, listed := d.LocPorts[n]; listed {
			rows++
			continue
		}
		_, walked := d.Interfaces[ifIndex]
		others = others || mapped != nil && walked && CanCable(mapped[ifIndex].Type)
		lag = lag || mapped == nil || mapped[ifIndex].Type == "lag"
	}
	return rows > 1, rows > 1 && !others, lag
}

// idsAgree says whether the port IDs hold the numbers of the ports read gives, all
// of them those of the ifNames or all of them those of the ifDescrs. Two or more have
// to, by numbers that no other ID and no other port holds, since "gi1" and "te1" could
// stand for each other, and none may hold others. When the numbers are likely to be
// what read takes them for, one of the two is enough. An ID without a number tells
// nothing. Neither does one that ends in its own LLDP port number, when that is likely
// or in doubt between two readings.
func idsAgree(d SNMPData, mapped map[int]LocalInterface, read reading, likely, doubt bool) bool {
	ids := map[string]int{}
	for _, id := range d.LocPorts {
		if isLabel(id) {
			ids[numbersKey(numbersIn(id.Value))]++
		}
	}
	agree := func(name func(WalkedInterface) string) bool {
		ports, alone, others := map[string]pick{}, 0, false
		for ifIndex, l := range mapped {
			if CanCable(l.Type) {
				key := numbersKey(numbersIn(name(d.Interfaces[ifIndex])))
				holders := ports[key]
				holders.add(ifIndex, true)
				ports[key] = holders
			}
		}
		for n, id := range d.LocPorts {
			given := numbersIn(id.Value)
			if !isLabel(id) || len(given) == 0 || (likely || doubt) && given[len(given)-1] == strconv.Itoa(n) {
				continue
			}
			ifIndex, _ := read(n)
			own := numbersIn(name(d.Interfaces[ifIndex]))
			if !numbersAgree(given, own) {
				others = true
				continue
			}
			another := func(numbers []string) bool {
				holders := ports[numbersKey(numbers)]
				return holders.count > 1 || holders.count == 1 && holders.first != ifIndex
			}
			if ids[numbersKey(given)] == 1 && !another(given) && !another(own) {
				alone++
			}
		}
		if likely {
			return alone > 1 || !others
		}
		return alone > 1 && !others
	}
	return agree(func(w WalkedInterface) string { return w.Name }) || agree(func(w WalkedInterface) string { return w.Descr })
}

func numbersKey(numbers []string) string { return strings.Join(numbers, " ") }

// profinetPort finds the port and its slot in a port ID as PROFINET has it. The name
// of the device can follow them.
var profinetPort = regexp.MustCompile(`^port-([0-9]{3})(-[0-9]{5})?(\.|$)`)

// numbersIn gives the numbers in s in their order (PROFINET's with the slot first),
// without leading zeros. The speed a name starts with is none of them: "10GE1/0/1" and
// "100GE1/0/1" hold the same.
func numbersIn(s string) []string {
	if m := profinetPort.FindStringSubmatch(s); m != nil {
		s = m[2] + "-" + m[1] // names have the slot first
	}
	if name := strings.TrimLeft(s, "0123456789."); name != "" && name[0]|0x20 == 'g' && strings.ContainsAny(name, "0123456789") {
		s = name
	}
	numbers := strings.FieldsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
	for i, n := range numbers {
		numbers[i] = strings.TrimLeft(n[:len(n)-1], "0") + n[len(n)-1:] // "0" is one too
	}
	return numbers
}

// numbersAgree says that two names end in one number and that the one with more
// of them has those of the other in their order, as "1/7" and "eth1/0/7" do.
func numbersAgree(a, b []string) bool {
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(a) == 0 || a[len(a)-1] != b[len(b)-1] {
		return false
	}
	for _, n := range b {
		if len(a) > 0 && a[0] == n {
			a = a[1:]
		}
	}
	return len(a) == 0
}

// dropShared leaves out every number whose interface another number also landed on.
// shared has the port IDs of these that a neighbor on another port can give: one that is
// only like a name of the interface, as "PortE2" is like "Port2", and one that two of them
// give, as "2" can be the name of an interface and the number of another.
func dropShared(d SNMPData, placed map[int]int) (alone map[int]int, shared []ID) {
	numbers := map[int][]int{} // by ifIndex
	for _, n := range slices.Sorted(maps.Keys(placed)) {
		numbers[placed[n]] = append(numbers[placed[n]], n)
	}
	alone = map[int]int{}
	for _, ifIndex := range slices.Sorted(maps.Keys(numbers)) {
		together := numbers[ifIndex]
		if len(together) == 1 {
			alone[together[0]] = ifIndex
			continue
		}
		given := map[string]int{}
		for _, n := range together {
			given[idText(d.LocPorts[n])]++
		}
		for _, n := range together {
			id := d.LocPorts[n]
			if like, whole := namesInterface(id, d.Interfaces[ifIndex]); like && (!whole || given[idText(id)] > 1) {
				shared = append(shared, id)
			}
		}
	}
	return alone, shared
}

// namesInterface reports whether a port ID is like a name of an interface, and whether it
// is one whole. A MAC is one whole or not at all.
func namesInterface(id ID, w WalkedInterface) (like, whole bool) {
	if mac, isMAC := id.MAC(PortSubtypeMAC); isMAC {
		return mac == w.MAC, true
	}
	return PortNamesMatch(id.Value, w.Name) || PortNamesMatch(id.Value, w.Descr), sameName(id.Value, w.Name) || sameName(id.Value, w.Descr)
}

// idText is what two port IDs that name one thing have in common.
func idText(id ID) string {
	if mac, isMAC := id.MAC(PortSubtypeMAC); isMAC {
		return mac
	}
	return foldASCII(strings.TrimSpace(id.Value))
}
