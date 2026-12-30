package neighbors

import (
	"cmp"
	"encoding/hex"
	"iter"
	"slices"
	"strconv"
	"strings"
)

const (
	lldpLocalPrefix  = "1.0.8802.1.1.2.1.3."
	lldpRemotePrefix = "1.0.8802.1.1.2.1.4.1.1."

	oidSysName     = "1.3.6.1.2.1.1.5.0"
	oidIfDescr     = "1.3.6.1.2.1.2.2.1.2."
	oidIfPhysAddr  = "1.3.6.1.2.1.2.2.1.6."
	oidIfName      = "1.3.6.1.2.1.31.1.1.1.1."
	oidBasePortIdx = "1.3.6.1.2.1.17.1.4.1.2."

	// LLDP caps a chassis ID, a port ID, a system name and a port description
	// at 255 octets, and SNMP caps sysName: a longer value is left out. Walked
	// octet strings arrive here as their bytes, so len counts octets.
	maxValueOctets = 255
)

// LLDPTables gives the objects of LLDP-MIB that the neighbor pass reads, by the
// table whose rows they share: the device's own chassis ID, its ports
// (lldpLocPortTable) and its neighbors (lldpRemTable).
func LLDPTables() [][]string {
	const own, remote = "." + lldpLocalPrefix, "." + lldpRemotePrefix
	return [][]string{
		{own + "1", own + "2"},
		{own + "7.1.2", own + "7.1.3"},
		{remote + "4", remote + "5", remote + "6", remote + "7", remote + "8", remote + "9"},
	}
}

// LLDPObjectIDs are the objects of the neighbor pass, with the size of each
// index. sysName says which device answered: the pass reads it last.
func LLDPObjectIDs() map[string]int {
	ids := map[string]int{"." + oidSysName: 1}
	for i, table := range LLDPTables() {
		for _, column := range table {
			ids[column] = []int{1, 1, 3}[i]
		}
	}
	return ids
}

// RemoteTable is the object ID of LLDP-MIB's remote table, lldpRemTable,
// whose rows MaxRemoteRows bounds.
const RemoteTable = ".1.0.8802.1.1.2.1.4.1"

// MaxRemoteRows is the most LLDP remote rows a read may hand to the store.
// Matching runs under the policy's one lock, and every Put that reaches a
// record cleans its rows again, so a device that sends more is read as one
// whose neighbors were not read.
const MaxRemoteRows = 10000

// WalkedInterface is what the device pass reads of one interface.
type WalkedInterface struct{ Descr, Name, MAC string }

// RemRow is one LLDP neighbor report.
type RemRow struct {
	Index      string // the whole index as walked, time mark included
	PortNum    int
	HasPortNum bool // false when the index does not have three numeric parts
	Chassis    *ID
	Port       *ID
	PortDesc   string
	SysName    string
}

// SNMPData is what neighbor matching needs from one device's walk.
type SNMPData struct {
	SysName    string
	Interfaces map[int]WalkedInterface // by ifIndex
	BasePorts  map[int]int             // bridge port -> ifIndex
	LocChassis *ID
	LocPorts   map[int]ID // own port ID by lldpLocPortNum
	Rem        []RemRow   // sorted by Index
}

// LLDPAnswered reports whether the device returned its own chassis ID or any neighbor row.
func (d SNMPData) LLDPAnswered() bool {
	return d.LocChassis != nil || len(d.Rem) > 0
}

// idParts is an ID read as two columns, either of which may be missing.
type idParts struct{ subtype, value string }

// id is the ID the columns give, or nil when they give none. macSubtype is the
// subtype of a MAC address.
func (p idParts) id(macSubtype int) *ID {
	if p.value == "" {
		return nil
	}
	sub := 0
	if p.subtype != "" {
		n, ok := atoiStrict(p.subtype)
		if !ok {
			return nil
		}
		sub = n
	}
	id := ID{Subtype: sub, Value: p.value}.withoutFinalNUL(macSubtype)
	return &id
}

// heard is id for an ID a neighbor sent. LLDP sends no ID without its subtype,
// so one the walk has no subtype for was read in part, and is left out: its
// text may be a description someone typed on the far port.
func (p idParts) heard(macSubtype int) *ID {
	if p.subtype == "" {
		return nil
	}
	return p.id(macSubtype)
}

type remParts struct {
	chassis, port    idParts
	portDesc, sysNam string
}

// trimText cleans device text like the mapper does: NULs removed, then spaces,
// tabs and line ends trimmed.
func trimText(s string) string {
	return strings.Trim(strings.ReplaceAll(s, "\x00", ""), " \t\r\n")
}

// atoiStrict parses a non-negative decimal number made of digits only.
func atoiStrict(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// ParseSNMP picks what neighbor matching needs out of walked values.
// Keys are OIDs with or without a leading dot. It never panics on a key or
// value it cannot read: that entry is left out.
func ParseSNMP(values iter.Seq2[string, string]) SNMPData {
	d := SNMPData{
		Interfaces: map[int]WalkedInterface{},
		BasePorts:  map[int]int{},
		LocPorts:   map[int]ID{},
	}
	var locChassis idParts
	locPorts := map[int]idParts{}
	rem := map[string]*remParts{}

	for key, val := range values {
		oid := strings.TrimPrefix(key, ".")
		if oid == oidSysName {
			if len(val) <= maxValueOctets {
				d.SysName = trimText(val)
			}
			continue
		}
		if rest, ok := strings.CutPrefix(oid, lldpLocalPrefix); ok {
			parseLocal(rest, val, &locChassis, locPorts)
			continue
		}
		if rest, ok := strings.CutPrefix(oid, lldpRemotePrefix); ok {
			parseRemote(rest, val, rem)
			continue
		}
		parseInterface(&d, oid, val)
	}

	d.LocChassis = locChassis.id(ChassisSubtypeMAC)
	for num, p := range locPorts {
		if id := p.id(PortSubtypeMAC); id != nil {
			d.LocPorts[num] = *id
		}
	}
	for idx, p := range rem {
		row := RemRow{
			Index:    idx,
			Chassis:  p.chassis.heard(ChassisSubtypeMAC),
			Port:     p.port.heard(PortSubtypeMAC),
			PortDesc: p.portDesc,
			SysName:  p.sysNam,
		}
		if parts := strings.Split(idx, "."); len(parts) == 3 {
			_, okMark := atoiStrict(parts[0])
			num, okPort := atoiStrict(parts[1])
			_, okRem := atoiStrict(parts[2])
			if okMark && okPort && okRem {
				row.PortNum, row.HasPortNum = num, true
			}
		}
		d.Rem = append(d.Rem, row)
	}
	slices.SortFunc(d.Rem, func(a, b RemRow) int { return CompareIndex(a.Index, b.Index) })
	return d
}

func parseLocal(rest, val string, chassis *idParts, ports map[int]idParts) {
	switch rest {
	case "1.0":
		chassis.subtype = val
	case "2.0":
		if len(val) <= maxValueOctets {
			chassis.value = val
		}
	default:
		col, ok := strings.CutPrefix(rest, "7.1.")
		if !ok {
			return
		}
		colNum, idx, ok := strings.Cut(col, ".")
		if !ok {
			return
		}
		num, ok := atoiStrict(idx)
		if !ok {
			return
		}
		p := ports[num]
		switch colNum {
		case "2":
			p.subtype = val
		case "3":
			if len(val) > maxValueOctets {
				return
			}
			p.value = val
		default:
			return
		}
		ports[num] = p
	}
}

func parseRemote(rest, val string, rows map[string]*remParts) {
	col, idx, ok := strings.Cut(rest, ".")
	if !ok || idx == "" {
		return
	}
	switch col {
	case "4", "6":
	case "5", "7", "8", "9":
		if len(val) > maxValueOctets {
			return
		}
	default:
		return
	}
	p := rows[idx]
	if p == nil {
		p = &remParts{}
		rows[idx] = p
	}
	switch col {
	case "4":
		p.chassis.subtype = val
	case "5":
		p.chassis.value = val
	case "6":
		p.port.subtype = val
	case "7":
		p.port.value = val
	case "8":
		p.portDesc = trimText(val)
	case "9":
		p.sysNam = trimText(val)
	}
}

func parseInterface(d *SNMPData, oid, val string) {
	for _, c := range []struct {
		prefix string
		set    func(idx int)
	}{
		{oidIfDescr, func(i int) { w := d.Interfaces[i]; w.Descr = trimText(val); d.Interfaces[i] = w }},
		{oidIfName, func(i int) { w := d.Interfaces[i]; w.Name = trimText(val); d.Interfaces[i] = w }},
		{oidIfPhysAddr, func(i int) { w := d.Interfaces[i]; w.MAC = physAddr(val); d.Interfaces[i] = w }},
		{oidBasePortIdx, func(i int) {
			if n, ok := atoiStrict(val); ok && n > 0 { // some agents give every port 0, which is no ifIndex
				d.BasePorts[i] = n
			}
		}},
	} {
		rest, ok := strings.CutPrefix(oid, c.prefix)
		if !ok {
			continue
		}
		if idx, ok := atoiStrict(rest); ok {
			c.set(idx)
		}
		return
	}
}

// physAddr renders a six-byte address as 12 hex digits; all-zero or any other
// length is no address.
func physAddr(raw string) string {
	if len(raw) != 6 {
		return ""
	}
	mac := hex.EncodeToString([]byte(raw))
	if mac == zeroMACText {
		return ""
	}
	return mac
}

// CompareIndex orders indexes, or whole object IDs, part by part, numerically
// where both parts are numbers, so the order matches a walk: 0.9.1 before 0.10.1.
func CompareIndex(a, b string) int {
	ap, bp := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		an, aok := atoiStrict(ap[i])
		bn, bok := atoiStrict(bp[i])
		var c int
		if aok && bok {
			c = cmp.Compare(an, bn)
		} else {
			c = strings.Compare(ap[i], bp[i])
		}
		if c != 0 {
			return c
		}
	}
	return len(ap) - len(bp)
}
