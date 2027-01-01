package mapping

import (
	"log/slog"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/netboxlabs/diode-sdk-go/diode"
)

const (
	oidEntAliasMappingIdent = ".1.3.6.1.2.1.47.1.3.2.1.2."
	// ifEntry.ifIndex column — values in entAliasMappingIdent
	// reference this column; the trailing component is the ifIndex
	// they map to. Stored WITHOUT a leading dot so the comparison
	// works against the normalized OID value (gosnmp ObjectIdentifier
	// values may or may not include the leading dot depending on
	// vendor / version).
	oidIfEntryIfIndexNoDot = "1.3.6.1.2.1.2.2.1.1."
)

// Cisco IOS / IOS-XE / NX-OS stack-style names that begin with a known
// physical-port type prefix followed by digits/0/digits (or digits/digits).
// Captures the leading member id.
var cisco3TupleRe = regexp.MustCompile(
	`^(?:Gi(?:gabitEthernet)?|Te(?:nGigE|nGigabitEthernet)?|Twe(?:ntyFiveGigE|ntyFiveGigabitEthernet)?|Fo(?:rtyGigE|rtyGigabitEthernet)?|Hu(?:ndredGigE|ndredGigabitEthernet)?|Tw(?:oGigabitEthernet)?|Fi(?:veGigabitEthernet)?|mGig|Fa(?:stEthernet)?|Et(?:hernet)?)(\d+)/\d+/\d+$`)

// Junos FPC pattern (xe-X/Y/Z, ge-X/Y/Z, et-X/Y/Z, mge-X/Y/Z, ...).
var junosFpcRe = regexp.MustCompile(`^[a-z]{2,4}-(\d+)/\d+/\d+$`)

// Aruba CX / HP/H3C Comware "X/Y/Z" numeric form (no alpha prefix).
var numeric3TupleRe = regexp.MustCompile(`^(\d+)/\d+/\d+$`)

// HP/H3C dashed long form.
var h3cDashRe = regexp.MustCompile(`^(?:Ten-GigabitEthernet|Forty-GigabitEthernet|Hundred-GigabitEthernet)(\d+)/\d+/\d+$`)

// Names that must route to master regardless of trailing digits.
//
// Do NOT add 2-tuple physical-port prefixes (e.g. "FastEthernet0/0").
// `strings.HasPrefix` would also swallow legitimate stack 3-tuple
// names like "FastEthernet0/0/0" (member 0, slot 0, port 0). Non-stack
// 2-tuple physical ports fail to parse a member id via cisco3TupleRe
// and routeInterface's fallback routes them to master anyway.
var masterOnlyPrefixes = []string{
	"Vlan", "Loopback", "Lo", "Port-channel", "Po",
	"Tunnel", "Tu", "BVI", "Bundle-Ether", "Null",
	"mgmt", "Management", "ManagementEthernet",
}

// ParseMemberID extracts the leading stack-member id from ifName per
// the vendor conventions listed in chassis_routing.go (Cisco IOS/IOS-XE
// stack 3-tuple incl. mGig families; Junos FPC; Aruba CX / Comware
// numeric 3-tuple; HP/H3C dashed long form). Returns ok=false for
// LAGs, SVIs, loopbacks, tunnels, BVIs, Bundle-Ether, Null, and mgmt
// interfaces — callers should route those to master.
func ParseMemberID(ifName string) (int, bool) {
	if ifName == "" {
		return 0, false
	}
	for _, p := range masterOnlyPrefixes {
		if strings.HasPrefix(ifName, p) {
			return 0, false
		}
	}
	// Strip subinterface suffix (e.g., "Gi2/0/1.100" -> "Gi2/0/1",
	// "xe-2/0/0.0" -> "xe-2/0/0") so the leading member id is reachable
	// by the parent-interface regexes below.
	name := ifName
	if idx := strings.LastIndexByte(name, '.'); idx > 0 {
		unit := name[idx+1:]
		allDigits := unit != "" && strings.IndexFunc(unit, func(r rune) bool {
			return r < '0' || r > '9'
		}) == -1
		if allDigits {
			name = name[:idx]
		}
	}
	for _, re := range []*regexp.Regexp{cisco3TupleRe, h3cDashRe, junosFpcRe, numeric3TupleRe} {
		if m := re.FindStringSubmatch(name); m != nil {
			if id, err := strconv.Atoi(m[1]); err == nil {
				return id, true
			}
		}
	}
	return 0, false
}

// chassisRouter answers "which member owns ifIndex N?" by combining
// the parsed inventory with entAliasMappingTable + an entPhysical
// containedIn chain walk. Falls back to ifName parsing when alias
// table data is missing for an ifIndex (see ParseMemberID).
type chassisRouter struct {
	inventory ChassisInventory
	// containedIn[entPhysicalIndex] = parent entPhysicalIndex (per RFC 6933).
	containedIn map[string]string
	// memberByEntIdx[entPhysicalIndex] = logical member id, only
	// populated for chassis rows that survived validation.
	memberByEntIdx map[string]int
	// droppedByEntIdx[entPhysicalIndex] = logical member id for chassis
	// rows that were dropped during validation. Used so that an alias-table
	// hit on a dropped chassis row returns the dropped id (triggering the
	// caller's skip-with-warn path) rather than falling through to
	// ParseMemberID which might mis-route the interface to master.
	droppedByEntIdx map[string]int
	// ifIndexToEnt[ifIndex] = entPhysicalIndex carrying that ifIndex.
	ifIndexToEnt map[int]string
	logger       *slog.Logger
}

// aliasRow is one parsed entAliasMappingTable row used to build the
// ifIndex -> entPhysicalIndex resolution. Captured BEFORE final
// resolution so multiple rows hitting the same ifIndex can be
// resolved deterministically (Go map iteration over `oids` is
// randomized).
type aliasRow struct {
	ent        string // entPhysicalIndex (string form, matches inventory keys)
	logicalIdx int    // entAliasLogicalIndexOrZero
	entInt     int    // entPhysicalIndex parsed as int for stable sort
}

func newChassisRouter(inv ChassisInventory, oids ObjectIDValueMap, logger *slog.Logger) *chassisRouter {
	r := &chassisRouter{
		inventory:       inv,
		containedIn:     map[string]string{},
		memberByEntIdx:  map[string]int{},
		droppedByEntIdx: map[string]int{},
		ifIndexToEnt:    map[int]string{},
		logger:          logger,
	}
	for _, m := range inv.Members {
		r.memberByEntIdx[m.EntPhysicalIndex] = m.ID
	}
	for ent, id := range inv.DroppedEntIndexes {
		r.droppedByEntIdx[ent] = id
	}

	// Collect ALL alias rows per ifIndex before resolution so the
	// final ifIndex -> entPhysicalIndex mapping is deterministic
	// regardless of Go's randomized `oids` iteration order. An ifIndex
	// CAN legitimately appear in multiple alias rows when the
	// underlying entity participates in multiple logical entities
	// (per-VRF / per-context views) or when a LAG ifIndex is exposed
	// against multiple physical member entries.
	candidates := map[int][]aliasRow{}

	for oid, v := range oids {
		if strings.HasPrefix(oid, oidEntPhysicalContainedIn) {
			ent := strings.TrimPrefix(oid, oidEntPhysicalContainedIn)
			r.containedIn[ent] = strings.TrimSpace(v.Value)
			continue
		}
		if strings.HasPrefix(oid, oidEntAliasMappingIdent) {
			suffix := strings.TrimPrefix(oid, oidEntAliasMappingIdent)
			parts := strings.SplitN(suffix, ".", 2)
			if len(parts) != 2 {
				continue // malformed: entAliasMappingTable is indexed by (phys, logical)
			}
			entIdx := parts[0]
			logicalIdx, err := strconv.Atoi(parts[1])
			if err != nil {
				continue
			}
			entInt, err := strconv.Atoi(entIdx)
			if err != nil {
				continue
			}
			// Normalize the value by stripping any leading dot —
			// gosnmp's ObjectIdentifier rendering varies. Also skip
			// non-ifIndex VariablePointer values (e.g. ifAlias, ifDescr).
			val := strings.TrimPrefix(strings.TrimSpace(v.Value), ".")
			if !strings.HasPrefix(val, oidIfEntryIfIndexNoDot) {
				continue
			}
			ifIdxStr := strings.TrimPrefix(val, oidIfEntryIfIndexNoDot)
			ifIdx, err := strconv.Atoi(ifIdxStr)
			if err != nil {
				continue
			}
			candidates[ifIdx] = append(candidates[ifIdx], aliasRow{
				ent:        entIdx,
				logicalIdx: logicalIdx,
				entInt:     entInt,
			})
		}
	}

	// Resolve each ifIndex to a single entPhysicalIndex with a
	// deterministic precedence:
	//   1. Prefer rows where entAliasLogicalIndexOrZero != 0. RFC 6933
	//      defines non-zero rows as the per-logical-entity mapping
	//      carrying explicit context, taking precedence over the
	//      zero-indexed "default mapping in the absence of any
	//      logical entity". When both kinds of rows resolve to the
	//      same ifIndex, the logical-entity row is the authoritative
	//      view of which physical component owns the interface.
	//   2. Among non-zero rows, prefer the LOWEST logical index — this
	//      keeps the resolution stable when several per-entity rows
	//      compete (rare in practice; defensive).
	//   3. Final tiebreaker: lowest entPhysicalIndex. Matches the
	//      lowest-id master-pinning convention used elsewhere and
	//      keeps the resolution stable across re-runs.
	for ifIdx, rows := range candidates {
		slices.SortFunc(rows, func(a, b aliasRow) int {
			aZero := 1
			if a.logicalIdx == 0 {
				aZero = 0
			}
			bZero := 1
			if b.logicalIdx == 0 {
				bZero = 0
			}
			if aZero != bZero {
				// Non-zero (aZero=1 / bZero=1) should sort FIRST.
				return bZero - aZero
			}
			if a.logicalIdx != b.logicalIdx {
				return a.logicalIdx - b.logicalIdx
			}
			return a.entInt - b.entInt
		})
		r.ifIndexToEnt[ifIdx] = rows[0].ent
	}
	return r
}

// routeIfIndex returns the owning member id for ifIndex via
// entAliasMappingTable + containedIn chain walk. Returns ok=false
// when the alias table doesn't cover ifIndex OR the chain doesn't
// terminate at an inventoried chassis row.
func (r *chassisRouter) routeIfIndex(ifIndex int) (int, bool) {
	ent, ok := r.ifIndexToEnt[ifIndex]
	if !ok {
		return 0, false
	}
	// Bounded walk: at most 32 hops up the containedIn chain.
	for hop := 0; hop < 32; hop++ {
		if id, isMember := r.memberByEntIdx[ent]; isMember {
			return id, true
		}
		// Also surface dropped chassis rows so the caller's skip-with-warn
		// path fires instead of falling through to ParseMemberID.
		if id, isDropped := r.droppedByEntIdx[ent]; isDropped {
			return id, true
		}
		parent, has := r.containedIn[ent]
		if !has || parent == "" || parent == "0" || parent == ent {
			return 0, false
		}
		ent = parent
	}
	return 0, false
}

// StackPlaces is what a read tells of the members of a stack, and of which of
// them its interfaces are on.
type StackPlaces struct {
	// Members tells which member each device is. A device that is no stack is
	// one when it lists a chassis.
	Members map[*diode.Device]StackMember
	// Placed holds the names of the interfaces that entAliasMappingTable or their
	// name puts on a member. One that several share can be in Unplaced too.
	Placed map[string]bool
	// Unplaced holds, by name, those that neither does. TranslateAsStack leaves
	// them on the stack's own device.
	Unplaced map[string]Unplaced
}

// Unplaced is what the name of an interface that nothing puts on a member tells
// of it.
type Unplaced int

const (
	// Untold is a name without the number of another member, or one of a stack
	// of which the table puts no interface on a member.
	Untold Unplaced = iota + 1
	// Astray is a name with the number of another member. Some devices list a
	// port in the table only while an optic is in it.
	Astray
	// Absent is a name with the number of a member that is not there: the read
	// lists others, puts ports on the one it lists, or has a row without a
	// serial number for it. Some devices list a member's ports before it joins.
	Absent
	// Unlisted is a name with the number of a member the read does not list, when
	// it tells no more than that. The ports of one that joins can be listed
	// before its chassis is.
	Unlisted
)

// StackMember is the member of a stack a device is.
type StackMember struct {
	// Number is the member's number.
	Number int
	// First tells that it is the member with the lowest number of those the read
	// lists, whose device goes by the stack's own name.
	First bool
	// Serial is the serial number of its chassis.
	Serial string
}

// StackPlacesFrom tells how TranslateAsStack got from oids to entities.
func StackPlacesFrom(entities []diode.Entity, oids ObjectIDValueMap, ifIndexByIface map[*diode.Interface]int) StackPlaces {
	log := slog.New(slog.DiscardHandler) // TranslateAsStack logged what these find wrong
	inv := extractInventory(oids, log)
	router := newChassisRouter(inv, oids, log)
	members := MemberDevicesFromEntities(entities, &inv)

	places := StackPlaces{Members: map[*diode.Device]StackMember{}, Placed: map[string]bool{}, Unplaced: map[string]Unplaced{}}
	for i, m := range inv.Members {
		places.Members[members[m.ID]] = StackMember{Number: m.ID, First: i == 0, Serial: m.Serial}
	}
	isMember := func(id int) bool {
		return slices.ContainsFunc(inv.Members, func(m ChassisMember) bool { return m.ID == id })
	}
	mapped := false
	for iface, ifIndex := range ifIndexByIface {
		name := iface.GetName()
		if id, inTable := router.routeIfIndex(ifIndex); inTable && isMember(id) {
			mapped, places.Placed[name] = true, true
		} else if id, named := ParseMemberID(name); named && isMember(id) {
			places.Placed[name] = true
		} else {
			places.Unplaced[name] = Untold
		}
	}
	for name := range places.Unplaced {
		switch id := leadingNumber(name); {
		case id == 0:
		case !isMember(id) && (mapped || inv.IsStack() || inv.Vacant[id]):
			places.Unplaced[name] = Absent
		case !isMember(id):
			places.Unplaced[name] = Unlisted
		case mapped && id != inv.Members[0].ID:
			places.Unplaced[name] = Astray
		}
	}
	return places
}

// leadingNumber gives the number a port's name begins with, or 0: the 2 of
// "FiftyGigE2/1/0/1" and of "2:1", names ParseMemberID does not read.
func leadingNumber(ifName string) int {
	end := strings.IndexAny(ifName, "/:")
	if end < 0 {
		return 0
	}
	head := ifName[:end]
	n, _ := strconv.Atoi(head[len(strings.TrimRight(head, "0123456789")):])
	return n
}
