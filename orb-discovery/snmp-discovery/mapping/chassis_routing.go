package mapping

import (
	"log/slog"
	"maps"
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

// memberPortRe reads the member from the name of a port, where it is the first
// number: after a type, if there is one, come three numbers ("Gi2/0/24", "xe-2/0/1",
// "10GE2/0/1", "2/1/24"), or four in a chassis with slots ("Te2/1/0/5"). A space can
// follow an Ethernet type ("fortyGigE 2/24/1"), or the types NI, GNI and XNI with words
// before them ("Switch NI 2/1/4"). After any other word and a space the numbers can be
// those of the port at the far end ("uplink 3/0/1").
// The lane of a split port has a number more ("Hu2/6/0/1/1"), a letter ("2/2/4A") or a
// number after a colon ("et-1/0/1:0"). Last is the number of a subinterface.
var memberPortRe = regexp.MustCompile(`^(?:\d*[A-Za-z][A-Za-z-]*|\d*[A-Za-z-]*(?i:ethernet|gige) |(?:[A-Za-z][\w-]* )+[GX]?NI (?:VFL )?)?(\d+)(?:/\d+){2,4}[A-Z]?(?::\d+)?(?:\.\d+)?$`)

// Names that must route to master regardless of trailing digits.
//
// Do NOT add 2-tuple physical-port prefixes (e.g. "FastEthernet0/0").
// `strings.HasPrefix` would also swallow legitimate stack 3-tuple
// names like "FastEthernet0/0/0" (member 0, slot 0, port 0). Non-stack
// 2-tuple physical ports fail to parse a member id via memberPortRe
// and TranslateAsStack routes them to master anyway.
var masterOnlyPrefixes = []string{
	"Vlan", "Loopback", "Lo", "Port-channel", "Po",
	"Tunnel", "Tu", "BVI", "Bundle-Ether", "Null",
	"mgmt", "Management", "ManagementEthernet", "MEth0/",
}

// ParseMemberID extracts the stack-member id from ifName, the name of a
// physical port or of a subinterface or lane of one (see memberPortRe).
// Returns ok=false for names of two numbers or fewer, LAGs, SVIs,
// loopbacks, tunnels, BVIs, Bundle-Ether, Null, and mgmt interfaces —
// callers should route those to master. The id can be no member's, as in the
// name of a FEX port ("Gi101/1/0/1"): callers should route these to master too.
func ParseMemberID(ifName string) (int, bool) {
	for _, p := range masterOnlyPrefixes {
		if strings.HasPrefix(ifName, p) {
			return 0, false
		}
	}
	m := memberPortRe.FindStringSubmatch(ifName)
	if m == nil {
		return 0, false
	}
	id, err := strconv.Atoi(m[1])
	return id, err == nil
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
			if err != nil || ifIdx <= 0 {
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
		// One of several units, such as a management port or a LAG, is not
		// on a dropped one when another is a member.
		if _, isMember, ok := r.chassisOf(rows[0].ent); ok && !isMember {
			onMember := slices.IndexFunc(rows, func(row aliasRow) bool {
				_, isMember, _ := r.chassisOf(row.ent)
				return isMember
			})
			r.ifIndexToEnt[ifIdx] = rows[max(onMember, 0)].ent
		}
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
	id, _, ok := r.chassisOf(ent)
	return id, ok
}

// chassisOf walks the containedIn chain from ent to an inventoried chassis
// row. It gives its id, and whether it is that of a member or a dropped one.
func (r *chassisRouter) chassisOf(ent string) (id int, isMember, ok bool) {
	// Bounded walk: at most 32 hops up the containedIn chain.
	for hop := 0; hop < 32; hop++ {
		if id, isMember := r.memberByEntIdx[ent]; isMember {
			return id, true, true
		}
		// Also surface dropped chassis rows so the caller's skip-with-warn
		// path fires instead of falling through to ParseMemberID.
		if id, isDropped := r.droppedByEntIdx[ent]; isDropped {
			return id, false, true
		}
		parent, has := r.containedIn[ent]
		if !has || parent == "" || parent == "0" || parent == ent {
			return 0, false, false
		}
		ent = parent
	}
	return 0, false, false
}

// withoutPortsOf leaves the interfaces of units out of entities, with one warning for
// each unit, and gives the numbers of the units the others are on. The addresses on an
// interface that is left out go with it, even as the primary address of the device. It
// has no device then: nothing that is sent may name it.
//
// The unit of an interface is that of the chassis entAliasMappingTable puts it on, which
// needs no name, or else that of its port, or else the one in its name. It can be that of
// no member.
func (r *chassisRouter) withoutPortsOf(units map[int]struct{}, entities []diode.Entity, ifIndexByIface map[*diode.Interface]int) ([]diode.Entity, map[*diode.Interface]int) {
	ifaces := map[*diode.Interface]struct{}{}
	for _, e := range entities {
		if iface := interfaceOf(e); iface != nil {
			ifaces[iface] = struct{}{}
		}
	}
	// By name, which puts a port before its subinterfaces.
	byName := func(a, b *diode.Interface) int { return strings.Compare(strDeref(a.Name), strDeref(b.Name)) }

	const none = -1
	isOut := func(unit int) bool { _, listed := units[unit]; return listed }
	// Of several ports with one name, a subinterface goes with one that is sent, and with
	// the one of the lowest unit.
	isBefore := func(a, b int) bool { return isOut(b) && !isOut(a) || isOut(a) == isOut(b) && a < b }
	unitOf, ports, count := map[*diode.Interface]int{}, map[string]int{}, map[int]int{}
	for _, iface := range slices.SortedFunc(maps.Keys(ifaces), byName) {
		name := strDeref(iface.Name)
		port, hasPort := ports[ExtractParentInterfaceName(name)]
		unit, ok := r.routeIfIndex(ifIndexByIface[iface])
		if !ok && hasPort {
			unit, ok = port, true
		} else if !ok {
			unit, ok = ParseMemberID(name)
		}
		if !ok {
			unit = none
		}
		if other, seen := ports[name]; name != "" && (!seen || isBefore(unit, other)) {
			ports[name] = unit
		}
		if isOut(unit) {
			count[unit]++
			iface.Device = nil
			r.logger.Debug("interface of a dropped chassis row skipped", "ifName", name, "member_id", unit)
			continue
		}
		unitOf[iface] = unit
		if hasPort && isOut(port) {
			iface.Parent = nil
		}
	}
	for _, unit := range slices.Sorted(maps.Keys(count)) {
		r.logger.Warn("interfaces of a dropped chassis row skipped", "member_id", unit, "interfaces", count[unit])
	}

	device := CurrentDeviceFrom(entities)
	sent := make([]diode.Entity, 0, len(entities))
	for _, e := range entities {
		iface := interfaceOf(e)
		if _, kept := unitOf[iface]; kept || iface == nil {
			sent = append(sent, e)
		} else if ip, isIP := e.(*diode.IPAddress); isIP {
			unsetPrimary(device, ip)
		}
	}
	return sent, unitOf
}

// unsetPrimary keeps device from naming ip as a primary address of its own.
func unsetPrimary(device *diode.Device, ip *diode.IPAddress) {
	for _, primary := range []**diode.IPAddress{&device.PrimaryIp4, &device.PrimaryIp6} {
		if *primary != nil && strDeref((*primary).Address) == strDeref(ip.Address) {
			*primary = nil
		}
	}
}
