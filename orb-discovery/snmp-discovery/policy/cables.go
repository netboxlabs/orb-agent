package policy

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/netboxlabs/diode-sdk-go/diode"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/mapping"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/neighbors"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/snmp"
)

const (
	neighborWalkFailedMsg = "neighbor walk failed; the device is sent without cables"
	neighborReadFailedMsg = "neighbor data could not be read; the device is sent without cables"
	neighborOverLimitMsg  = "neighbor table over the row limit; the device is sent without cables"
	cablesMsg             = "cables"
	cableOnOneEndMsg      = "cable on one end's word"
	neighborNoCableMsg    = "neighbor without a cable"
	cablesNotAcceptedMsg  = "cables not accepted"
	cableStepFailedMsg    = "cable step failed; the device was sent without cables"
	portsMovedMsg         = "stack ports may be on another member's device; no cable is sent on them"
	readsDoNotPauseMsg    = "the policy's reads do not pause; no cable is sent until they do"

	oidSysName          = ".1.3.6.1.2.1.1.5.0"
	oidIfDescr          = ".1.3.6.1.2.1.2.2.1.2"
	oidBasePortIfIndex  = ".1.3.6.1.2.1.17.1.4.1.2"
	oidEntPhysicalClass = ".1.3.6.1.2.1.47.1.1.1.1.5"
)

// tableGroup is the tables the cables need of one MIB, whose rows describe the
// same things.
type tableGroup struct {
	tables  []string
	inStack string   // one more table, which matters only in a stack
	others  []string // the crawl's other tables of the MIB: a row of one tells that the agent serves it
}

// portTables are the tables a port's device, name, type and MAC come from.
var portTables = []tableGroup{
	{
		tables: []string{
			oidEntPhysicalClass,          // which tells a stack
			".1.3.6.1.2.1.47.1.1.1.1.4",  // entPhysicalContainedIn
			".1.3.6.1.2.1.47.1.1.1.1.6",  // entPhysicalParentRelPos
			".1.3.6.1.2.1.47.1.1.1.1.7",  // entPhysicalName
			".1.3.6.1.2.1.47.1.1.1.1.11", // entPhysicalSerialNum
		},
		inStack: ".1.3.6.1.2.1.47.1.3.2.1.2", // entAliasMappingIdentifier
		others: []string{
			".1.3.6.1.2.1.47.1.1.1.1.2",  // entPhysicalDescr
			".1.3.6.1.2.1.47.1.1.1.1.3",  // entPhysicalVendorType
			".1.3.6.1.2.1.47.1.1.1.1.13", // entPhysicalModelName
			".1.3.6.1.2.1.47.1.1.1.1.15", // entPhysicalAssetID
			".1.3.6.1.2.1.47.1.3.2.1.2",  // entAliasMappingIdentifier
		},
	},
	{
		tables: []string{
			oidIfDescr,
			".1.3.6.1.2.1.2.2.1.3",    // ifType, which tells a sub-interface from its port
			".1.3.6.1.2.1.2.2.1.6",    // ifPhysAddress
			".1.3.6.1.2.1.31.1.1.1.1", // ifName
		},
	},
}

// bridgePorts tells how to read some LLDP port numbers (see walkNeighbors).
var bridgePorts = tableGroup{
	tables: []string{oidBasePortIfIndex},
	others: []string{
		".1.3.6.1.2.1.17.7.1.4.3.1.1", // dot1qVlanStaticName
		".1.3.6.1.2.1.17.7.1.4.5.1.1", // dot1qPvid
	},
}

// crawlFirst is what the crawl reads ahead of its other tables: the device's
// name, which it reads again at its end to tell another device that took the
// address over, and the first table of each tableGroup, so that a MIB that leaves
// the agent during the crawl has left rows to tell by.
var crawlFirst = []string{oidSysName, oidEntPhysicalClass, oidBasePortIfIndex, oidIfDescr}

// tableInDoubt is a table that may miss rows the device has.
type tableInDoubt struct {
	oid  string
	rows map[string]string // as the crawl read them
	last string            // the last row of its group, when the crawl can tell it
}

// firstInDoubt is what to read again when no other table tells whether the first
// one of the group is whole. A MIB that is gone gives no rows, as one the device
// never had. So where this one has none and another of the MIB has some, that one
// comes before it and after it: read again, it tells that the MIB is there.
func (g tableGroup) firstInDoubt(oids mapping.ObjectIDValueMap) []tableInDoubt {
	first := tableInDoubt{oid: g.tables[0], rows: rowsOf(oids, g.tables[0])}
	if len(first.rows) == 0 {
		for _, table := range g.others {
			if rows := rowsOf(oids, table); len(rows) > 0 {
				other := tableInDoubt{oid: table, rows: rows}
				return []tableInDoubt{other, first, other}
			}
		}
	}
	return []tableInDoubt{first}
}

// tablesInDoubt gives the tables of portTables that may miss rows the device
// has. An SNMP error ends a table, as inPart, and so does a row the agent gives
// again, as repeated. The exit of the process that serves a MIB ends one too, and
// no request sees that. Either way the last rows are missing, so a table is in
// doubt when it lacks the last row of its group, and each is when none of them
// ended as it should. One that lacks another row is not: that interface came up or
// went away during the walk (see mapping.NamedOtherwise). In a stack, or what a
// second read may show to be one, the map from entities to interfaces always is: no
// other table has its rows. Of a group without a row the first table is, since the
// MIB may be back.
//
// Some tables never have a row, and a MIB that is gone has none. So one that has
// some comes ahead of those and after them (see firstInDoubt). The error is set
// when a group has none after an SNMP error.
func tablesInDoubt(oids mapping.ObjectIDValueMap, inPart, repeated []string) ([]tableInDoubt, error) {
	var doubt []tableInDoubt
	for _, g := range portTables {
		rows := map[string]map[string]string{}
		var errored, last string
		ended := false // one of its tables has rows and ended as it should
		for _, table := range g.tables {
			rows[table] = rowsOf(oids, table)
			if slices.Contains(inPart, table) {
				errored = table
			} else if len(rows[table]) > 0 && !slices.Contains(repeated, table) {
				ended = true
			}
			for index := range rows[table] {
				if neighbors.CompareIndex(index, last) > 0 {
					last = index
				}
			}
		}
		withRows := slices.IndexFunc(g.tables, func(table string) bool { return len(rows[table]) > 0 })
		switch {
		case withRows < 0 && errored != "":
			return nil, fmt.Errorf("an SNMP error ended %s before its first row", errored)
		case withRows < 0:
			doubt = append(doubt, g.firstInDoubt(oids)...)
			continue
		}

		again := slices.DeleteFunc(slices.Clone(g.tables), func(table string) bool {
			_, reached := rows[table][last]
			return ended && reached
		})
		// A MIB that leaves the agent and comes back cuts one table. So with rows in
		// each, and none ended by an error, one at least is whole and tells the last.
		if !ended || errored != "" || slices.ContainsFunc(g.tables, func(table string) bool { return len(rows[table]) == 0 }) {
			last = ""
		}
		if g.inStack != "" && (chassisIn(rows[oidEntPhysicalClass]) > 1 || last != "" && slices.Contains(again, oidEntPhysicalClass)) {
			again = append(again, g.inStack)
			rows[g.inStack] = rowsOf(oids, g.inStack)
		}
		if slices.ContainsFunc(again, func(table string) bool { return len(rows[table]) == 0 }) {
			again = append(slices.Insert(again, 0, g.tables[withRows]), g.tables[withRows])
		}
		for _, table := range again {
			d := tableInDoubt{table, rows[table], last}
			if table == g.inStack {
				d.last = ""
			}
			doubt = append(doubt, d)
		}
	}
	return doubt, nil
}

// settledBy reports whether a second read, which gave other rows than the crawl,
// tells those of the table: it got to the last row of the group. Then the MIB is
// back, or interfaces came up during the crawl, as sessions do on an access router
// at any time; some may be gone too. A row that changed may be another interface's
// by now, and tells nothing.
func (t tableInDoubt) settledBy(again map[string]string) bool {
	reached := false
	for index, value := range again {
		if crawled, ok := t.rows[index]; ok && crawled != value {
			return false
		}
		reached = reached || neighbors.CompareIndex(index, t.last) >= 0
	}
	return reached && t.last != ""
}

// shortColumns gives the columns of the neighbor pass that lack the last row of
// their table and are not among again, those read twice. Each is a walk of its
// own, which ends early, and without an error, when the process that serves LLDP
// leaves the agent. What a column no longer says can be all that keeps a cable off
// a port, such as the port's own ID or the neighbor's name. Of a table without a
// row only the first column is given, since a device may hear no neighbor, and of
// a device without any row none.
func shortColumns(lldp mapping.ObjectIDValueMap, again map[string]bool) []tableInDoubt {
	var doubt []tableInDoubt
	answered := false
	for _, columns := range neighbors.LLDPTables() {
		rows, last := map[string]map[string]string{}, "0" // no row comes before it
		empty := true
		for _, column := range columns {
			rows[column] = rowsOf(lldp, column)
			for index := range rows[column] {
				empty = false
				if neighbors.CompareIndex(index, last) > 0 {
					last = index
				}
			}
		}
		answered = answered || !empty
		if empty {
			columns = columns[:1]
		}
		for _, column := range columns {
			if _, reached := rows[column][last]; !reached && !again[column] {
				doubt = append(doubt, tableInDoubt{oid: column, rows: rows[column], last: last})
			}
		}
	}
	if !answered {
		return nil
	}
	return doubt
}

// rowsOf gives the values of one table by row.
func rowsOf(oids mapping.ObjectIDValueMap, table string) map[string]string {
	rows := map[string]string{}
	for oid, v := range oids {
		if index, in := strings.CutPrefix(oid, table+"."); in {
			rows[index] = v.Value
		}
	}
	return rows
}

// chassisIn counts the chassis among the rows of entPhysicalClass.
func chassisIn(classes map[string]string) int {
	n := 0
	for _, class := range classes {
		if strings.TrimSpace(class) == "3" {
			n++
		}
	}
	return n
}

// portsReadWhole is false, with a warning, when the crawl may miss rows of
// portTables or have some of another device: a port could then be sent under
// another name, or on another member of a stack, and its cable would stay there.
// It reads the tables in doubt again and adds to oids the rows the crawl missed
// (see readAgain). err is set only when the policy stopped.
func (r *Runner) portsReadWhole(ctx context.Context, log *slog.Logger, host *snmp.Host, sizes map[string]int, oids mapping.ObjectIDValueMap) (whole bool, err error) {
	doubt, failed := tablesInDoubt(oids, host.InPart(), host.Repeated())
	if changed := host.Changed(); changed != nil {
		failed = changed // no table of another device tells about this one's
	}
	if failed == nil && len(doubt) > 0 {
		res, err := r.walkAside(ctx, log, func(ctx context.Context) (mapping.ObjectIDValueMap, error) {
			return readAgain(ctx, host, sizes, doubt)
		})
		if err != nil {
			return false, err
		}
		failed = res.err
		maps.Copy(oids, res.oids)
	}
	if failed != nil {
		warnFailed(log, neighborReadFailedMsg, failed)
	}
	return failed == nil, nil
}

// readAgain reads the tables in doubt again, each with the index size sizes gives
// it, and gives the rows the crawl missed. It fails when that does not settle one.
func readAgain(ctx context.Context, host *snmp.Host, sizes map[string]int, doubt []tableInDoubt) (mapping.ObjectIDValueMap, error) {
	missed := mapping.ObjectIDValueMap{}
	for _, table := range doubt {
		rows, err := host.WalkAgain(ctx, table.oid, sizes[table.oid])
		if err != nil {
			return nil, fmt.Errorf("a second read of %s: %w", table.oid, err)
		}
		given := rowsOf(rows, table.oid)
		if maps.Equal(table.rows, given) {
			continue // nothing to add, whoever answered
		}
		if err := host.Changed(); err != nil {
			return nil, fmt.Errorf("a second read of %s: %w", table.oid, err)
		}
		if !table.settledBy(given) {
			return nil, fmt.Errorf("a second read of %s gave other rows", table.oid)
		}
		maps.Copy(missed, rows)
	}
	return missed, nil
}

// walkAside runs a walk the device does not depend on, with half the time left:
// a device slow to answer it still leaves the crawl time to send what it already
// read. err is set only when the policy stopped.
func (r *Runner) walkAside(ctx context.Context, log *slog.Logger, walk func(context.Context) (mapping.ObjectIDValueMap, error)) (res walkResult, err error) {
	walkCtx := ctx
	if deadline, has := ctx.Deadline(); has {
		var cancel context.CancelFunc
		walkCtx, cancel = context.WithTimeout(ctx, time.Until(deadline)/2)
		defer cancel()
	}

	handoff := newWalkHandoff(log)
	startWalk(func() {
		defer sendWalkPanic(handoff)
		out, err := walk(walkCtx)
		handoff.deliver(walkResult{out, err})
	})

	select {
	case <-walkCtx.Done():
		handoff.abandon()
		res.err = context.Cause(walkCtx)
	case res = <-handoff.ch:
	}
	if r.ctx.Err() != nil {
		handoff.logUnread(res)
		return walkResult{}, context.Cause(r.ctx)
	}
	return res, nil
}

// warnFailed logs err as a warning, with its stack when it is a panic.
func warnFailed(log *slog.Logger, msg string, err error) {
	args := []any{"error", err}
	var p *panicError
	if errors.As(err, &p) {
		args = append(args, "stack", string(p.stack))
	}
	log.Warn(msg, args...)
}

// neighborRead is what a crawl hands to the cable step.
type neighborRead struct {
	data            neighbors.SNMPData
	lldpRead        bool
	numberIsIfIndex bool
	stack           mapping.StackPlaces
	namedOtherwise  map[int]bool             // by ifIndex (see mapping.NamedOtherwise)
	notEthernet     map[int]bool             // by ifIndex (see mapping.ObjectIDMapper.NotEthernet)
	portLayers      map[int]bool             // by ifIndex (see mapping.PortLayers)
	untyped         map[int]bool             // by ifIndex (see mapping.ObjectIDMapper.Untyped)
	ifIndexByIface  map[*diode.Interface]int // interfaces as mapped
	ifIndexByIP     map[*diode.IPAddress]int // the interface each address entity is assigned to
}

// walkNeighbors walks the LLDP tables, each column of the remote table up to
// one row past the remote row limit, so a device that serves more costs no
// more than that to read. oids is what the crawl read, by objects of the index
// sizes sizes gives. ok is false when the tables could not be read whole or
// another device answered. err is set only when the policy stopped.
//
// A column that ends before the others of its table is read again, once. That can
// show that one read whole before had ended early too, as when the process that
// serves LLDP left in a table's first column and was back after its last. So is
// the bridge port table, whose last row no other table tells, when a row it lost
// could move a neighbor (see neighbors.NeedsBasePorts): on most devices none
// could, since their port IDs name their interfaces.
func (r *Runner) walkNeighbors(ctx context.Context, log *slog.Logger, host *snmp.Host, sizes map[string]int, oids mapping.ObjectIDValueMap, vendor string) (values mapping.ObjectIDValueMap, ok bool, err error) {
	res, err := r.walkAside(ctx, log, func(ctx context.Context) (mapping.ObjectIDValueMap, error) {
		ctx = snmp.WithMaxRows(ctx, neighbors.MaxRemoteRows+1, neighbors.RemoteTable)
		lldp, err := host.WalkComplete(ctx, neighbors.LLDPObjectIDs())
		if err != nil {
			return nil, err
		}
		again := map[string]bool{}
		for doubt := shortColumns(lldp, again); len(doubt) > 0; doubt = shortColumns(lldp, again) {
			missed, err := readAgain(ctx, host, neighbors.LLDPObjectIDs(), doubt)
			if err != nil {
				return nil, err
			}
			maps.Copy(lldp, missed)
			for _, column := range doubt {
				again[column.oid] = true
			}
		}
		if portNumberIsIfIndex(vendor) || !neighbors.NeedsBasePorts(neighbors.ParseSNMP(oidValues(oids, lldp))) {
			return lldp, nil
		}
		_, err = readAgain(ctx, host, sizes, bridgePorts.firstInDoubt(oids))
		return lldp, err
	})
	switch {
	case err != nil:
		return nil, false, err
	case errors.Is(res.err, snmp.ErrWalkCapped):
		// Only a remote table past the limit ends at this walk's row cap.
		log.Warn(neighborOverLimitMsg, "rows", neighbors.MaxRemoteRows+1, "limit", neighbors.MaxRemoteRows)
		return nil, false, nil
	case res.err != nil:
		warnFailed(log, neighborWalkFailedMsg, res.err)
		return nil, false, nil
	}
	// Two devices can answer one address, such as a gateway address a pair
	// shares or a cluster's at a failover, and this walk is a session of its
	// own: what another device hears is not on this one's ports.
	if answered, sysName := res.oids[oidSysName].Value, oids[oidSysName].Value; answered != sysName {
		log.Warn(neighborWalkFailedMsg, "error", fmt.Errorf("another device answered: sysName %q after %q", answered, sysName))
		return nil, false, nil
	}
	return res.oids, true, nil
}

// readNeighbors builds what the cable step needs from the device's walk and,
// when walked, its LLDP tables. A panic here is a device without cables, not
// a failed crawl.
func (r *Runner) readNeighbors(log *slog.Logger, oids, lldp mapping.ObjectIDValueMap, walked bool, vendor string, entities []diode.Entity, ifIndexByIface map[*diode.Interface]int, notEthernet, untyped map[int]bool) (read *neighborRead) {
	defer func() {
		if recovered := recover(); recovered != nil {
			p := &panicError{value: recovered, stack: debug.Stack()}
			log.Warn(neighborReadFailedMsg, "error", p, "stack", string(p.stack))
			read = nil
		}
	}()

	sets := []mapping.ObjectIDValueMap{oids}
	if walked {
		sets = append(sets, lldp)
	}
	data := neighbors.ParseSNMP(oidValues(sets...))

	ifIndexByIP := map[*diode.IPAddress]int{}
	for _, e := range entities {
		addr, isAddr := e.(*diode.IPAddress)
		if !isAddr {
			continue
		}
		if iface, isIface := addr.AssignedObject.(*diode.Interface); isIface {
			if ifIndex, known := ifIndexByIface[iface]; known {
				ifIndexByIP[addr] = ifIndex
			}
		}
	}

	lldpRead := walked && data.LLDPAnswered()
	if lldpRead && len(data.Rem) > neighbors.MaxRemoteRows {
		log.Warn(neighborOverLimitMsg, "rows", len(data.Rem), "limit", neighbors.MaxRemoteRows)
		lldpRead = false
	}

	return &neighborRead{
		data:            data,
		lldpRead:        lldpRead,
		numberIsIfIndex: portNumberIsIfIndex(vendor),
		stack:           mapping.StackPlacesFrom(entities, oids, ifIndexByIface),
		namedOtherwise:  mapping.NamedOtherwise(oids, r.config.Options.InterfaceNameSourceMode()),
		notEthernet:     notEthernet,
		portLayers:      mapping.PortLayers(oids),
		untyped:         untyped,
		ifIndexByIface:  ifIndexByIface,
		ifIndexByIP:     ifIndexByIP,
	}
}

// portNumberIsIfIndex tells the vendors whose LLDP port number is documented to
// be the ifIndex.
func portNumberIsIfIndex(vendor string) bool { return vendor == "juniper" }

// oidValues yields the OID and value of every entry of sets, in order.
func oidValues(sets ...mapping.ObjectIDValueMap) iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for _, set := range sets {
			for oid, v := range set {
				if !yield(oid, v.Value) {
					return
				}
			}
		}
	}
}

// neighborKey is the store key of one crawl job: its entry in scope.targets and its address.
func neighborKey(entry int, target config.Target) string {
	return fmt.Sprintf("%d::%s", entry, normalizeTarget(target.Host, target.Port))
}

// sentInterfaces gives every interface the entities send, by ifIndex: those
// sent on their own and those that go out nested in an address.
func sentInterfaces(entities []diode.Entity, read *neighborRead) map[int]*diode.Interface {
	// Pruning gave each address a stub of its interface; with
	// emit_ip_addresses off that stub is sent in the address's place.
	stubIfIndex := map[*diode.Interface]int{}
	for addr, ifIndex := range read.ifIndexByIP {
		if iface, ok := addr.AssignedObject.(*diode.Interface); ok && iface != nil {
			stubIfIndex[iface] = ifIndex
		}
	}

	sent := map[int]*diode.Interface{}
	keep := func(ifIndex int, iface *diode.Interface) {
		if _, dup := sent[ifIndex]; !dup {
			sent[ifIndex] = iface
		}
	}
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.Interface:
			if v == nil {
				continue
			}
			if ifIndex, ok := read.ifIndexByIface[v]; ok {
				keep(ifIndex, v)
			} else if ifIndex, ok := stubIfIndex[v]; ok {
				keep(ifIndex, v)
			}
		case *diode.IPAddress:
			ifIndex, ok := read.ifIndexByIP[v]
			if !ok {
				continue
			}
			if iface, isIface := v.AssignedObject.(*diode.Interface); isIface && iface != nil {
				keep(ifIndex, iface)
			}
		}
	}
	return sent
}

// cableType is the type the cable rules take an interface for: the one it is sent
// with, or "virtual" for one that could carry a cable but that LLDP does not run on.
func (r *neighborRead) cableType(ifIndex int, iface *diode.Interface) string {
	if (r.notEthernet[ifIndex] || r.portLayers[ifIndex]) && neighbors.CanCable(iface.GetType()) {
		return "virtual"
	}
	return iface.GetType()
}

// buildNeighborRecord turns the entities of one read and what the crawl
// collected into a record. noCable holds the places in it of the interfaces no
// cable may end on, as they gave no ifType or go by a name another read may not
// give them. ok is false when no interface of the read can be referenced.
func buildNeighborRecord(entities []diode.Entity, read *neighborRead) (rec neighbors.Record, noCable []int, ok bool) {
	sent := sentInterfaces(entities, read)
	unnamed := read.data.SysName == ""
	at := map[int]int{} // ifIndex -> its place in rec.Interfaces
	for _, ifIndex := range slices.Sorted(maps.Keys(sent)) {
		iface := sent[ifIndex]
		f, keep := recordInterface(iface, iface.Device, read.cableType(ifIndex, iface), read.data.Interfaces[ifIndex], unnamed)
		if !keep {
			continue
		}
		if neighbors.CanCable(f.Type) {
			f.Payload = mapping.CableEnd(iface)
		}
		if read.untyped[ifIndex] || read.namedOtherwise[ifIndex] {
			noCable = append(noCable, len(rec.Interfaces))
		}
		at[ifIndex] = len(rec.Interfaces)
		rec.Interfaces = append(rec.Interfaces, f)
	}
	if len(rec.Interfaces) == 0 {
		return neighbors.Record{}, nil, false
	}

	// A port the read does not send, such as one an exclude pattern drops, still has a
	// name, an address and a port ID that a neighbor may give. On the record, no other
	// port is taken for it. It is put on the first device, as no cable ends on it. Of
	// any other interface that is not sent only the MAC counts: it can be the chassis ID.
	unsent := map[int]*diode.Interface{}
	for iface, ifIndex := range read.ifIndexByIface {
		if _, isSent := sent[ifIndex]; !isSent {
			unsent[ifIndex] = iface
		}
	}
	device := mapping.CurrentDeviceFrom(entities)
	for _, ifIndex := range slices.Sorted(maps.Keys(unsent)) {
		typ := read.cableType(ifIndex, unsent[ifIndex])
		f, keep := recordInterface(unsent[ifIndex], device, typ, read.data.Interfaces[ifIndex], unnamed)
		if !keep || !neighbors.CanCable(typ) {
			if mac := read.data.Interfaces[ifIndex].MAC; mac != "" {
				rec.UnsentMACs = append(rec.UnsentMACs, mac)
			}
			continue
		}
		f.HearsOnly, f.Unsent = true, true
		at[ifIndex] = len(rec.Interfaces)
		rec.Interfaces = append(rec.Interfaces, f)
	}

	if !unnamed {
		rec.Names = []string{read.data.SysName}
	}
	rec.LLDPRead = read.lldpRead
	// Without a neighbor pass of its own the record holds no LLDP data, even
	// when the device pass walked some.
	if !read.lldpRead {
		return rec, noCable, true
	}
	rec.ChassisID = copyID(read.data.LocChassis)
	mapped := make([]neighbors.LocalInterface, 0, len(sent)+len(unsent))
	for _, all := range [2]map[int]*diode.Interface{sent, unsent} {
		for ifIndex, iface := range all {
			l := neighbors.LocalInterface{IfIndex: ifIndex, Type: read.cableType(ifIndex, iface)}
			if i, onRecord := at[ifIndex]; onRecord {
				l.Entry = &rec.Interfaces[i]
			}
			mapped = append(mapped, l)
		}
	}
	placed, shared := neighbors.PlaceLocalPorts(read.data, mapped, read.numberIsIfIndex) // LLDP local port number -> ifIndex
	rec.SharedPortIDs = shared
	for n, ifIndex := range placed {
		if id, has := read.data.LocPorts[n]; has {
			rec.Interfaces[at[ifIndex]].PortID = &id
		}
	}
	for _, row := range read.data.Rem {
		n := neighbors.Neighbor{
			ChassisID:  copyID(row.Chassis),
			SystemName: row.SysName,
			PortID:     copyID(row.Port),
			PortDesc:   row.PortDesc,
		}
		if i, onRecord := placedOn(row, placed, at); onRecord {
			n.LocalPort, n.LocalDevice = rec.Interfaces[i].Name, rec.Interfaces[i].Device
			rec.Neighbors = append(rec.Neighbors, n)
			continue
		}
		rec.Unplaced = append(rec.Unplaced, n)
	}
	return rec, noCable, true
}

// recordInterface describes an interface of a device to the store, typ being its type to
// the cable rules. keep is false for one the store cannot reference.
func recordInterface(iface *diode.Interface, device *diode.Device, typ string, walked neighbors.WalkedInterface, unnamedDevice bool) (f neighbors.Interface, keep bool) {
	if iface.GetName() == "" || typ == "" {
		return f, false
	}
	// A device that gave no sysName was named from a template, which two
	// such stacks in one site would share.
	if unnamedDevice && device != nil && device.Name != nil && strings.TrimSpace(*device.Name) != "" {
		return f, false
	}
	key := mapping.DeviceKey(device)
	if key == "" {
		return f, false
	}

	f = neighbors.Interface{Device: key, Name: iface.GetName(), IfName: walked.Name, Type: typ, MAC: walked.MAC}
	// Any interface without a name goes by this one, so it is no port of the
	// device a cable could stay on.
	f.HearsOnly = f.Name == mapping.DefaultInterfaceName
	if iface.Parent != nil {
		f.Parent = iface.Parent.GetName()
	}
	for _, alt := range []string{walked.Descr, walked.Name} {
		if alt != "" && alt != f.Name && !slices.Contains(f.AltNames, alt) {
			f.AltNames = append(f.AltNames, alt)
		}
	}
	return f, true
}

// placedOn returns where in the record the interface a row was heard on is.
func placedOn(row neighbors.RemRow, placed, at map[int]int) (int, bool) {
	if !row.HasPortNum {
		return 0, false
	}
	ifIndex, ok := placed[row.PortNum]
	if !ok {
		return 0, false
	}
	i, ok := at[ifIndex]
	return i, ok
}

// copyID returns a copy of id: the store keeps the record it is given, so
// nothing in it may be shared with the read.
func copyID(id *neighbors.ID) *neighbors.ID {
	if id == nil {
		return nil
	}
	c := *id
	return &c
}

// cablePause is how long a policy's reads must pause, none under way and none
// starting, before the cables of the reads since the last pause are matched
// and sent. A scan's crawls start within a second of the scan's end.
var cablePause = 5 * time.Second

// readsWithoutPause is how often a target is read without a pause before a warning
// says so. Two are one run over the next, which a slow device can cause now and then.
const readsWithoutPause = 3

// cableRound holds a policy's reads between two pauses. Matching a read only
// once every read under way with it is stored keeps the order in which reads
// finish from deciding a cable.
type cableRound struct {
	mu       sync.Mutex
	underWay int                    // scans and crawls running
	pending  map[string]pendingRead // reads stored since the last pause, by store key
	since    time.Time              // when the first of them was stored
	reads    int                    // the most often one target was read since then
	timer    *time.Timer            // the pause's end, while the reads pause
	pause    uint64                 // the pause the timer ends
	stopped  bool
	sending  sync.WaitGroup // a pause's cables being sent
}

// pendingRead is what a stored read's cables are sent and logged with.
type pendingRead struct {
	log   *slog.Logger
	runID string
	reads int // of its target since the last pause, with this one
}

// add adds a stored read to those whose cables wait for the pause. When its target is
// the first one read that often since the last pause, it returns how often that is and
// how long the first of those reads has waited, and otherwise 0: a run of the policy
// then gives one warning, not one per device.
func (c *cableRound) add(key string, read pendingRead) (reads int, waiting time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == nil {
		c.pending, c.since, c.reads = map[string]pendingRead{}, time.Now(), 0
	}
	read.reads = c.pending[key].reads + 1
	c.pending[key] = read
	if read.reads <= c.reads {
		return 0, 0
	}
	c.reads = read.reads
	return c.reads, time.Since(c.since)
}

// readStarted counts a scan or crawl under way, which holds the cables back.
func (r *Runner) readStarted() {
	c := &r.cables
	c.mu.Lock()
	defer c.mu.Unlock()
	c.underWay++
	if c.timer != nil {
		c.timer.Stop()
	}
}

// readEnded counts a scan or crawl ended; the last to end starts the pause.
func (r *Runner) readEnded() {
	c := &r.cables
	c.mu.Lock()
	defer c.mu.Unlock()
	c.underWay--
	if c.underWay > 0 || c.stopped || len(c.pending) == 0 {
		return
	}
	// A timer of its own for each pause: one that already fired may still be
	// waiting for the lock, and must not end this pause (paused).
	if c.timer != nil {
		c.timer.Stop()
	}
	c.pause++
	pause := c.pause
	c.timer = time.AfterFunc(cablePause, func() { r.paused(pause) })
}

// paused ends pause: it matches the reads stored since the last pause, all
// against the store as it stands at one moment, and sends each read's cables
// in a request of its own, unless a read started meanwhile or the policy
// stopped. A timer can fire just before a read starts and run this only after
// that read ended, when a later pause is under way; it then sends nothing and
// leaves the cables to that one. The round's lock is let go only once the
// store is locked for the matching: a read that starts after the check waits
// until then, and what it stores waits for the matching to end, so nothing it
// stores is matched with these reads, or against them. A read whose matching
// panicked has left the store in MatchEach, so a read of its target stored
// while cables are being sent stays.
func (r *Runner) paused(pause uint64) {
	c := &r.cables
	c.mu.Lock()
	if c.underWay > 0 || c.stopped || pause != c.pause {
		c.mu.Unlock()
		return
	}
	c.sending.Add(1)
	defer c.sending.Done()
	pending := c.pending
	c.pending = nil
	if r.neighborStore == nil || len(pending) == 0 || r.ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	keys := slices.Sorted(maps.Keys(pending))
	for i, m := range r.neighborStore.MatchEach(keys, c.mu.Unlock) {
		read := pending[keys[i]]
		switch {
		case m.Panic != nil:
			p := &panicError{value: m.Panic, stack: m.Stack}
			read.log.Warn(cableStepFailedMsg, "error", p, "stack", string(p.stack))
		case m.Stored:
			r.sendLinks(read.log, read.runID, m.Result)
		}
	}
}

// stopCables ends the policy's rounds: no pause sends anything from now on,
// and a pause already sending is waited for as long as a job would be.
func (r *Runner) stopCables() {
	c := &r.cables
	c.mu.Lock()
	c.stopped = true
	if c.timer != nil {
		c.timer.Stop()
	}
	c.mu.Unlock()
	done := make(chan struct{})
	go func() {
		c.sending.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(schedulerStopTimeout):
	}
}

// storeNeighbors stores what a completed read heard; its cables wait for the
// policy's reads to pause (paused). It never fails the run. It reports
// whether the read's record is in the store.
func (r *Runner) storeNeighbors(log *slog.Logger, key, runID string, entities []diode.Entity, read *neighborRead) (stored bool) {
	if r.neighborStore == nil || read == nil || r.ctx.Err() != nil {
		return false
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			p := &panicError{value: recovered, stack: debug.Stack()}
			log.Warn(cableStepFailedMsg, "error", p, "stack", string(p.stack))
			stored = false
		}
	}()

	rec, noCable, ok := buildNeighborRecord(entities, read)
	if !ok {
		return false
	}
	if moved := r.stackPorts.hold(key, stackViewOf(read.stack), &rec); moved > 0 {
		log.Warn(portsMovedMsg, "ports", moved)
	}
	// Only now: these tell a stack which member its ports are on too.
	for _, i := range noCable {
		rec.Interfaces[i].HearsOnly = true
	}
	r.neighborStore.Hold(key, rec)
	if reads, waiting := r.cables.add(key, pendingRead{log: log, runID: runID}); reads >= readsWithoutPause {
		r.logger.Warn(readsDoNotPauseMsg, "reads", reads, "waiting", waiting.Round(time.Second).String())
	}
	return true
}

// sendLinks sends the cables of one read's links in a request of their own
// and logs what its cable step did. It never fails the run.
func (r *Runner) sendLinks(log *slog.Logger, runID string, res neighbors.Result) {
	defer func() {
		if recovered := recover(); recovered != nil {
			p := &panicError{value: recovered, stack: debug.Stack()}
			log.Warn(cableStepFailedMsg, "error", p, "stack", string(p.stack))
		}
	}()
	if r.ctx.Err() != nil {
		return
	}

	var cables []diode.Entity
	var links []neighbors.Link
	for _, l := range res.Links {
		a, aIsIface := l.A.Payload.(*diode.Interface)
		b, bIsIface := l.B.Payload.(*diode.Interface)
		if !aIsIface || !bIsIface || a == nil || b == nil {
			continue
		}
		// The policy's tags, not a target's: both reads must send the same cable.
		cables = append(cables, mapping.NewCable(a, b, r.config.Defaults.Tags, runID))
		links = append(links, l)
	}
	if len(cables) == 0 {
		logCables(log, nil, res.NoCable)
		return
	}

	policyName, _ := r.ctx.Value(policyKey).(string)
	resp, err := r.ingest(log, cables, diode.WithIngestMetadata(diode.Metadata{
		"policy_name": policyName,
		"run_id":      runID,
	}))
	if err == nil && resp != nil && len(resp.Errors) > 0 {
		err = fmt.Errorf("ingestion errors: %v", resp.Errors)
	}
	if err != nil {
		if r.ctx.Err() != nil {
			return
		}
		log.Warn(cablesNotAcceptedMsg, "error", err, "cables", len(cables))
		links = nil
	}
	logCables(log, links, res.NoCable)
}

// logCables logs what one read's cable step did: sent are the links whose
// cables Diode accepted.
func logCables(log *slog.Logger, sent []neighbors.Link, noCable []neighbors.NoCable) {
	oneEnd := 0
	for _, l := range sent {
		if l.Confirmed == neighbors.ConfirmedOneEnd {
			oneEnd++
		}
	}
	reasons := map[string]int{}
	for _, n := range noCable {
		reasons[n.Reason]++
	}
	args := []any{"sent", len(sent), "one_end", oneEnd}
	for _, reason := range slices.Sorted(maps.Keys(reasons)) {
		args = append(args, "no_cable_"+reason, reasons[reason])
	}
	log.Info(cablesMsg, args...)

	for _, l := range sent {
		if l.Confirmed != neighbors.ConfirmedOneEnd {
			continue
		}
		log.Debug(cableOnOneEndMsg,
			"a_device", deviceText(l.A.Device), "a_port", logText(l.A.Port),
			"b_device", deviceText(l.B.Device), "b_port", logText(l.B.Port),
			"why", l.Why)
	}
	for _, n := range noCable {
		var chassisID string
		if n.Heard.ChassisID != nil {
			chassisID = n.Heard.ChassisID.Text(neighbors.ChassisSubtypeMAC)
		}
		portIDs := make([]string, 0, len(n.Heard.PortIDs))
		for _, id := range n.Heard.PortIDs {
			portIDs = append(portIDs, id.Text(neighbors.PortSubtypeMAC))
		}
		systemNames := make([]string, 0, len(n.Heard.SystemNames))
		for _, name := range n.Heard.SystemNames {
			systemNames = append(systemNames, logText(name))
		}
		log.Debug(neighborNoCableMsg,
			"local_port", logText(n.LocalPort), "reason", n.Reason,
			"chassis_id", chassisID, "port_ids", portIDs, "system_names", systemNames)
	}
}

// deviceText is a device key as logged, its separators shown as "/".
func deviceText(key string) string {
	return logText(strings.ReplaceAll(key, "\x00", "/"))
}

// logText is s as it is when it is valid UTF-8 and printable, otherwise
// quoted: a neighbor's text is whatever bytes it sent.
func logText(s string) string {
	if utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0 {
		return s
	}
	return strconv.Quote(s)
}
