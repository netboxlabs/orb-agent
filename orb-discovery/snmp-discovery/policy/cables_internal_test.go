package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/netboxlabs/diode-sdk-go/diode/v1/diodepb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/mapping"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/neighbors"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/snmp"
)

const (
	oidLLDPLocal  = ".1.0.8802.1.1.2.1.3."
	oidLLDPRemote = ".1.0.8802.1.1.2.1.4.1.1."
	oidLLDP       = ".1.0.8802"

	oidEntPhysical = ".1.3.6.1.2.1.47.1.1.1.1." // entPhysicalTable, a column's number to follow

	neighborWalkFailed     = "neighbor walk failed; the device is sent without cables"
	neighborReadFailed     = "neighbor data could not be read; the device is sent without cables"
	neighborTableOverLimit = "neighbor table over the row limit; the device is sent without cables"
)

// lldpID is an LLDP chassis or port ID as an agent serves it. A zero subtype
// takes the usual one: 4 for a chassis, whose value is then a MAC as text,
// and 5 for a port, whose value is then its name. Any other subtype is served
// with the value's bytes as they are.
type lldpID struct {
	subtype int
	value   string
}

func (id lldpID) asChassis() (int, string) {
	if id.subtype == 0 {
		return neighbors.ChassisSubtypeMAC, rawMAC(id.value)
	}
	return id.subtype, id.value
}

func (id lldpID) asPort() (int, string) {
	if id.subtype == 0 {
		return neighbors.PortSubtypeInterfaceName, id.value
	}
	return id.subtype, id.value
}

// lldpHeard is one remote row: what a port hears of a neighbor.
type lldpHeard struct {
	chassis lldpID
	port    lldpID
	sysName string // served as it is; empty serves none
}

// heard is a remote row with the usual subtypes: a chassis MAC as text and a
// port name.
func heard(sysName, chassisMAC, port string) lldpHeard {
	return lldpHeard{chassis: lldpID{value: chassisMAC}, port: lldpID{value: port}, sysName: sysName}
}

// lldpPort is one interface of an lldpAgent and the rows it hears. Its LLDP
// port number is its ifIndex.
type lldpPort struct {
	ifIndex int
	name    string
	mac     string // as text; empty serves none
	ipv4    string // an address on the port, in a /24; empty serves none
	portID  lldpID // the port's own ID; the zero value is its name
	hears   []lldpHeard
}

// rawMAC is a MAC written as text, as the six bytes an agent serves.
func rawMAC(text string) string {
	hw, err := net.ParseMAC(text)
	if err != nil {
		panic("fixture MAC " + strconv.Quote(text) + ": " + err.Error())
	}
	return string(hw)
}

// lldpAgent gives the rows of a small device: its system group, its
// interfaces and its LLDP tables. An empty name serves no sysName. An empty
// chassisMAC serves no LLDP row at all, as a device without LLDP does.
func lldpAgent(name, chassisMAC string, ports ...lldpPort) map[string]snmp.PDU {
	descr := "test device"
	if name != "" {
		descr = name + " " + descr
	}
	rows := map[string]snmp.PDU{
		oidSysDescr:    {Type: gosnmp.OctetString, Value: descr},
		oidSysObjectID: {Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.99999.1"},
	}
	if name != "" {
		rows[".1.3.6.1.2.1.1.5.0"] = snmp.PDU{Type: gosnmp.OctetString, Value: name}
	}
	if chassisMAC != "" {
		sub, val := lldpID{value: chassisMAC}.asChassis()
		rows[oidLLDPLocal+"1.0"] = snmp.PDU{Type: gosnmp.Integer, Value: sub}
		rows[oidLLDPLocal+"2.0"] = snmp.PDU{Type: gosnmp.OctetString, Value: val}
	}
	for _, p := range ports {
		n := strconv.Itoa(p.ifIndex)
		rows[".1.3.6.1.2.1.2.2.1.2."+n] = snmp.PDU{Type: gosnmp.OctetString, Value: p.name}
		rows[".1.3.6.1.2.1.2.2.1.3."+n] = snmp.PDU{Type: gosnmp.Integer, Value: 6}
		rows[".1.3.6.1.2.1.31.1.1.1.1."+n] = snmp.PDU{Type: gosnmp.OctetString, Value: p.name}
		if p.mac != "" {
			rows[".1.3.6.1.2.1.2.2.1.6."+n] = snmp.PDU{Type: gosnmp.OctetString, Value: rawMAC(p.mac)}
		}
		if p.ipv4 != "" {
			rows[".1.3.6.1.2.1.4.20.1.1."+p.ipv4] = snmp.PDU{Type: gosnmp.IPAddress, Value: p.ipv4}
			rows[".1.3.6.1.2.1.4.20.1.2."+p.ipv4] = snmp.PDU{Type: gosnmp.Integer, Value: p.ifIndex}
			rows[".1.3.6.1.2.1.4.20.1.3."+p.ipv4] = snmp.PDU{Type: gosnmp.IPAddress, Value: "255.255.255.0"}
		}
		if chassisMAC == "" {
			continue
		}
		own := p.portID
		if own == (lldpID{}) {
			own = lldpID{value: p.name}
		}
		sub, val := own.asPort()
		rows[oidLLDPLocal+"7.1.2."+n] = snmp.PDU{Type: gosnmp.Integer, Value: sub}
		rows[oidLLDPLocal+"7.1.3."+n] = snmp.PDU{Type: gosnmp.OctetString, Value: val}
		for i, h := range p.hears {
			index := "0." + n + "." + strconv.Itoa(i+1)
			chassisSub, chassisVal := h.chassis.asChassis()
			portSub, portVal := h.port.asPort()
			rows[oidLLDPRemote+"4."+index] = snmp.PDU{Type: gosnmp.Integer, Value: chassisSub}
			rows[oidLLDPRemote+"5."+index] = snmp.PDU{Type: gosnmp.OctetString, Value: chassisVal}
			rows[oidLLDPRemote+"6."+index] = snmp.PDU{Type: gosnmp.Integer, Value: portSub}
			rows[oidLLDPRemote+"7."+index] = snmp.PDU{Type: gosnmp.OctetString, Value: portVal}
			rows[oidLLDPRemote+"8."+index] = snmp.PDU{Type: gosnmp.OctetString, Value: ""} // no description
			if h.sysName != "" {
				rows[oidLLDPRemote+"9."+index] = snmp.PDU{Type: gosnmp.OctetString, Value: h.sysName}
			}
		}
	}
	return rows
}

// walkScript is what a scriptedWalker does with a walk its script names.
type walkScript struct {
	before func() // runs first, when set
	panic  bool
	block  bool // waits for the walk's context to end and returns its error
	// err fails the walk: returned with the rows when it is one of the bounds
	// a walk can end short at, as the SNMP client does, and alone otherwise. An
	// error the agent answered with goes unsaid unless the walk is to tell.
	err error
}

// scriptedWalker answers as its rowWalker does, except for walks under a
// subtree its script names. It records every OID it is asked for, safely,
// since a walk the crawl abandoned keeps running.
type scriptedWalker struct {
	rowWalker
	script map[string]walkScript // by subtree
	mu     sync.Mutex
	asked  []string
}

func (w *scriptedWalker) dial(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
	return w, nil
}

func (w *scriptedWalker) Walk(ctx context.Context, oid string, identifierSize int) (map[string]snmp.PDU, error) {
	w.mu.Lock()
	w.asked = append(w.asked, oid)
	w.mu.Unlock()
	rows, err := w.rowWalker.Walk(ctx, oid, identifierSize)
	s, scripted := w.scriptFor(oid)
	if !scripted {
		return rows, err
	}
	if s.before != nil {
		s.before()
	}
	switch {
	case s.panic:
		panic("neighbor walk failure")
	case s.block:
		<-ctx.Done()
		return nil, ctx.Err()
	case errors.Is(s.err, snmp.ErrWalkErrored) && !snmp.EveryRow(ctx):
		return rows, nil
	case s.err == nil, errors.Is(s.err, snmp.ErrWalkTruncated), errors.Is(s.err, snmp.ErrWalkRepeated), errors.Is(s.err, snmp.ErrWalkErrored):
		return rows, s.err
	}
	return nil, s.err
}

// scriptFor finds the script of the narrowest subtree that holds oid.
func (w *scriptedWalker) scriptFor(oid string) (walkScript, bool) {
	oid = "." + strings.TrimPrefix(oid, ".")
	var found walkScript
	longest := -1
	for root, s := range w.script {
		root = "." + strings.TrimPrefix(root, ".")
		if (oid == root || strings.HasPrefix(oid, root+".")) && len(root) > longest {
			found, longest = s, len(root)
		}
	}
	return found, longest >= 0
}

func (w *scriptedWalker) walked() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.asked)
}

const neighborPolicy = `
policies:
  p1:
    config:
      timeout: 10
      snmp_timeout: 3
      snmp_probe_timeout: 1
      options:
        discover_cables: true
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: example-community
      targets:
        - host: 192.0.2.1
`

const (
	chassisA = "00:00:5e:00:53:01"
	chassisB = "00:00:5e:00:53:02"
)

var neighborTarget = config.Target{Host: "192.0.2.1", Port: 161}

// swA is sw-a, whose Ethernet1 hears sw-b's Ethernet7.
func swA(ports ...lldpPort) map[string]snmp.PDU {
	if len(ports) == 0 {
		ports = []lldpPort{{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:11", hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet7")}}}
	}
	return lldpAgent("sw-a", chassisA, ports...)
}

// newNeighborRunner builds the runner of policyYAML over w, logging as JSON
// to the buffer it returns.
func newNeighborRunner(t *testing.T, policyYAML string, w *scriptedWalker) (*Runner, *lockedBuffer) {
	t.Helper()
	logs := &lockedBuffer{}
	r, _ := newPolicyRunner(t, policyYAML, w.dial, &recordingClient{}, jsonLogger(logs))
	logs.Reset()
	return r, logs
}

// queryNeighbors queries the policy's target with a context derived from the
// runner's, as a crawl's is.
func queryNeighbors(t *testing.T, r *Runner) ([]diode.Entity, *neighborRead, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	entities, _, read, err := r.queryTarget(ctx, 0, neighborTarget)
	return entities, read, err
}

func recordsWithMessage(t *testing.T, logs *lockedBuffer, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, record := range logRecords(t, logs.String()) {
		if record["msg"] == msg {
			out = append(out, record)
		}
	}
	return out
}

// requireDevice requires the device named name among entities.
func requireDevice(t *testing.T, entities []diode.Entity, name string) {
	t.Helper()
	for _, e := range entities {
		if d, ok := e.(*diode.Device); ok && d.GetName() != nil && *d.GetName() == name {
			return
		}
	}
	require.Failf(t, "device not returned", "no device %q among %d entities", name, len(entities))
}

// With the option off the crawl asks for no LLDP object and hands over no
// read.
func TestQueryTargetSkipsNeighborsWhenOff(t *testing.T) {
	w := &scriptedWalker{rowWalker: rowWalker{rows: swA()}}
	r, _ := newNeighborRunner(t, singleTargetPolicy, w)

	entities, read, err := queryNeighbors(t, r)
	require.NoError(t, err)
	requireDevice(t, entities, "sw-a")
	assert.Nil(t, read)
	require.NotEmpty(t, w.walked())
	for _, oid := range w.walked() {
		assert.False(t, strings.HasPrefix("."+strings.TrimPrefix(oid, "."), oidLLDP+"."), "walked %s", oid)
	}
}

func TestQueryTargetReadsNeighbors(t *testing.T) {
	w := &scriptedWalker{rowWalker: rowWalker{rows: swA()}}
	r, _ := newNeighborRunner(t, neighborPolicy, w)

	entities, read, err := queryNeighbors(t, r)
	require.NoError(t, err)
	requireDevice(t, entities, "sw-a")
	require.NotNil(t, read)
	assert.True(t, read.lldpRead)
	assert.Len(t, read.data.Rem, 1)
	assert.NotNil(t, read.data.LocChassis)
	indexes := map[string]int{}
	for iface, ifIndex := range read.ifIndexByIface {
		indexes[iface.GetName()] = ifIndex
	}
	assert.Equal(t, map[string]int{"Ethernet1": 1}, indexes)
}

func TestQueryTargetIndexesAddressInterfaces(t *testing.T) {
	w := &scriptedWalker{rowWalker: rowWalker{rows: swA(lldpPort{
		ifIndex: 3, name: "Ethernet3", ipv4: "192.0.2.11",
		hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet7")},
	})}}
	r, _ := newNeighborRunner(t, neighborPolicy, w)

	entities, read, err := queryNeighbors(t, r)
	require.NoError(t, err)
	require.NotNil(t, read)
	var addr *diode.IPAddress
	for _, e := range entities {
		if ip, ok := e.(*diode.IPAddress); ok && ip.GetAddress() == "192.0.2.11/24" {
			addr = ip
		}
	}
	require.NotNil(t, addr, "the address is sent")
	ifIndex, ok := read.ifIndexByIP[addr]
	require.True(t, ok, "the address is indexed")
	assert.Equal(t, 3, ifIndex)
}

// A neighbor walk that fails costs the device nothing: it is returned, with
// the facts of its own walk and no neighbor data, and one warning says why.
func TestQueryTargetNeighborErrorKeepsTheDevice(t *testing.T) {
	w := &scriptedWalker{rowWalker: rowWalker{rows: swA()}, script: map[string]walkScript{
		oidLLDPRemote + "5": {err: errors.New("boom")},
	}}
	r, logs := newNeighborRunner(t, neighborPolicy, w)

	entities, read, err := queryNeighbors(t, r)
	require.NoError(t, err)
	requireDevice(t, entities, "sw-a")
	require.NotNil(t, read)
	assert.False(t, read.lldpRead)
	assert.Empty(t, read.data.Rem)
	assert.Nil(t, read.data.LocChassis)
	assert.Equal(t, "sw-a", read.data.SysName, "the device's own walk is kept")
	assert.Equal(t, "Ethernet1", read.data.Interfaces[1].Name)

	records := recordsWithMessage(t, logs, neighborWalkFailed)
	require.Len(t, records, 1)
	assert.Equal(t, "WARN", records[0]["level"])
	assert.Equal(t, "boom", records[0]["error"])
	assert.Equal(t, "192.0.2.1", records[0]["host"])
}

// A neighbor table cut short is no read: the rows that came are not used. A
// remote table column the walk ended at its own cap, one row past the remote
// row limit, is a table over the limit; a table ended at the SNMP walk's own
// cap is a failed neighbor walk.
func TestQueryTargetNeighborTruncationIsNotRead(t *testing.T) {
	for _, tc := range []struct {
		name, oid string
		err       error
		message   string
	}{
		{"remote table at the walk's cap", oidLLDPRemote + "9", snmp.ErrWalkCapped, neighborTableOverLimit},
		{"local table at the SNMP walk's own cap", oidLLDP, snmp.ErrWalkTruncated, neighborWalkFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &scriptedWalker{rowWalker: rowWalker{rows: swA()}, script: map[string]walkScript{
				tc.oid: {err: tc.err},
			}}
			r, logs := newNeighborRunner(t, neighborPolicy, w)

			entities, read, err := queryNeighbors(t, r)
			require.NoError(t, err)
			requireDevice(t, entities, "sw-a")
			require.NotNil(t, read)
			assert.False(t, read.lldpRead)
			assert.Empty(t, read.data.Rem)
			assert.Nil(t, read.data.LocChassis)
			for _, m := range []string{neighborWalkFailed, neighborTableOverLimit} {
				want := 0
				if m == tc.message {
					want = 1
				}
				assert.Len(t, recordsWithMessage(t, logs, m), want, m)
			}
		})
	}
}

// A port table is in doubt when it does not reach the last row of its group: an
// SNMP error ended it, or the process that serves it left the agent. When one has
// no row, one that has some is read again ahead of the others and after them: it
// tells that the MIB is there. The last row comes with them when one table at
// least is sure to have it: each has rows, no error ended one, and one ended at
// no repeated row.
func TestPortTablesInDoubt(t *testing.T) {
	const (
		ifDescr, ifType, ifSpeed        = ".1.3.6.1.2.1.2.2.1.2", ".1.3.6.1.2.1.2.2.1.3", ".1.3.6.1.2.1.2.2.1.5"
		ifMAC, ifName, ifAlias          = ".1.3.6.1.2.1.2.2.1.6", ".1.3.6.1.2.1.31.1.1.1.1", ".1.3.6.1.2.1.31.1.1.1.18"
		entDescr, entParent, entClass   = ".1.3.6.1.2.1.47.1.1.1.1.2", ".1.3.6.1.2.1.47.1.1.1.1.4", ".1.3.6.1.2.1.47.1.1.1.1.5"
		entPos, entName, entSerial      = ".1.3.6.1.2.1.47.1.1.1.1.6", ".1.3.6.1.2.1.47.1.1.1.1.7", ".1.3.6.1.2.1.47.1.1.1.1.11"
		entAlias, entityMIB, sysContact = ".1.3.6.1.2.1.47.1.3.2.1.2", ".1.3.6.1.2.1.47.", ".1.3.6.1.2.1.1.4.0"
		bridgePort                      = ".1.3.6.1.2.1.17.1.4.1.2"
	)
	interfaces := []string{ifDescr, ifType, ifMAC, ifName}
	entities := []string{entClass, entParent, entPos, entName, entSerial}
	// device has the interfaces 1, 9 and 10, on bridge ports 1 to 3, and, of the
	// class chassis, the entities 1 and 1000.
	device := func(class1000 string) mapping.ObjectIDValueMap {
		oids := mapping.ObjectIDValueMap{oidSysName: {Value: "sw-a"}, sysContact: {Value: "noc"}, entAlias + ".12.0": {Value: ".1.3.6.1.2.1.2.2.1.1.9"}}
		for _, table := range append(slices.Clone(interfaces), ifSpeed, ifAlias) {
			for _, row := range []string{".1", ".9", ".10"} {
				oids[table+row] = mapping.Value{Value: "x"}
			}
		}
		for _, table := range append(slices.Clone(entities), entDescr) {
			oids[table+".1"], oids[table+".1000"] = mapping.Value{Value: "x"}, mapping.Value{Value: "x"}
		}
		oids[entClass+".1"], oids[entClass+".1000"] = mapping.Value{Value: "3"}, mapping.Value{Value: class1000}
		oids[bridgePort+".1"], oids[bridgePort+".2"], oids[bridgePort+".3"] = mapping.Value{Value: "1"}, mapping.Value{Value: "9"}, mapping.Value{Value: "10"}
		return oids
	}
	const stack, one = "3", "9" // what entity 1000 is: a second chassis, or a module of the first
	without := func(oids mapping.ObjectIDValueMap, prefixes ...string) mapping.ObjectIDValueMap {
		maps.DeleteFunc(oids, func(oid string, _ mapping.Value) bool {
			return slices.ContainsFunc(prefixes, func(prefix string) bool { return strings.HasPrefix(oid, prefix) })
		})
		return oids
	}
	rows := func(tables []string, row string) (prefixes []string) {
		for _, table := range tables {
			prefixes = append(prefixes, table+row)
		}
		return prefixes
	}
	type doubt struct {
		oids     mapping.ObjectIDValueMap
		inPart   []string // the tables an SNMP error ended
		repeated []string // the tables that ended at a row given before
		want     []string
		last     string // comes with the tables of want but the alias map
		err      string
	}
	later := device(one) // ifDescr has an interface the other columns lack
	later[ifDescr+".11"] = mapping.Value{Value: "x"}
	cases := map[string]doubt{
		"every row":                   {oids: device(one)},
		"every row of a stack":        {oids: device(stack), want: []string{entAlias}},
		"a stack without the map":     {oids: without(device(stack), entAlias), want: []string{entClass, entAlias, entClass}, last: "1000"},
		"one chassis without the map": {oids: without(device(one), entAlias), inPart: []string{entAlias}},

		// A MIB no table of which has a row is asked for once more.
		"no inventory":                         {oids: without(device(one), entityMIB), want: []string{entClass}},
		"no inventory, and an error elsewhere": {oids: without(device(one), entityMIB), inPart: []string{ifAlias}, want: []string{entClass}},
		"no inventory after an error":          {oids: without(device(one), entityMIB), inPart: []string{entClass}, err: "an SNMP error ended " + entClass + " before its first row"},
		"no inventory after an error later on": {oids: without(device(one), entityMIB), inPart: []string{entName}, err: "an SNMP error ended " + entName + " before its first row"},
		"no interfaces":                        {oids: without(device(one), rows(interfaces, ".")...), want: []string{ifDescr}},

		"every column ends at one interface":                             {oids: without(device(one), rows(interfaces, ".10")...), inPart: interfaces, want: interfaces},
		"every column ends at one entity":                                {oids: without(device(one), rows(entities, ".1000")...), inPart: entities, want: entities},
		"all but one column end at one entity":                           {oids: without(device(one), rows(entities[1:], ".1000")...), inPart: entities[1:], want: entities[1:]},
		"every column ends at one entity, some empty":                    {oids: without(device(one), append(rows(entities, ".1000"), rows(entities[2:], ".")...)...), inPart: entities[:2], want: slices.Concat(entities[:1], entities, entities[:1])},
		"one column without its last row, one without any":               {oids: without(device(one), ifName+".10", ifDescr+"."), want: []string{ifType, ifDescr, ifName, ifType}},
		"two columns without their last row, one of them after an error": {oids: without(device(one), ifName+".10", ifMAC+".10"), inPart: []string{ifMAC}, want: []string{ifMAC, ifName}},
		"two columns that end early, each at its own row":                {oids: without(device(one), ifName+".10", ifMAC+".9", ifMAC+".10"), want: []string{ifMAC, ifName}, last: "10"},

		// A row given before ends a column too. The others tell whether it has all.
		"every column repeats a row":                  {oids: without(device(one), rows(entities, ".1000")...), repeated: entities, want: entities},
		"all but one column repeat a row":             {oids: without(device(one), rows(entities[1:], ".1000")...), repeated: entities[1:], want: entities[1:], last: "1000"},
		"one column repeats a row before its last":    {oids: without(device(one), ifName+".10"), repeated: []string{ifName}, want: []string{ifName}, last: "10"},
		"one column repeats its last row":             {oids: device(one), repeated: []string{ifName}},
		"a later row in a column that repeats one":    {oids: maps.Clone(later), repeated: []string{ifDescr}, want: []string{ifType, ifMAC, ifName}, last: "11"},
		"a later row in a column ended by an error":   {oids: maps.Clone(later), inPart: []string{ifDescr}, want: []string{ifType, ifMAC, ifName}},
		"a later row in a column that ended as usual": {oids: maps.Clone(later), want: []string{ifType, ifMAC, ifName}, last: "11"},

		"a stack with one column cut": {oids: without(device(stack), entName+".1000"), want: []string{entName, entAlias}, last: "1000"},
	}
	for _, table := range []string{ifSpeed, ifAlias, entDescr, sysContact, bridgePort} {
		cases["a table no port needs: "+table] = doubt{oids: without(device(one), table), inPart: []string{table}}
	}
	// Without a row in the tables a port needs, a row of another shows the MIB.
	for _, other := range []string{entDescr, ".1.3.6.1.2.1.47.1.1.1.1.3", ".1.3.6.1.2.1.47.1.1.1.1.13", ".1.3.6.1.2.1.47.1.1.1.1.15", entAlias} {
		oids := without(device(one), entityMIB)
		oids[other+".7"] = mapping.Value{Value: "x"}
		cases["only a row of "+other] = doubt{oids: oids, want: []string{other, entClass, other}}
		cases["only a row of "+other+", and an error"] = doubt{oids: oids, inPart: []string{entClass}, err: "an SNMP error ended " + entClass + " before its first row"}
	}
	for _, group := range [][]string{interfaces, entities} {
		for i, table := range group {
			witness := group[0] // the first of the others
			if i == 0 {
				witness = group[1]
			}
			first, last := ".1", ".10"
			if i := slices.Index(entities, table); i >= 0 {
				last = ".1000"
			}
			for state, inPart := range map[string][]string{" ended by an error": {table}, " ended without one": nil} {
				cases["with every row, "+table+state] = doubt{oids: device(one), inPart: inPart}
				cut := doubt{oids: without(device(one), table+last), inPart: inPart, want: []string{table}}
				if inPart == nil {
					cut.last = strings.TrimPrefix(last, ".")
					if table == entClass {
						cut.want = append(cut.want, entAlias) // it may be a stack
					}
				}
				cases["without its last row, "+table+state] = cut
				cases["without any row, "+table+state] = doubt{oids: without(device(one), table+"."), inPart: inPart, want: []string{witness, table, witness}}
			}
			missing := device(one)
			delete(missing, table+first)
			cases["without a row before the last, "+table] = doubt{oids: missing}
		}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := tablesInDoubt(tc.oids, tc.inPart, tc.repeated)
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			var tables []string
			for _, d := range got {
				tables = append(tables, d.oid)
				assert.Equal(t, rowsOf(tc.oids, d.oid), d.rows, d.oid)
				last := tc.last
				if d.oid == entAlias {
					last = ""
				}
				assert.Equal(t, last, d.last, d.oid)
			}
			assert.Equal(t, tc.want, tables)
		})
	}
}

// leavingWalker answers its first walks, as many as it stays for, from rows and
// the others from left, as an agent does that a process leaves.
type leavingWalker struct {
	rowWalker
	left  map[string]snmp.PDU
	stays atomic.Int32
}

func (w *leavingWalker) Walk(ctx context.Context, oid string, identifierSize int) (map[string]snmp.PDU, error) {
	if w.stays.Add(-1) >= 0 {
		return w.rowWalker.Walk(ctx, oid, identifierSize)
	}
	return (&rowWalker{rows: w.left}).Walk(ctx, oid, identifierSize)
}

// secondReadWalker answers as its scriptedWalker does and, from the second walk
// of one of the crawl's tables on, as second does.
type secondReadWalker struct {
	scriptedWalker
	second func(ctx context.Context, oid string, identifierSize int) (map[string]snmp.PDU, error)
}

func (w *secondReadWalker) dial(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
	return w, nil
}

func (w *secondReadWalker) Walk(ctx context.Context, oid string, identifierSize int) (map[string]snmp.PDU, error) {
	if slices.Contains(w.walked(), oid) && oid != oidSysName && !strings.HasPrefix(oid, oidLLDP) {
		w.mu.Lock()
		w.asked = append(w.asked, oid)
		w.mu.Unlock()
		return w.second(ctx, oid, identifierSize)
	}
	return w.scriptedWalker.Walk(ctx, oid, identifierSize)
}

// A port table in doubt is read again: the same rows are what the device gives,
// and when it now reaches the last row the crawl knows of, the rows are what the
// crawl missed. When they are others, or cannot be read, its ports may be named
// or placed wrongly: the device is sent, walks no neighbors, and is no other
// device's far end.
func TestQueryTargetReadsPortTablesInDoubtAgain(t *testing.T) {
	const ifDescr, ifName = ".1.3.6.1.2.1.2.2.1.2", ".1.3.6.1.2.1.31.1.1.1.1"
	// ifNames gives sw-a's interfaces 1 to 3 an ifName each, or none.
	ifNames := func(names ...string) map[string]snmp.PDU {
		rows := swA(ethernet1(hearsSwB), lldpPort{ifIndex: 2, name: "Ethernet2", mac: "00:00:5e:00:53:12"}, lldpPort{ifIndex: 3, name: "Ethernet3", mac: "00:00:5e:00:53:13"})
		for i := range 3 {
			oid := ifName + "." + strconv.Itoa(i+1)
			delete(rows, oid)
			if i < len(names) && names[i] != "" {
				rows[oid] = snmp.PDU{Type: gosnmp.OctetString, Value: names[i]}
			}
		}
		return rows
	}
	rows := func() map[string]snmp.PDU { return ifNames("Ethernet1", "Ethernet2") }
	later := ifNames("Ethernet1", "Ethernet2")
	later[ifName+".10"] = snmp.PDU{Type: gosnmp.OctetString, Value: "Ethernet10"}
	answer := func(rows map[string]snmp.PDU) func(context.Context, string, int) (map[string]snmp.PDU, error) {
		return (&rowWalker{rows: rows}).Walk
	}
	repeat := func(rows map[string]snmp.PDU) func(context.Context, string, int) (map[string]snmp.PDU, error) {
		return (&scriptedWalker{rowWalker: rowWalker{rows: rows}, script: map[string]walkScript{ifName: {err: snmp.ErrWalkRepeated}}}).Walk
	}
	odd := rows()
	odd[ifName+".3"] = snmp.PDU{Type: gosnmp.Null}
	fail := func(err error) func(context.Context, string, int) (map[string]snmp.PDU, error) {
		return func(context.Context, string, int) (map[string]snmp.PDU, error) { return nil, err }
	}
	for _, tc := range []struct {
		name      string
		second    func(ctx context.Context, oid string, identifierSize int) (map[string]snmp.PDU, error)
		wantError string // empty when the neighbors are read
	}{
		{name: "the same rows", second: answer(rows())},
		{name: "every row", second: answer(ifNames("Ethernet1", "Ethernet2", "Ethernet3"))},
		{name: "every row, but for an interface gone since", second: answer(ifNames("Ethernet1", "", "Ethernet3"))},
		{name: "a row of a later interface, the last one gone since", second: answer(later)},
		{name: "the same rows, and one of them again", second: repeat(rows())},
		{name: "the same rows, and a value of no SNMP type", second: answer(odd)},
		{name: "a row less", second: answer(ifNames("Ethernet1")), wantError: "a second read of " + ifName + " gave other rows"},
		{name: "a row less, and one again", second: repeat(ifNames("Ethernet1")), wantError: "a second read of " + ifName + " gave other rows"},
		{name: "no rows", second: answer(nil), wantError: "a second read of " + ifName + " gave other rows"},
		{name: "another name", second: answer(ifNames("Eth1", "Ethernet2")), wantError: "a second read of " + ifName + " gave other rows"},
		{name: "every row, and another name", second: answer(ifNames("Eth1", "Ethernet2", "Ethernet3")), wantError: "a second read of " + ifName + " gave other rows"},
		{name: "an SNMP error", second: fail(snmp.ErrWalkErrored), wantError: "a second read of " + ifName + ": " + snmp.ErrWalkErrored.Error()},
		{name: "no answer", second: fail(errors.New("request timeout (after 0 retries)")), wantError: "a second read of " + ifName + ": request timeout (after 0 retries)"},
		{name: "a panic", second: func(context.Context, string, int) (map[string]snmp.PDU, error) { panic("second read failure") }, wantError: "panic: second read failure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &secondReadWalker{scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: rows()}}, second: func(ctx context.Context, oid string, identifierSize int) (map[string]snmp.PDU, error) {
				if oid != ifName {
					return answer(rows())(ctx, oid, identifierSize)
				}
				return tc.second(ctx, oid, identifierSize)
			}}
			logs := &lockedBuffer{}
			r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, jsonLogger(logs))
			logs.Reset()

			entities, read, err := queryNeighbors(t, r)
			require.NoError(t, err)
			requireDevice(t, entities, "sw-a")
			asked := map[string]int{}
			for _, oid := range w.walked() {
				asked[oid]++
			}
			assert.Equal(t, 1, asked[ifDescr], "a table with its last row is read once")
			assert.Equal(t, 2, asked[ifName])
			records := recordsWithMessage(t, logs, neighborReadFailed)
			if tc.wantError == "" {
				require.NotNil(t, read)
				assert.True(t, read.lldpRead)
				assert.Empty(t, records)
				return
			}
			assert.Nil(t, read)
			assert.Zero(t, asked[oidLLDPLocal+"1"], "no neighbor walk")
			require.Len(t, records, 1)
			assert.Equal(t, "WARN", records[0]["level"])
			assert.Equal(t, tc.wantError, records[0]["error"])
			assert.Empty(t, recordsAt(t, logs, "ERROR"))
		})
	}

	// The crawl found no ifDescr. The second read finds none either, since the
	// process is away once more: when it starts, or when it ends.
	crawled := swA()
	maps.DeleteFunc(crawled, func(oid string, _ snmp.PDU) bool { return strings.HasPrefix(oid, ifDescr+".") })
	for name, away := range map[string]func(read int) bool{
		"a process that comes back during the second read":   func(read int) bool { return read == 1 },
		"a process that leaves again during the second read": func(read int) bool { return read > 1 },
	} {
		t.Run(name, func(t *testing.T) {
			reads := 0
			w := &secondReadWalker{scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: crawled}}, second: func(ctx context.Context, oid string, identifierSize int) (map[string]snmp.PDU, error) {
				if strings.HasPrefix(oid, ".1.3.6.1.2.1.2.") {
					if reads++; away(reads) {
						return nil, nil
					}
				}
				return (&rowWalker{rows: swA()}).Walk(ctx, oid, identifierSize)
			}}
			logs := &lockedBuffer{}
			r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, jsonLogger(logs))
			_, read, err := queryNeighbors(t, r)
			require.NoError(t, err)
			assert.Nil(t, read)
			assert.Len(t, recordsWithMessage(t, logs, neighborReadFailed), 1)
		})
	}

	// Only tables without a row are in doubt here: no answer is not none again.
	t.Run("a second read that hangs, and panics once it is given up on", func(t *testing.T) {
		release := make(chan struct{})
		w := &secondReadWalker{scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: swA()}}, second: func(context.Context, string, int) (map[string]snmp.PDU, error) {
			<-release
			panic("late read failure")
		}}
		logs := &lockedBuffer{}
		r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, jsonLogger(logs))
		ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
		defer cancel()
		entities, _, read, err := r.queryTarget(ctx, 0, neighborTarget)
		require.NoError(t, err)
		require.NoError(t, ctx.Err(), "the crawl still has time left")
		requireDevice(t, entities, "sw-a")
		assert.Nil(t, read)
		records := recordsWithMessage(t, logs, neighborReadFailed)
		require.Len(t, records, 1)
		assert.Equal(t, "context deadline exceeded", records[0]["error"])

		close(release)
		require.Eventually(t, func() bool { return len(recordsAt(t, logs, "ERROR")) > 0 }, 5*time.Second, 10*time.Millisecond)
		assert.Equal(t, "panic: late read failure", recordsAt(t, logs, "ERROR")[0]["error"])
	})

	t.Run("a policy stopped during the second read", func(t *testing.T) {
		var r *Runner
		w := &secondReadWalker{scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: rows()}}, second: func(context.Context, string, int) (map[string]snmp.PDU, error) {
			r.cancel(errPolicyStopped)
			return nil, errors.New("request timeout (after 0 retries)")
		}}
		logs := &lockedBuffer{}
		r, _ = newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, jsonLogger(logs))
		entities, read, err := queryNeighbors(t, r)
		require.ErrorIs(t, err, errPolicyStopped)
		assert.Nil(t, entities)
		assert.Nil(t, read)
		assert.Empty(t, recordsWithMessage(t, logs, neighborReadFailed))
	})
}

// The rows a second read adds are as the crawl would have read them, whatever the
// size of the table's index in the mapping.
func TestASecondReadGivesTheCrawlItsRows(t *testing.T) {
	rows := withChassis(swA(ethernet1(hearsSwB), lldpPort{ifIndex: 2, name: "Ethernet2", mac: "00:00:5e:00:53:12"}), "1")
	for column, v := range map[string]snmp.PDU{ // a module in the chassis
		"4":  {Type: gosnmp.Integer, Value: 1},
		"5":  {Type: gosnmp.Integer, Value: 9},
		"6":  {Type: gosnmp.Integer, Value: 1},
		"7":  {Type: gosnmp.OctetString, Value: "Module 1"},
		"11": {Type: gosnmp.OctetString, Value: "SN2"},
	} {
		rows[oidEntPhysical+column+".2"] = v
	}
	whole := &rowWalker{rows: rows}
	sizes, cuts := map[string]int{}, map[string][]string{}
	for _, g := range portTables {
		for i, table := range g.tables {
			sizes[table] = i%2 + 1
			cuts[table] = []string{table}
			if i > 0 {
				cuts["all but one of each MIB"] = append(cuts["all but one of each MIB"], table)
			}
		}
	}
	for name, tables := range cuts {
		t.Run(name, func(t *testing.T) {
			cut := maps.Clone(rows)
			for _, table := range tables {
				delete(cut, table+".2")
			}
			w := &secondReadWalker{scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: cut}}, second: whole.Walk}
			logs := &lockedBuffer{}
			r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, jsonLogger(logs))
			logs.Reset()
			crawl := func(dial snmp.ClientFactory) (*snmp.Host, mapping.ObjectIDValueMap) {
				host := snmp.NewHost(hostA, 161, 0, time.Second, &config.Authentication{}, r.logger, dial)
				oids, err := host.Walk(snmp.WithEveryRow(r.ctx), sizes)
				require.NoError(t, err)
				return host, oids
			}
			_, want := crawl((&scriptedWalker{rowWalker: *whole}).dial)
			host, oids := crawl(w.dial)
			require.NotEqual(t, want, oids)
			ok, err := r.portsReadWhole(r.ctx, r.logger, host, sizes, oids)
			require.NoError(t, err)
			assert.True(t, ok)
			assert.Equal(t, want, oids)
			assert.Empty(t, recordsWithMessage(t, logs, neighborReadFailed))
		})
	}
}

// A row the device cannot read ends every table that has it at an SNMP error, in
// the second read as in the first: a port table that has no other end gives no
// cables, and one no port needs costs none. With cables off the crawl does not
// ask twice and says nothing.
func TestQueryTargetPortTablesThatAlwaysFail(t *testing.T) {
	const inPart = "table walk ended at an SNMP error; keeping what was collected"
	noCables := strings.Replace(neighborPolicy, "discover_cables: true", "discover_cables: false", 1)
	crawl := func(t *testing.T, policyYAML, oid string) (*scriptedWalker, *neighborRead, *lockedBuffer) {
		rows := withChassis(swA(), "1")
		rows[oidSysObjectID] = snmp.PDU{Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.9.1.1"} // for the vendor's own tables
		delete(rows, oid+".1")
		w := &scriptedWalker{rowWalker: rowWalker{rows: rows}, script: map[string]walkScript{oid: {err: snmp.ErrWalkErrored}}}
		r, logs := newNeighborRunner(t, policyYAML, w)
		entities, read, err := queryNeighbors(t, r)
		require.NoError(t, err)
		requireDevice(t, entities, "sw-a")
		return w, read, logs
	}
	for oid, whole := range map[string]bool{
		".1.3.6.1.2.1.31.1.1.1.1":       false, // ifName
		".1.3.6.1.2.1.31.1.1.1.18":      true,  // ifAlias
		".1.3.6.1.4.1.9.9.68.1.2.2.1.2": true,  // vmVlan, one of the vendor's
	} {
		t.Run(oid, func(t *testing.T) {
			w, read, logs := crawl(t, neighborPolicy, oid)
			assert.Len(t, recordsWithMessage(t, logs, inPart), 1)
			failed := recordsWithMessage(t, logs, neighborReadFailed)
			if whole {
				require.NotNil(t, read)
				assert.True(t, read.lldpRead)
				assert.Empty(t, failed)
			} else {
				assert.Nil(t, read)
				assert.False(t, slices.ContainsFunc(w.walked(), func(oid string) bool { return strings.HasPrefix(oid, oidLLDP) }))
				require.Len(t, failed, 1)
				assert.Equal(t, "a second read of "+oid+": "+snmp.ErrWalkErrored.Error(), failed[0]["error"])
			}

			_, read, logs = crawl(t, noCables, oid)
			assert.Nil(t, read)
			assert.Empty(t, recordsWithMessage(t, logs, inPart))
			assert.Empty(t, recordsWithMessage(t, logs, neighborReadFailed))
		})
	}
}

// The crawl walks each table of the groups under that object ID, by which it
// names a table an SNMP error ended, and the first of each group ahead of its
// others.
func TestPortTablesAreTablesOfTheCrawl(t *testing.T) {
	w := &scriptedWalker{rowWalker: rowWalker{rows: swA()}}
	r, _ := newNeighborRunner(t, strings.Replace(neighborPolicy, "discover_cables: true", everyInventoryTable+"discover_cables: true", 1), w)
	_, _, err := queryNeighbors(t, r)
	require.NoError(t, err)
	assert.Equal(t, []string{oidSysName, ".1.3.6.1.2.1.47.1.1.1.1.5", ".1.3.6.1.2.1.17.1.4.1.2", ".1.3.6.1.2.1.2.2.1.2"}, w.walked()[:4])
	for _, g := range append(slices.Clone(portTables), bridgePorts) {
		assert.Contains(t, w.walked()[:4], g.tables[0])
		assert.Subset(t, w.walked(), g.tables)
		assert.Subset(t, w.walked(), g.others)
		if g.inStack != "" {
			assert.Contains(t, w.walked(), g.inStack)
		}
	}
}

// everyInventoryTable are the options the crawl needs to walk every table of the
// inventory it knows.
const everyInventoryTable = "discover_modules: full\n        discover_asset_tags: true\n        "

// sharedAddress is an address more than one device answers: each SNMP session
// reaches the next of them, and the last one from then on.
type sharedAddress struct {
	scriptedWalker
	devices  []map[string]snmp.PDU
	sessions int
}

func (w *sharedAddress) dial(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
	return w, nil
}

func (w *sharedAddress) Connect() error {
	w.sessions++
	w.rows = w.devices[0]
	if len(w.devices) > 1 {
		w.devices = w.devices[1:]
	}
	return nil
}

// Two devices can answer one address, such as a gateway address a pair shares
// or a cluster's at a failover, and the neighbor walk is a session of its own.
// What another device than the one the crawl read heard is no neighbor data of
// this one: the walk failed, whichever of its tables the other one answered.
func TestQueryTargetNeighborsOfAnotherDeviceAreNotRead(t *testing.T) {
	named := func(sysName string) map[string]snmp.PDU {
		return lldpAgent(sysName, chassisA, ethernet1(hearsSwB))
	}
	swB := lldpAgent("sw-b", chassisB, ethernet1(heard("sw-c", chassisC, "Ethernet3")))
	takenOver := func(after string, by map[string]snmp.PDU) func(w *sharedAddress) {
		return func(w *sharedAddress) {
			w.script = map[string]walkScript{after: {before: func() { w.rows = by }}}
		}
	}
	for _, tc := range []struct {
		name        string
		crawl, walk map[string]snmp.PDU // the devices that answer each
		during      func(w *sharedAddress)
		wantError   string // empty when the neighbors are read
	}{
		{name: "one device", crawl: swA(), walk: swA()},
		{name: "one device that gives no name", crawl: named(""), walk: named("")},
		{name: "one device with spaces around its name", crawl: named(" sw-a "), walk: named(" sw-a ")},
		{name: "another device", crawl: swA(), walk: silentSwB(), wantError: `another device answered: sysName "sw-b" after "sw-a"`},
		{name: "one that gives no name", crawl: swA(), walk: named(""), wantError: `another device answered: sysName "" after "sw-a"`},
		{name: "one after a device that gives no name", crawl: named(""), walk: swA(), wantError: `another device answered: sysName "sw-a" after ""`},
		{name: "a name that differs in case", crawl: swA(), walk: named("SW-A"), wantError: `another device answered: sysName "SW-A" after "sw-a"`},
		{name: "a name that differs in a space", crawl: swA(), walk: named("sw-a "), wantError: `another device answered: sysName "sw-a " after "sw-a"`},
		{name: "a name that differs in its domain", crawl: named("fw.east.example"), walk: named("fw.west.example"), wantError: `another device answered: sysName "fw.west.example" after "fw.east.example"`},
		{name: "one that took over after the first table", crawl: swA(), walk: swA(), during: takenOver(oidLLDPLocal+"1", swB), wantError: `another device answered: sysName "sw-b" after "sw-a"`},
		{name: "one that took over after the last table", crawl: swA(), walk: swA(), during: takenOver(oidLLDPRemote+"9", swB), wantError: `another device answered: sysName "sw-b" after "sw-a"`},
		{name: "one without neighbors that took over after the last table", crawl: swA(), walk: swA(), during: takenOver(oidLLDPRemote+"9", silentSwB()), wantError: oidLLDPRemote + "9 has no rows left at the end of the walk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &sharedAddress{devices: []map[string]snmp.PDU{tc.crawl, tc.walk}}
			if tc.during != nil {
				tc.during(w)
			}
			logs := &lockedBuffer{}
			r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, jsonLogger(logs))
			logs.Reset()

			_, read, err := queryNeighbors(t, r)
			require.NoError(t, err)
			require.NotNil(t, read)
			assert.Equal(t, "Ethernet1", read.data.Interfaces[1].Name, "the device's own walk is kept")
			records := recordsWithMessage(t, logs, neighborWalkFailed)
			if tc.wantError == "" {
				assert.True(t, read.lldpRead)
				assert.Len(t, read.data.Rem, 1)
				assert.Empty(t, records)
				return
			}
			assert.False(t, read.lldpRead)
			assert.Empty(t, read.data.Rem)
			assert.Empty(t, read.data.LocPorts)
			assert.Nil(t, read.data.LocChassis)
			require.Len(t, records, 1)
			assert.Equal(t, "WARN", records[0]["level"])
			assert.Equal(t, tc.wantError, records[0]["error"])
		})
	}
}

// A vendor's tables can include the name, and another device can answer for them
// too: the neighbor walk is compared with the name the crawl began with.
func TestQueryTargetComparesTheNameTheCrawlBeganWith(t *testing.T) {
	for name, tc := range map[string]struct {
		sysName   string // of the device the crawl reads
		wantError string
	}{
		"a name":  {sysName: "sw-a", wantError: `another device answered: sysName "sw-b" after "sw-a"`},
		"no name": {wantError: `another device answered: sysName "sw-b" after ""`},
	} {
		t.Run(name, func(t *testing.T) {
			crawled := swA()
			if tc.sysName == "" {
				delete(crawled, oidSysName)
			}
			crawled[oidSysObjectID] = snmp.PDU{Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.9.1.1"}
			swB := lldpAgent("sw-b", chassisB, ethernet1(heard("sw-c", chassisC, "Ethernet3")))
			w := &sharedAddress{devices: []map[string]snmp.PDU{crawled, swB}} // swB from the vendor's tables on
			logs := &lockedBuffer{}
			r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, jsonLogger(logs))
			r.mappingConfig = &config.Mapping{Entries: append(slices.Clone(r.mappingConfig.Entries),
				config.MappingEntry{OID: oidSysName, Entity: "device", Field: "name", Vendor: "cisco"})}
			logs.Reset()

			entities, read, err := queryNeighbors(t, r)
			require.NoError(t, err)
			require.Equal(t, 4, w.sessions, "the crawl's, the vendor's, a table's second read and the neighbor walk's")
			var names []string
			for _, e := range entities {
				if d, ok := e.(*diode.Device); ok {
					var sent string
					if d.GetName() != nil {
						sent = *d.GetName()
					}
					names = append(names, sent)
				}
			}
			assert.Equal(t, []string{tc.sysName}, names)
			require.NotNil(t, read)
			assert.False(t, read.lldpRead)
			records := recordsWithMessage(t, logs, neighborWalkFailed)
			require.Len(t, records, 1)
			assert.Equal(t, tc.wantError, records[0]["error"])
		})
	}
}

// A second read can reach the other device of a shared address. Rows the crawl
// did not have are not this device's then, and it is left without cables. The
// same rows settle the table, whoever gave them.
func TestQueryTargetOfASharedAddressTakesNoRowsOfTheOtherDevice(t *testing.T) {
	const ifName = ".1.3.6.1.2.1.31.1.1.1.1"
	named := func(sysName string, ifNames int) map[string]snmp.PDU {
		rows := lldpAgent(sysName, chassisA, ethernet1(hearsSwB), lldpPort{ifIndex: 2, name: "Ethernet2", mac: "00:00:5e:00:53:12"})
		for i := 2; i > ifNames; i-- {
			delete(rows, ifName+"."+strconv.Itoa(i))
		}
		return rows
	}
	for name, tc := range map[string]struct {
		ifNames   int
		wantError string // empty when the neighbors are read
	}{
		"the same rows": {ifNames: 1},
		"one row more":  {ifNames: 2, wantError: "a second read of " + ifName + `: another device answered: .1.3.6.1.2.1.1.5.0 is "sw-b" after "sw-a"`},
		"none of them":  {ifNames: 0, wantError: "a second read of " + ifName + `: another device answered: .1.3.6.1.2.1.1.5.0 is "sw-b" after "sw-a"`},
	} {
		t.Run(name, func(t *testing.T) {
			crawled, other := named("sw-a", 1), named("sw-b", tc.ifNames)
			// The crawl, two second reads and the neighbor walk.
			w := &sharedAddress{devices: []map[string]snmp.PDU{crawled, other, other, crawled}}
			logs := &lockedBuffer{}
			r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, jsonLogger(logs))
			logs.Reset()

			entities, read, err := queryNeighbors(t, r)
			require.NoError(t, err)
			requireDevice(t, entities, "sw-a")
			records := recordsWithMessage(t, logs, neighborReadFailed)
			if tc.wantError == "" {
				require.NotNil(t, read)
				assert.True(t, read.lldpRead)
				assert.Empty(t, records)
				assert.Equal(t, 4, w.sessions)
				return
			}
			assert.Nil(t, read)
			require.Len(t, records, 1)
			assert.Equal(t, tc.wantError, records[0]["error"])
		})
	}
}

// The crawl of an address two gateways share reaches one of them, and its
// neighbor walk the other. The port the other one is heard on gets no cable to
// the first, and the first one's own link still goes out when the far end's
// report proves it.
func TestASharedAddressMakesNoWrongCable(t *testing.T) {
	const macC4 = "00:00:5e:00:53:34"
	gateway := func(name, chassisMAC, portMAC, farPort string) map[string]snmp.PDU {
		return lldpAgent(name, chassisMAC, lldpPort{ifIndex: 1, name: "Ethernet1", mac: portMAC, hears: []lldpHeard{heard("sw-c", chassisC, farPort)}})
	}
	for name, tc := range map[string]struct {
		portMACs [2]string // of gw-a and gw-b
		want     [][2]string
	}{
		"ports with MACs of their own":    {[2]string{macA1, macB7}, nil},
		"ports that give the chassis MAC": {[2]string{chassisA, chassisB}, [][2]string{{"gw-a/Ethernet1", "sw-c/Ethernet3"}}},
	} {
		t.Run(name, func(t *testing.T) {
			lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
				hostB: lldpAgent("sw-c", chassisC,
					lldpPort{ifIndex: 3, name: "Ethernet3", mac: macC3, hears: []lldpHeard{heard("gw-a", chassisA, "Ethernet1")}},
					lldpPort{ifIndex: 4, name: "Ethernet4", mac: macC4, hears: []lldpHeard{heard("gw-b", chassisB, "Ethernet1")}}),
			})
			lab.agents.set(hostA, &sharedAddress{devices: []map[string]snmp.PDU{
				gateway("gw-a", chassisA, tc.portMACs[0], "Ethernet3"),
				gateway("gw-b", chassisB, tc.portMACs[1], "Ethernet4"),
			}})
			lab.read(0)
			lab.read(1)
			lab.pause()

			var got [][2]string
			for _, c := range cablesIn(lab.client.recorded()...) {
				got = append(got, endNames(t, c))
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// An address passes from gw-a to gw-b while it is read, after each of the
// tables in turn. The names of one gateway's ports and what the other one hears
// make no cable: every one sent is a link one of them has.
func TestAnAddressTakenOverWhileItIsReadMakesNoWrongCable(t *testing.T) {
	links := map[[2]string]bool{}
	var far []lldpPort
	gateway := func(name, chassisMAC, card string) map[string]snmp.PDU {
		var ports []lldpPort
		for i := 1; i <= 2; i++ {
			n := len(far) + 1
			port, farPort := fmt.Sprintf("%s1/%d", card, i), fmt.Sprintf("Ethernet%d", n)
			ports = append(ports, lldpPort{ifIndex: i, name: port, mac: fmt.Sprintf("00:00:5e:00:53:1%d", n), hears: []lldpHeard{heard("sw-c", chassisC, farPort)}})
			far = append(far, lldpPort{ifIndex: n, name: farPort, mac: fmt.Sprintf("00:00:5e:00:53:3%d", n), hears: []lldpHeard{heard(name, chassisMAC, port)}})
			links[[2]string{name + "/" + port, "sw-c/" + farPort}] = true
		}
		return lldpAgent(name, chassisMAC, ports...)
	}
	gwA, gwB := gateway("gw-a", chassisA, "GigabitEthernet"), gateway("gw-b", chassisB, "TenGigE")

	read := func(t *testing.T, tables int32) (cables, left int) {
		lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostB: lldpAgent("sw-c", chassisC, far...)})
		w := &leavingWalker{rowWalker: rowWalker{rows: gwA}, left: gwB}
		w.stays.Store(tables)
		lab.agents.set(hostA, w)
		lab.read(0)
		lab.read(1)
		lab.pause()
		for _, c := range cablesIn(lab.client.recorded()...) {
			assert.Contains(t, links, endNames(t, c), "taken over after %d tables", tables)
			cables++
		}
		return cables, int(w.stays.Load())
	}
	const more = 1000
	cables, left := read(t, more)
	require.Equal(t, 4, cables, "two links, each from both ends")
	for tables := range more - left + 1 {
		read(t, int32(tables))
	}
}

// Each session to a pair's address can reach either gateway. The crawl reads one
// of them, but for the last row of a table its ports are known by, and the other
// one has another card there. Whichever of them the second reads and the neighbor
// walk reach, every cable sent is a link one of them has.
func TestSessionsThatReachEitherDeviceMakeNoWrongCable(t *testing.T) {
	links := map[[2]string]bool{}
	var far []lldpPort
	gateway := func(name, chassisMAC, card string) map[string]snmp.PDU {
		var ports []lldpPort
		for i, port := range []string{"GigabitEthernet1/1", card + "2/1"} {
			n := len(far) + 1
			farPort := fmt.Sprintf("Ethernet%d", n)
			ports = append(ports, lldpPort{ifIndex: i + 1, name: port, mac: fmt.Sprintf("00:00:5e:00:53:1%d", n), hears: []lldpHeard{heard("sw-c", chassisC, farPort)}})
			far = append(far, lldpPort{ifIndex: n, name: farPort, mac: fmt.Sprintf("00:00:5e:00:53:3%d", n), hears: []lldpHeard{heard(name, chassisMAC, port)}})
			links[[2]string{name + "/" + port, "sw-c/" + farPort}] = true
		}
		return lldpAgent(name, chassisMAC, ports...)
	}
	pair := []map[string]snmp.PDU{gateway("gw-a", chassisA, "TenGigE"), gateway("gw-b", chassisB, "GigabitEthernet")}

	const sessions = 4 // the crawl, two second reads and the neighbor walk
	for _, table := range portTables[len(portTables)-1].tables {
		t.Run(table, func(t *testing.T) {
			for reached := range 1 << sessions {
				var answers []map[string]snmp.PDU
				for i := range sessions {
					answers = append(answers, pair[reached>>i&1])
				}
				answers[0] = maps.Clone(answers[0])
				delete(answers[0], table+".2")

				lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostB: lldpAgent("sw-c", chassisC, far...)})
				w := &sharedAddress{devices: answers}
				lab.agents.set(hostA, w)
				lab.read(0)
				lab.read(1)
				lab.pause()
				cables := cablesIn(lab.client.recorded()...)
				for _, c := range cables {
					assert.Contains(t, links, endNames(t, c), "sessions %0*b", sessions, reached)
				}
				if reached == 0 {
					assert.Len(t, cables, 4, "two links, each from both ends")
					assert.Equal(t, sessions, w.sessions)
				}
			}
		})
	}
}

// A crawl two devices answered is no read of either, though no table of it is
// in doubt: the device is sent, without a neighbor walk, and is no other
// device's far end.
func TestQueryTargetOfTwoDevicesHasNoNeighborRead(t *testing.T) {
	other := withChassis(silentSwB(), "1")
	other[".1.3.6.1.2.1.17.1.4.1.2.1"] = snmp.PDU{Type: gosnmp.Integer, Value: 1}
	w := &leavingWalker{rowWalker: rowWalker{rows: swA()}, left: other}
	w.stays.Store(1) // the name
	logs := &lockedBuffer{}
	r, _ := newPolicyRunner(t, neighborPolicy, func(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
		return w, nil
	}, &recordingClient{}, jsonLogger(logs))

	entities, read, err := queryNeighbors(t, r)
	require.NoError(t, err)
	requireDevice(t, entities, "sw-a")
	assert.Nil(t, read)
	records := recordsWithMessage(t, logs, neighborReadFailed)
	require.Len(t, records, 1)
	assert.Equal(t, `another device answered: .1.3.6.1.2.1.1.5.0 is "sw-b" after "sw-a"`, records[0]["error"])
	assert.Empty(t, recordsWithMessage(t, logs, neighborWalkFailed))
}

// A panic in the neighbor walk costs the device nothing, and is logged once,
// with its stack, as a failed neighbor walk.
func TestQueryTargetNeighborPanicKeepsTheDevice(t *testing.T) {
	w := &scriptedWalker{rowWalker: rowWalker{rows: swA()}, script: map[string]walkScript{
		oidLLDP: {panic: true},
	}}
	r, logs := newNeighborRunner(t, neighborPolicy, w)

	entities, read, err := queryNeighbors(t, r)
	require.NoError(t, err)
	requireDevice(t, entities, "sw-a")
	require.NotNil(t, read)
	assert.False(t, read.lldpRead)

	records := recordsWithMessage(t, logs, neighborWalkFailed)
	require.Len(t, records, 1)
	assert.Equal(t, "WARN", records[0]["level"])
	assert.Equal(t, "panic: neighbor walk failure", records[0]["error"])
	assert.Contains(t, records[0]["stack"], "goroutine")
	assert.Empty(t, recordsAt(t, logs, "ERROR"), "the panic is logged once")
}

// A neighbor walk that hangs is given up on while the crawl still has time
// left, and the device is returned.
func TestQueryTargetNeighborTimeoutKeepsTheDevice(t *testing.T) {
	w := &scriptedWalker{rowWalker: rowWalker{rows: swA()}, script: map[string]walkScript{
		oidLLDP: {block: true},
	}}
	r, logs := newNeighborRunner(t, neighborPolicy, w)

	ctx, cancel := context.WithTimeout(r.ctx, 2*time.Second)
	defer cancel()
	entities, _, read, err := r.queryTarget(ctx, 0, neighborTarget)
	require.NoError(t, err)
	require.NoError(t, ctx.Err(), "the crawl still has time left")
	requireDevice(t, entities, "sw-a")
	require.NotNil(t, read)
	assert.False(t, read.lldpRead)
	records := recordsWithMessage(t, logs, neighborWalkFailed)
	require.Len(t, records, 1)
	assert.Equal(t, "context deadline exceeded", records[0]["error"])
}

// A policy stopped during the neighbor walk ends the crawl as stopped, not
// as a failed neighbor walk. A panic in that walk is logged once, whether the
// crawl gave up on the walk or still got its result.
func TestQueryTargetStoppedDuringNeighborWalk(t *testing.T) {
	stopped := func(t *testing.T, script walkScript, crawlEnds bool) *lockedBuffer {
		var r *Runner
		script.before = func() { r.cancel(errPolicyStopped) }
		w := &scriptedWalker{rowWalker: rowWalker{rows: swA()}, script: map[string]walkScript{oidLLDP: script}}
		r, logs := newNeighborRunner(t, neighborPolicy, w)

		ctx := t.Context()
		if crawlEnds {
			ctx = r.ctx
		}
		entities, _, read, err := r.queryTarget(ctx, 0, neighborTarget)
		require.ErrorIs(t, err, errPolicyStopped)
		assert.Nil(t, entities)
		assert.Nil(t, read)
		assert.Empty(t, recordsWithMessage(t, logs, neighborWalkFailed))
		return logs
	}
	for _, crawlEnds := range []bool{true, false} {
		t.Run(fmt.Sprintf("the crawl's own context ends: %t", crawlEnds), func(t *testing.T) {
			stopped(t, walkScript{err: errors.New("request timeout (after 0 retries)")}, crawlEnds)

			logs := stopped(t, walkScript{panic: true}, crawlEnds)
			require.Eventually(t, func() bool { return len(recordsAt(t, logs, "ERROR")) > 0 }, 5*time.Second, time.Millisecond)
			records := recordsAt(t, logs, "ERROR")
			require.Len(t, records, 1)
			assert.Equal(t, "panic: neighbor walk failure", records[0]["error"])
		})
	}
}

// A device that answers the LLDP walk with nothing has not been read, and is
// asked nothing twice.
func TestQueryTargetEmptyLLDPIsNotRead(t *testing.T) {
	w := &scriptedWalker{rowWalker: rowWalker{rows: lldpAgent("sw-a", "", lldpPort{ifIndex: 1, name: "Ethernet1"})}}
	r, _ := newNeighborRunner(t, neighborPolicy, w)

	entities, read, err := queryNeighbors(t, r)
	require.NoError(t, err)
	requireDevice(t, entities, "sw-a")
	require.NotNil(t, read)
	assert.False(t, read.lldpRead)
	asked := map[string]int{}
	for _, oid := range w.walked() {
		asked[oid]++
	}
	for _, column := range lldpColumns() {
		assert.Equal(t, 1, asked[column], column)
	}
}

func TestQueryTargetVendorNumbering(t *testing.T) {
	for sysObjectID, want := range map[string]bool{
		".1.3.6.1.4.1.2636.1.1.1.2.1": true,
		".1.3.6.1.4.1.99999.1":        false,
	} {
		t.Run(sysObjectID, func(t *testing.T) {
			rows := swA()
			rows[oidSysObjectID] = snmp.PDU{Type: gosnmp.ObjectIdentifier, Value: sysObjectID}
			w := &scriptedWalker{rowWalker: rowWalker{rows: rows}}
			r, _ := newNeighborRunner(t, neighborPolicy, w)

			_, read, err := queryNeighbors(t, r)
			require.NoError(t, err)
			require.NotNil(t, read)
			assert.Equal(t, want, read.numberIsIfIndex)
		})
	}
}

// A panic while the read is built is one warning and no read.
func TestReadNeighborsPanicIsOneWarning(t *testing.T) {
	logs := &lockedBuffer{}
	r := &Runner{}
	// An address entity the read cannot follow.
	read := r.readNeighbors(jsonLogger(logs), nil, nil, false, "", []diode.Entity{(*diode.IPAddress)(nil)}, nil, nil, nil)
	assert.Nil(t, read)
	records := recordsWithMessage(t, logs, neighborReadFailed)
	require.Len(t, records, 1)
	assert.Equal(t, "WARN", records[0]["level"])
	assert.Contains(t, records[0]["stack"], "goroutine")
	assert.Len(t, logRecords(t, logs.String()), 1)
}

// LLDP objects in the device's own walk are no neighbor read: only a
// complete neighbor walk reads the device.
func TestReadNeighborsNeedsTheNeighborWalk(t *testing.T) {
	oids := mapping.ObjectIDValueMap{
		oidLLDPLocal + "1.0":      {Value: "4"},
		oidLLDPLocal + "2.0":      {Value: chassisA},
		oidLLDPRemote + "4.0.1.1": {Value: "4"},
		oidLLDPRemote + "5.0.1.1": {Value: chassisB},
		oidLLDPRemote + "6.0.1.1": {Value: "5"},
		oidLLDPRemote + "7.0.1.1": {Value: "Ethernet7"},
	}
	read := (&Runner{}).readNeighbors(slog.New(slog.DiscardHandler), oids, nil, false, "", nil, nil, nil, nil)
	require.NotNil(t, read)
	assert.False(t, read.lldpRead)
}

// readOfRows is a read of sw-a, whose Ethernet1 hears rows neighbors, each
// under a system name of its own. It logs as JSON to logs.
func readOfRows(logs *lockedBuffer, rows int) ([]diode.Entity, *neighborRead) {
	dev := &diode.Device{Name: diode.String("sw-a")}
	eth1 := &diode.Interface{Name: diode.String("Ethernet1"), Type: diode.String("1000base-t"), Device: dev}
	oids := mapping.ObjectIDValueMap{
		".1.3.6.1.2.1.1.5.0":        {Value: "sw-a"},
		".1.3.6.1.2.1.2.2.1.2.1":    {Value: "Ethernet1"},
		".1.3.6.1.2.1.31.1.1.1.1.1": {Value: "Ethernet1"},
	}
	lldp := mapping.ObjectIDValueMap{
		oidLLDPLocal + "1.0":     {Value: "4"},
		oidLLDPLocal + "2.0":     {Value: rawMAC(chassisA)},
		oidLLDPLocal + "7.1.2.1": {Value: "5"},
		oidLLDPLocal + "7.1.3.1": {Value: "Ethernet1"},
	}
	for i := range rows {
		lldp[oidLLDPRemote+"9.0.1."+strconv.Itoa(i+1)] = mapping.Value{Value: fmt.Sprintf("sw-%05d", i)}
	}
	entities := []diode.Entity{dev, eth1}
	read := (&Runner{}).readNeighbors(jsonLogger(logs), oids, lldp, true, "", entities, map[*diode.Interface]int{eth1: 1}, nil, nil)
	return entities, read
}

// A neighbor table over the row limit is not read: the device goes without
// cables, as when its neighbors could not be read, and one warning says why.
func TestNeighborTableOverTheLimitIsNotRead(t *testing.T) {
	logs := &lockedBuffer{}
	entities, read := readOfRows(logs, neighbors.MaxRemoteRows+1)
	require.NotNil(t, read)

	rec, _, ok := buildNeighborRecord(entities, read)
	require.True(t, ok)
	assert.False(t, rec.LLDPRead)
	assert.Nil(t, rec.ChassisID)
	assert.Empty(t, rec.Neighbors)
	assert.Empty(t, rec.Unplaced)
	require.Len(t, rec.Interfaces, 1, "its port can still be a far end")
	assert.Nil(t, rec.Interfaces[0].PortID)

	records := recordsWithMessage(t, logs, neighborTableOverLimit)
	require.Len(t, records, 1)
	assert.Equal(t, "WARN", records[0]["level"])
	assert.InDelta(t, neighbors.MaxRemoteRows+1, records[0]["rows"], 0)
	assert.InDelta(t, neighbors.MaxRemoteRows, records[0]["limit"], 0)
	assert.Len(t, logRecords(t, logs.String()), 1)
}

func TestNeighborTableAtTheLimitIsRead(t *testing.T) {
	logs := &lockedBuffer{}
	entities, read := readOfRows(logs, neighbors.MaxRemoteRows)
	require.NotNil(t, read)

	rec, _, ok := buildNeighborRecord(entities, read)
	require.True(t, ok)
	assert.True(t, rec.LLDPRead)
	assert.NotNil(t, rec.ChassisID)
	assert.Len(t, rec.Neighbors, neighbors.MaxRemoteRows)
	assert.Empty(t, logs.String())
}

// The lines the cable step logs.
const (
	cablesLine      = "cables"
	oneEndLine      = "cable on one end's word"
	noCableLine     = "neighbor without a cable"
	cablesRefused   = "cables not accepted"
	cableStepFailed = "cable step failed; the device was sent without cables"
	noPauseLine     = "the policy's reads do not pause; no cable is sent until they do"
)

const (
	hostA = "192.0.2.1"
	hostB = "192.0.2.2"
	macA1 = "00:00:5e:00:53:11"
	macB7 = "00:00:5e:00:53:27"
)

// hearsSwB is a row of sw-b's Ethernet7.
var hearsSwB = heard("sw-b", chassisB, "Ethernet7")

// ethernet1 is sw-a's Ethernet1, hearing the rows it is given.
func ethernet1(hears ...lldpHeard) lldpPort {
	return lldpPort{ifIndex: 1, name: "Ethernet1", mac: macA1, hears: hears}
}

// swB is sw-b, whose Ethernet7 hears sw-a's Ethernet1.
func swB(ports ...lldpPort) map[string]snmp.PDU {
	if len(ports) == 0 {
		ports = []lldpPort{{ifIndex: 7, name: "Ethernet7", mac: macB7, hears: []lldpHeard{heard("sw-a", chassisA, "Ethernet1")}}}
	}
	return lldpAgent("sw-b", chassisB, ports...)
}

// silentSwB is sw-b with LLDP on and nothing heard on its Ethernet7.
func silentSwB() map[string]snmp.PDU {
	return swB(lldpPort{ifIndex: 7, name: "Ethernet7", mac: macB7})
}

// cablePolicy is policy p1 with discover_cables on, a tag in its defaults and
// authentication. options are more lines under options, targets the entries
// under targets, each starting with a line break.
func cablePolicy(options, targets string) string {
	return `
policies:
  p1:
    config:
      timeout: 10
      snmp_timeout: 3
      snmp_probe_timeout: 1
      defaults:
        tags: [lab-cables]
      options:
        discover_cables: true` + options + `
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: example-community
      targets:` + targets + "\n"
}

// bothTargets lists sw-a's address, then sw-b's.
const bothTargets = `
        - host: 192.0.2.1
        - host: 192.0.2.2`

// agentsByHost hands each crawl the walker of its host. A test may swap a
// host's walker between reads, or refuse a community.
type agentsByHost struct {
	mu      sync.Mutex
	walkers map[string]snmp.Walker
	refused string
}

func (a *agentsByHost) dial(host string, _ uint16, _ int, _ time.Duration, auth *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if auth != nil && a.refused != "" && auth.Community == a.refused {
		return nil, errors.New("authentication refused")
	}
	if w, ok := a.walkers[host]; ok {
		return w, nil
	}
	return nil, fmt.Errorf("no agent at %s", host)
}

func (a *agentsByHost) set(host string, w snmp.Walker) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.walkers[host] = w
}

// cableLab is a policy runner over agents picked by host, with a recording
// client.
type cableLab struct {
	t      *testing.T
	r      *Runner
	client *recordingClient
	agents *agentsByHost
	logs   *lockedBuffer // nil when the lab logs elsewhere
}

// newCableLab builds the lab of policyYAML over the rows of each host, logging
// as JSON at debug level.
func newCableLab(t *testing.T, policyYAML string, rows map[string]map[string]snmp.PDU) *cableLab {
	t.Helper()
	logs := &lockedBuffer{}
	lab := newCableLabLogging(t, policyYAML, rows, jsonLogger(logs))
	logs.Reset()
	lab.logs = logs
	return lab
}

// newCableLabLogging builds the lab of policyYAML, logging through logger.
func newCableLabLogging(t *testing.T, policyYAML string, rows map[string]map[string]snmp.PDU, logger *slog.Logger) *cableLab {
	t.Helper()
	agents := &agentsByHost{walkers: map[string]snmp.Walker{}}
	for host, r := range rows {
		agents.walkers[host] = &rowWalker{rows: r}
	}
	client := &recordingClient{}
	r, _ := newPolicyRunner(t, policyYAML, agents.dial, client, logger)
	return &cableLab{t: t, r: r, client: client, agents: agents}
}

// read crawls the policy's target i as its job does, and returns the run it
// made.
func (l *cableLab) read(i int) *Run {
	l.t.Helper()
	target := l.r.scope.Targets[i]
	l.r.runWithMetadata(i, target, "")
	runs := l.r.runStore.GetRunsForTarget("p1", target.Host, target.Port)
	require.NotEmpty(l.t, runs)
	return runs[len(runs)-1]
}

// key is the store key of target i's crawls.
func (l *cableLab) key(i int) string {
	return neighborKey(i, l.r.scope.Targets[i])
}

// recorded returns the batches ingested so far.
func (c *recordingClient) recorded() [][]diode.Entity {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.batches)
}

// answeringClient records every request and answers it as answer says; a nil
// answer accepts it.
type answeringClient struct {
	recordingClient
	answer func([]diode.Entity) (*diodepb.IngestResponse, error)
}

func (c *answeringClient) Ingest(ctx context.Context, entities []diode.Entity, opts ...diode.IngestOption) (*diodepb.IngestResponse, error) {
	_, _ = c.recordingClient.Ingest(ctx, entities, opts...)
	if c.answer == nil {
		return &diodepb.IngestResponse{}, nil
	}
	return c.answer(entities)
}

func failEveryRequest([]diode.Entity) (*diodepb.IngestResponse, error) {
	return nil, errors.New("connection refused")
}

func rejectEveryRequest([]diode.Entity) (*diodepb.IngestResponse, error) {
	return &diodepb.IngestResponse{Errors: []string{"entity rejected"}}, nil
}

// rejectCables reports errors for a request that holds a cable, and accepts
// any other.
func rejectCables(entities []diode.Entity) (*diodepb.IngestResponse, error) {
	if len(cablesIn(entities)) > 0 {
		return &diodepb.IngestResponse{Errors: []string{"cable rejected"}}, nil
	}
	return &diodepb.IngestResponse{}, nil
}

// cablesIn returns the cables among the entities of batches.
func cablesIn(batches ...[]diode.Entity) []*diode.Cable {
	var out []*diode.Cable
	for _, batch := range batches {
		for _, e := range batch {
			if c, ok := e.(*diode.Cable); ok {
				out = append(out, c)
			}
		}
	}
	return out
}

// cableWarnings returns the warnings of the neighbor pass and the cable step.
// The mapper warns on its own about the fixtures' enterprise number.
func cableWarnings(t *testing.T, logs *lockedBuffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, record := range recordsAt(t, logs, "WARN") {
		switch record["msg"] {
		case neighborWalkFailed, neighborReadFailed, cablesRefused, cableStepFailed:
			out = append(out, record)
		}
	}
	return out
}

// onlyCable requires a batch that holds one cable and nothing else.
func onlyCable(t *testing.T, batch []diode.Entity) *diode.Cable {
	t.Helper()
	require.Len(t, batch, 1)
	c, ok := batch[0].(*diode.Cable)
	require.True(t, ok, "%T", batch[0])
	return c
}

// endOf returns the interface a cable end holds.
func endOf(t *testing.T, terms []*diode.GenericObject) *diode.Interface {
	t.Helper()
	require.Len(t, terms, 1)
	iface, ok := terms[0].Object.(*diode.Interface)
	require.True(t, ok, "%T", terms[0].Object)
	require.NotNil(t, iface)
	require.NotNil(t, iface.Device)
	return iface
}

// endNames names a cable's two ends as device/port.
func endNames(t *testing.T, c *diode.Cable) [2]string {
	t.Helper()
	name := func(iface *diode.Interface) string {
		var device string
		if iface.Device.Name != nil {
			device = *iface.Device.Name
		}
		return device + "/" + iface.GetName()
	}
	return [2]string{name(endOf(t, c.ATerminations)), name(endOf(t, c.BTerminations))}
}

func tagNames(c *diode.Cable) []string {
	var names []string
	for _, tag := range c.Tags {
		names = append(names, tag.GetName())
	}
	return names
}

// The cable of a link goes out with the read that finds it, in a request of its
// own after the device's, and again with each later read of either end.
func TestCableSentWithTheSecondRead(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})

	runA := lab.readAlone(0)
	assert.Empty(t, cablesIn(lab.client.recorded()...), "sw-b is not read yet")

	runB := lab.readAlone(1)
	batches := lab.client.recorded()
	require.Len(t, batches, 3, "sw-a's device, sw-b's device, then the cable")
	requireDevice(t, batches[0], "sw-a")
	requireDevice(t, batches[1], "sw-b")
	assert.Empty(t, cablesIn(batches[:2]...))
	cable := onlyCable(t, batches[2])
	assert.Equal(t, [2]string{"sw-a/Ethernet1", "sw-b/Ethernet7"}, endNames(t, cable))
	assert.Equal(t, []string{"lab-cables"}, tagNames(cable))
	assert.Equal(t, runB.ID, cable.Metadata["run_id"])
	for i, run := range []*Run{runA, runB} {
		assert.Equal(t, RunStatusCompleted, run.Status)
		assert.Equal(t, len(batches[i]), run.EntityCount, "the device alone")
	}

	runA2 := lab.readAlone(0)
	batches = lab.client.recorded()
	require.Len(t, batches, 5)
	requireDevice(t, batches[3], "sw-a")
	again := onlyCable(t, batches[4])
	assert.Equal(t, cable.ATerminations, again.ATerminations)
	assert.Equal(t, cable.BTerminations, again.BTerminations)
	assert.Equal(t, cable.Tags, again.Tags)
	assert.Equal(t, runA2.ID, again.Metadata["run_id"])
	assert.Equal(t, RunStatusCompleted, runA2.Status)
	assert.Equal(t, len(batches[3]), runA2.EntityCount)
}

// A cable belongs to two targets, so it carries the policy's tags, not those
// of the target whose read sent it.
func TestCableTagsAreThePolicys(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", `
        - host: 192.0.2.1
        - host: 192.0.2.2
          override_defaults:
            tags: [target-tag]`), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})

	lab.readAlone(0)
	lab.readAlone(1)
	cables := cablesIn(lab.client.recorded()...)
	require.Len(t, cables, 1)
	assert.Equal(t, []string{"lab-cables"}, tagNames(cables[0]))
}

// Each end keeps the source_match its own target stamped, and never gets the
// other target's.
func TestCableEndsKeepTheirOwnSourceMatch(t *testing.T) {
	sourceMatch := func(id int) diode.Metadata { return diode.Metadata{"netbox_id": id} }
	ends := func(t *testing.T, targets string) (a, b *diode.Interface) {
		t.Helper()
		lab := newCableLab(t, cablePolicy("", targets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})
		lab.readAlone(0)
		lab.readAlone(1)
		cables := cablesIn(lab.client.recorded()...)
		require.Len(t, cables, 1)
		a, b = endOf(t, cables[0].ATerminations), endOf(t, cables[0].BTerminations)
		require.Equal(t, "Ethernet1", a.GetName(), "sw-a's end")
		require.Equal(t, "Ethernet7", b.GetName(), "sw-b's end")
		return a, b
	}

	t.Run("both targets", func(t *testing.T) {
		a, b := ends(t, `
        - host: 192.0.2.1
          netbox_id: 11
        - host: 192.0.2.2
          netbox_id: 22`)
		assert.Equal(t, sourceMatch(11), a.Device.Metadata["source_match"])
		assert.Equal(t, sourceMatch(22), b.Device.Metadata["source_match"])
	})
	t.Run("first target only", func(t *testing.T) {
		a, b := ends(t, `
        - host: 192.0.2.1
          netbox_id: 11
        - host: 192.0.2.2`)
		assert.Equal(t, sourceMatch(11), a.Device.Metadata["source_match"])
		assert.Empty(t, b.Device.Metadata)
	})
}

// A cable carries its tags, its run and its ends: any other field would be
// written over what an operator set. An end carries what finds or creates the
// interface: any other field would be written again, as old as its last read.
func TestCableCarriesNoAttributes(t *testing.T) {
	configured := func(rows map[string]snmp.PDU, ifIndex string) map[string]snmp.PDU {
		rows[".1.3.6.1.2.1.2.2.1.4."+ifIndex] = snmp.PDU{Type: gosnmp.Integer, Value: 9000}
		rows[".1.3.6.1.2.1.2.2.1.5."+ifIndex] = snmp.PDU{Type: gosnmp.Gauge32, Value: uint(1000000000)}
		rows[".1.3.6.1.2.1.2.2.1.7."+ifIndex] = snmp.PDU{Type: gosnmp.Integer, Value: 1}
		rows[".1.3.6.1.2.1.31.1.1.1.18."+ifIndex] = snmp.PDU{Type: gosnmp.OctetString, Value: "uplink"}
		return rows
	}
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: configured(swA(), "1"), hostB: configured(swB(), "7")})
	lab.readAlone(0)
	lab.readAlone(1)
	sent := 0
	for _, batch := range lab.client.recorded() {
		for _, e := range batch {
			if iface, ok := e.(*diode.Interface); ok {
				assert.Equal(t, diode.String("uplink"), iface.Description)
				assert.Equal(t, diode.Int64(9000), iface.Mtu)
				assert.Equal(t, diode.Bool(true), iface.Enabled)
				assert.NotNil(t, iface.Speed)
				sent++
			}
		}
	}
	require.Equal(t, 2, sent, "the ports themselves are sent with their attributes")
	cables := cablesIn(lab.client.recorded()...)
	require.Len(t, cables, 1)

	pc, ok := cables[0].ConvertToProtoMessage().(*diodepb.Cable)
	require.True(t, ok)
	assert.Nil(t, pc.Status)
	assert.Nil(t, pc.Type)
	assert.Nil(t, pc.Label)
	assert.Nil(t, pc.Description)
	for _, end := range []*diode.Interface{endOf(t, cables[0].ATerminations), endOf(t, cables[0].BTerminations)} {
		assert.Equal(t, &diode.Interface{Device: end.Device, Name: end.Name, Type: end.Type, PrimaryMacAddress: end.PrimaryMacAddress}, end)
		assert.NotContains(t, end.Device.Metadata, "run_id")
	}
}

func TestNoCableWhenOptionOff(t *testing.T) {
	policy := strings.Replace(cablePolicy("", bothTargets), "discover_cables: true", "discover_cables: false", 1)
	lab := newCableLab(t, policy, map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})
	assert.Nil(t, lab.r.neighborStore)

	assert.Equal(t, RunStatusCompleted, lab.read(0).Status)
	assert.Equal(t, RunStatusCompleted, lab.read(1).Status)
	batches := lab.client.recorded()
	assert.Len(t, batches, 2, "the two devices and nothing else")
	assert.Empty(t, cablesIn(batches...))
}

// A link only one end reports gets a cable by default, and none when the
// policy asks for both ends. The read of the end that hears it sends it, once
// the other device is known.
func TestRequireBothEnds(t *testing.T) {
	rows := func() map[string]map[string]snmp.PDU {
		return map[string]map[string]snmp.PDU{hostA: swA(), hostB: silentSwB()}
	}
	t.Run("default", func(t *testing.T) {
		lab := newCableLab(t, cablePolicy("", bothTargets), rows())
		lab.readAlone(1)
		lab.readAlone(0)
		assert.Len(t, cablesIn(lab.client.recorded()...), 1)
	})
	t.Run("both ends required", func(t *testing.T) {
		lab := newCableLab(t, cablePolicy("\n        cables_require_both_ends: true", bothTargets), rows())
		lab.readAlone(1)
		lab.readAlone(0)
		assert.Empty(t, cablesIn(lab.client.recorded()...))
	})
}

// A device whose neighbor walk failed is sent as today, and its ports can
// still be the far end of a link another device reports: without the walk its
// own chassis ID is unknown, so the row proves it by the MAC of one of its
// ports, which the device pass read.
func TestUnreadNeighborDataStillGivesAFarEnd(t *testing.T) {
	byPortMAC := swB(lldpPort{ifIndex: 7, name: "Ethernet7", mac: macB7, hears: []lldpHeard{heard("sw-a", macA1, "Ethernet1")}})
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostB: byPortMAC})
	lab.agents.set(hostA, &scriptedWalker{rowWalker: rowWalker{rows: swA()}, script: map[string]walkScript{
		oidLLDP: {err: errors.New("neighbor walk refused")},
	}})

	runA := lab.readAlone(0)
	assert.Equal(t, RunStatusCompleted, runA.Status)
	batches := lab.client.recorded()
	require.Len(t, batches, 1)
	requireDevice(t, batches[0], "sw-a")
	require.Len(t, recordsWithMessage(t, lab.logs, neighborWalkFailed), 1)

	lab.readAlone(1)
	cables := cablesIn(lab.client.recorded()...)
	require.Len(t, cables, 1)
	assert.Equal(t, [2]string{"sw-a/Ethernet1", "sw-b/Ethernet7"}, endNames(t, cables[0]))
	lines := recordsWithMessage(t, lab.logs, oneEndLine)
	require.Len(t, lines, 1)
	assert.Equal(t, neighbors.WhyFarDeviceNotRead, lines[0]["why"])
}

// A port the device gives no name is sent as "unknown", as every other one of
// the device is, now or on a later read. No cable goes there, whichever end
// reports it. The MAC of such a port still proves the device, as it does here
// when sw-a serves no LLDP data.
func TestAPortWithoutANameGetsNoCable(t *testing.T) {
	byMAC := lldpID{subtype: neighbors.PortSubtypeMAC, value: rawMAC(macA1)}
	for _, tc := range []struct {
		chassis string // sw-a's own chassis ID, "" when it serves no LLDP data
		cables  int
		reasons map[string]string
	}{
		{macA1, 2, map[string]string{hostA + "/" + mapping.DefaultInterfaceName: "local_port_not_sent", hostB + "/Ethernet7": "port_not_found"}},
		{"", 1, map[string]string{hostB + "/Ethernet7": "port_not_found"}},
	} {
		lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
			hostA: lldpAgent("sw-a", tc.chassis,
				lldpPort{ifIndex: 1, mac: macA1, portID: byMAC, hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet7")}},
				lldpPort{ifIndex: 2, name: "Ethernet2", mac: "00:00:5e:00:53:12", hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet8")}}),
			hostB: lldpAgent("sw-b", chassisB,
				lldpPort{ifIndex: 7, name: "Ethernet7", mac: macB7, hears: []lldpHeard{{chassis: lldpID{value: macA1}, port: byMAC, sysName: "sw-a"}}},
				lldpPort{ifIndex: 8, name: "Ethernet8", mac: "00:00:5e:00:53:28", hears: []lldpHeard{heard("sw-a", macA1, "Ethernet2")}}),
		})
		lab.read(0)
		lab.read(1)
		var names []string
		for _, e := range lab.client.recorded()[0] {
			if iface, ok := e.(*diode.Interface); ok {
				names = append(names, iface.GetName())
			}
		}
		assert.ElementsMatch(t, []string{mapping.DefaultInterfaceName, "Ethernet2"}, names)

		lab.pause()
		cables := cablesIn(lab.client.recorded()...)
		assert.Len(t, cables, tc.cables)
		for _, c := range cables {
			assert.Equal(t, [2]string{"sw-a/Ethernet2", "sw-b/Ethernet8"}, endNames(t, c))
		}
		assert.Equal(t, tc.reasons, noCableReasons(t, lab.logs))
	}
}

// A port no cable goes to still hears. sw-b's Ethernet1 was on one port of the
// device and is on such a port now, which hears it. sw-b's older report still
// names the first port, and must not put a cable there.
func TestAPortWithoutACableStillHears(t *testing.T) {
	toB := heard("sw-b", chassisB, "Ethernet1")
	swB := func(sysName, port string) map[string]snmp.PDU {
		return lldpAgent("sw-b", chassisB, lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:21", hears: []lldpHeard{heard(sysName, chassisA, port)}})
	}
	first := lldpPort{ifIndex: 1, name: "Gi1/0/1", mac: "00:00:5e:00:53:11"}
	second := lldpPort{ifIndex: 2, name: "Gi2/0/2", mac: "00:00:5e:00:53:12"}
	secondHears := second
	secondHears.hears = []lldpHeard{toB}
	secondOut := withChassis(lldpAgent("stack", chassisA, first, secondHears), "1", "1000")
	maps.DeleteFunc(secondOut, func(oid string, _ snmp.PDU) bool {
		return strings.HasPrefix(oid, oidEntPhysical) && strings.HasSuffix(oid, ".1000")
	})
	cameUp := lldpAgent("stack", chassisA, first, secondHears)
	delete(cameUp, oidIfDescr+".2")

	for name, reads := range map[string][]map[string]snmp.PDU{
		"a port without a name": {
			lldpAgent("stack", chassisA, first, lldpPort{ifIndex: 2, mac: second.mac, portID: lldpID{subtype: neighbors.PortSubtypeMAC, value: rawMAC(second.mac)}, hears: []lldpHeard{toB}}),
		},
		"a port that came up during the crawl": {cameUp},
		"a port on another device of the stack than before": {
			withChassis(lldpAgent("stack", chassisA, first, second), "1", "1000"), secondOut,
		},
	} {
		t.Run(name, func(t *testing.T) {
			lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostB: swB("stack", "Gi1/0/1")})
			for i, rows := range reads {
				lab.agents.set(hostA, &rowWalker{rows: rows})
				lab.logs.Reset()
				sent := len(lab.client.recorded())
				lab.read(0)
				if i == len(reads)-1 {
					lab.read(1)
				}
				lab.pause()
				assert.Empty(t, cablesIn(lab.client.recorded()[sent:]...), "read %d", i)
			}
			reasons := noCableReasons(t, lab.logs)
			assert.Equal(t, "contradicted", reasons[hostB+"/Ethernet1"])
			assert.Len(t, reasons, 2)
			assert.Contains(t, slices.Collect(maps.Values(reasons)), "local_port_not_sent")
		})
	}
}

// A routed port rides nested in its address, or alone in its place, and still
// gets a cable; its end carries no parent and no primary IP.
func TestRoutedPortGetsACable(t *testing.T) {
	for name, options := range map[string]string{
		"addresses sent":    "",
		"addresses omitted": "\n        emit_ip_addresses: false",
	} {
		t.Run(name, func(t *testing.T) {
			routed := ethernet1(hearsSwB)
			routed.ipv4 = hostA
			lab := newCableLab(t, cablePolicy(options, bothTargets), map[string]map[string]snmp.PDU{hostA: swA(routed), hostB: swB()})

			lab.readAlone(0)
			if options == "" {
				batch := lab.client.recorded()[0]
				for _, e := range batch {
					if iface, ok := e.(*diode.Interface); ok {
						assert.NotEqual(t, "Ethernet1", iface.GetName(), "the routed port rides in its address")
					}
				}
				dev := mapping.CurrentDeviceFrom(batch)
				require.NotNil(t, dev)
				require.NotNil(t, dev.PrimaryIp4, "the port's address is the device's primary IP")
			}
			lab.readAlone(1)

			cables := cablesIn(lab.client.recorded()...)
			require.Len(t, cables, 1)
			a := endOf(t, cables[0].ATerminations)
			assert.Equal(t, [2]string{"sw-a/Ethernet1", "sw-b/Ethernet7"}, endNames(t, cables[0]))
			assert.Nil(t, a.Parent)
			assert.Nil(t, a.Device.PrimaryIp4)
			assert.Nil(t, a.Device.PrimaryIp6)
		})
	}
}

// A port known by its MAC, as some agents give their port IDs, is placed and
// found by the MAC the device pass walked for it.
func TestPortsKnownByTheirMACGetACable(t *testing.T) {
	byMAC := func(mac string) lldpID { return lldpID{subtype: neighbors.PortSubtypeMAC, value: rawMAC(mac)} }
	portA := ethernet1(lldpHeard{chassis: lldpID{value: chassisB}, port: byMAC(macB7), sysName: "sw-b"})
	portA.portID = byMAC(macA1)
	portB := lldpPort{
		ifIndex: 7, name: "Ethernet7", mac: macB7, portID: byMAC(macB7),
		hears: []lldpHeard{{chassis: lldpID{value: chassisA}, port: byMAC(macA1), sysName: "sw-a"}},
	}
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(portA), hostB: swB(portB)})

	lab.readAlone(1)
	lab.logs.Reset()
	lab.readAlone(0)
	cables := cablesIn(lab.client.recorded()...)
	require.Len(t, cables, 1)
	assert.Equal(t, [2]string{"sw-a/Ethernet1", "sw-b/Ethernet7"}, endNames(t, cables[0]))
	lines := recordsWithMessage(t, lab.logs, cablesLine)
	require.Len(t, lines, 1)
	assert.InDelta(t, 0, lines[0]["one_end"], 0, "both ends report the link")
}

// LLDP runs on Ethernet. An interface with another ifType can be sent as "other", which is a
// type for ports too, and share a port's name or MAC. It is no end of a cable, and says
// nothing about the port, unless a pattern of the policy gives it a type.
func TestAnInterfaceLLDPCannotRunOnTakesNoCable(t *testing.T) {
	const ifDescr, ifType = ".1.3.6.1.2.1.2.2.1.2.", ".1.3.6.1.2.1.2.2.1.3."
	toA := heard("sw-a", chassisA, "Ethernet1")
	add := func(rows map[string]snmp.PDU, ifIndex, typ int, descr string) map[string]snmp.PDU {
		n := strconv.Itoa(ifIndex)
		rows[ifDescr+n] = snmp.PDU{Type: gosnmp.OctetString, Value: descr}
		rows[ifType+n] = snmp.PDU{Type: gosnmp.Integer, Value: typ}
		return rows
	}
	// The ifDescr of a port's optical layer, an otnOtu, is the ifName of the port. Its own is empty.
	layered := func(hears ...lldpHeard) map[string]snmp.PDU {
		rows := add(swB(lldpPort{ifIndex: 7, name: "1/7", hears: hears}), 7, 6, "Ethernet Port 1/7")
		rows[".1.3.6.1.2.1.31.1.1.1.1.107"] = snmp.PDU{Type: gosnmp.OctetString, Value: ""}
		return add(rows, 107, 261, "1/7")
	}
	// LLDP counts the ports from 1. The ID of port 1 is the MAC of an IP interface, an
	// ipForward, and that of port 2, Ethernet2, a MAC of no interface.
	byMAC := func(mac string) lldpID { return lldpID{subtype: neighbors.PortSubtypeMAC, value: rawMAC(mac)} }
	counted := add(swB(
		lldpPort{ifIndex: 1, name: "rif1", mac: chassisB, portID: byMAC(chassisB)},
		lldpPort{ifIndex: 2, name: "Ethernet1", portID: byMAC(macB7), hears: []lldpHeard{toA}},
	), 3, 6, "Ethernet2")
	add(counted, 1, 142, "rif1")
	// The MACsec layer of a port has the port's MAC and a name that starts with the port's.
	secured := add(swB(
		lldpPort{ifIndex: 7, name: "GigabitEthernet1/0/7", mac: macB7, portID: byMAC(macB7), hears: []lldpHeard{toA}},
		lldpPort{ifIndex: 107, name: "GigabitEthernet1/0/7--Controlled", mac: macB7},
	), 107, 231, "GigabitEthernet1/0/7--Controlled")
	delete(secured, oidLLDPLocal+"7.1.2.107")
	delete(secured, oidLLDPLocal+"7.1.3.107")
	// The MPLS layer of a port has the port's ifName, and no MAC.
	routed := func(hears ...lldpHeard) map[string]snmp.PDU {
		rows := add(add(swB(lldpPort{ifIndex: 7, name: "Te1/0/7", mac: macB7, hears: hears}), 7, 6, "TenGigabitEthernet1/0/7"), 107, 166, "TenGigabitEthernet1/0/7-mpls layer")
		rows[".1.3.6.1.2.1.31.1.1.1.1.107"] = rows[".1.3.6.1.2.1.31.1.1.1.1.7"]
		return rows
	}
	addressed := add(swB(lldpPort{ifIndex: 7, name: "et-0/0/7", hears: []lldpHeard{toA}}), 107, 1, "et-0/0/7")
	addressed[".1.3.6.1.2.1.31.1.1.1.1.107"] = addressed[".1.3.6.1.2.1.31.1.1.1.1.7"]
	withoutMACs := func(rows map[string]snmp.PDU) map[string]snmp.PDU {
		maps.DeleteFunc(rows, func(oid string, _ snmp.PDU) bool { return strings.HasPrefix(oid, ".1.3.6.1.2.1.2.2.1.6.") })
		return rows
	}
	// The ID of Ethernet7 is "7", which is the name of a layer.
	labelled := add(swB(
		lldpPort{ifIndex: 7, name: "Ethernet7", portID: lldpID{subtype: neighbors.PortSubtypeLocal, value: "7"}, hears: []lldpHeard{toA}},
		lldpPort{ifIndex: 8, name: "Ethernet8"},
	), 107, 261, "7")
	management := func() map[string]snmp.PDU {
		return add(swB(lldpPort{ifIndex: 7, name: "EMP", mac: macB7, hears: []lldpHeard{toA}}), 7, 1, "EMP")
	}
	// What gives no ifType can be a port or not. No cable ends on it, but it counts as a port.
	untyped := func(ifIndex int, rows map[string]snmp.PDU) map[string]snmp.PDU {
		delete(rows, ifType+strconv.Itoa(ifIndex))
		return rows
	}
	bridged := add(swB(lldpPort{ifIndex: 7, name: "eno1", mac: macB7, portID: byMAC(macB7), hears: []lldpHeard{toA}}), 8, 6, "br0")
	bridged[".1.3.6.1.2.1.2.2.1.6.8"] = bridged[".1.3.6.1.2.1.2.2.1.6.7"]
	described := add(swB(lldpPort{ifIndex: 5, name: "port5"}, lldpPort{ifIndex: 24, name: "port24"}), 5, 6, "port24")
	silent := silentSwB()
	maps.DeleteFunc(silent, func(oid string, _ snmp.PDU) bool { return strings.HasPrefix(oid, oidLLDP) })
	alias := func(text string) lldpID { return lldpID{subtype: neighbors.PortSubtypeInterfaceAlias, value: text} }
	numbered := swB(
		lldpPort{ifIndex: 101, name: "Ethernet1", portID: alias("core"), hears: []lldpHeard{toA}},
		lldpPort{ifIndex: 102, name: "Ethernet2", portID: alias("spare")},
	)
	for name, tc := range map[string]struct {
		options, patterns string
		rows              map[string]snmp.PDU
		hears             lldpHeard // what sw-a's Ethernet1 hears
		want              [][2]string
	}{
		"a layer with the port's name": {
			rows: layered(toA), hears: heard("sw-b", chassisB, "1/7"), want: [][2]string{{"sw-a/Ethernet1", "sw-b/Ethernet Port 1/7"}},
		},
		"the same, heard by one end": {
			rows: layered(), hears: heard("sw-b", chassisB, "1/7"), want: [][2]string{{"sw-a/Ethernet1", "sw-b/Ethernet Port 1/7"}},
		},
		"the same, named by ifName": {
			options: "\n        interface_name_source: ifname",
			rows:    layered(toA), hears: heard("sw-b", chassisB, "1/7"), want: [][2]string{{"sw-a/Ethernet1", "sw-b/1/7"}},
		},
		"a layer with the port's ifName, both named by a pattern": {
			patterns: "\n        interface_patterns: [{match: ^TenGigabitEthernet, type: 10gbase-x-sfpp}]",
			rows:     routed(toA), hears: heard("sw-b", chassisB, "Te1/0/7"), want: [][2]string{{"sw-a/Ethernet1", "sw-b/TenGigabitEthernet1/0/7"}},
		},
		"the same two, heard by one end": {
			patterns: "\n        interface_patterns: [{match: ^TenGigabitEthernet, type: 10gbase-x-sfpp}]",
			rows:     routed(), hears: heard("sw-b", chassisB, "Te1/0/7"), want: [][2]string{{"sw-a/Ethernet1", "sw-b/TenGigabitEthernet1/0/7"}},
		},
		"the same two, on a device that gives the port no MAC": {
			patterns: "\n        interface_patterns: [{match: ^TenGigabitEthernet, type: 10gbase-x-sfpp}]",
			rows:     withoutMACs(routed(toA)), hears: heard("sw-b", chassisB, "Te1/0/7"), want: [][2]string{{"sw-a/Ethernet1", "sw-b/TenGigabitEthernet1/0/7"}},
		},
		"the same, without a MAC and heard by one end": {
			patterns: "\n        interface_patterns: [{match: ^TenGigabitEthernet, type: 10gbase-x-sfpp}]",
			rows:     withoutMACs(routed()), hears: heard("sw-b", chassisB, "Te1/0/7"), want: [][2]string{{"sw-a/Ethernet1", "sw-b/TenGigabitEthernet1/0/7"}},
		},
		// The type other and a name that a built-in pattern knows make an interface a port.
		"an IP interface with the names of a port": {
			rows: addressed, hears: heard("sw-b", chassisB, "et-0/0/7"), want: [][2]string{{"sw-a/Ethernet1", "sw-b/et-0/0/7"}},
		},
		"an IP interface with the MAC of a port ID": {
			rows: counted, hears: lldpHeard{chassis: lldpID{value: chassisB}, port: byMAC(macB7), sysName: "sw-b"},
		},
		"a layer with the port's MAC": {
			rows: secured, hears: lldpHeard{chassis: lldpID{value: chassisB}, port: byMAC(macB7), sysName: "sw-b"},
			want: [][2]string{{"sw-a/Ethernet1", "sw-b/GigabitEthernet1/0/7"}},
		},
		"a layer the policy leaves out, with a port's ID as its name": {
			patterns: "\n        interface_exclude_patterns: ['^7$']",
			rows:     labelled, hears: lldpHeard{chassis: lldpID{value: chassisB}, port: lldpID{subtype: neighbors.PortSubtypeLocal, value: "7"}, sysName: "sw-b"},
			want: [][2]string{{"sw-a/Ethernet1", "sw-b/Ethernet7"}},
		},
		"a port of an unknown type": {
			rows: management(), hears: heard("sw-b", chassisB, "EMP"),
		},
		"the same, with a pattern for its name": {
			patterns: "\n        interface_patterns: [{match: ^EMP$, type: 1000base-t}]",
			rows:     management(), hears: heard("sw-b", chassisB, "EMP"), want: [][2]string{{"sw-a/Ethernet1", "sw-b/EMP"}},
		},
		"an interface without an ifType": {
			patterns: "\n        interface: {if_type: other}",
			rows: untyped(6, untyped(7, untyped(8, swB(
				lldpPort{ifIndex: 6, name: "Vlan1"}, lldpPort{ifIndex: 7, name: "Vlan2", hears: []lldpHeard{toA}}, lldpPort{ifIndex: 8, name: "Vlan3"})))),
			hears: heard("sw-b", chassisB, "Vlan2"),
		},
		"a port without an ifType, on a device without LLDP": {
			patterns: "\n        interface: {if_type: other}",
			rows:     untyped(7, silent), hears: heard("sw-b", macB7, "Ethernet7"),
		},
		"a port without an ifType, whose bridge has its MAC": {
			patterns: "\n        interface: {if_type: other}",
			rows:     untyped(7, bridged), hears: lldpHeard{chassis: lldpID{value: chassisB}, port: byMAC(macB7), sysName: "sw-b"},
		},
		"a port without an ifType, whose name is the description of another": {
			patterns: "\n        interface: {if_type: other}",
			rows:     untyped(24, described), hears: heard("sw-b", chassisB, "port24"),
		},
		"a port beside one without an ifType, placed by its number": {
			patterns: "\n        interface: {if_type: other}",
			rows:     untyped(102, numbered), hears: lldpHeard{chassis: lldpID{value: chassisB}, port: alias("core"), sysName: "sw-b"},
			want: [][2]string{{"sw-a/Ethernet1", "sw-b/Ethernet1"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			policy := strings.Replace(cablePolicy(tc.options, bothTargets), "tags: [lab-cables]", "tags: [lab-cables]"+tc.patterns, 1)
			lab := newCableLab(t, policy, map[string]map[string]snmp.PDU{hostA: swA(ethernet1(tc.hears)), hostB: tc.rows})
			assert.Equal(t, tc.want, linksOfBoth(lab))
		})
	}
}

// Only an interface that could carry a cable is taken as virtual. The rules look at LAGs and
// bridges too, so those keep their type.
func TestCableTypeOfAnInterfaceLLDPCannotRunOn(t *testing.T) {
	read := &neighborRead{notEthernet: map[int]bool{1: true, 2: true, 3: true}, portLayers: map[int]bool{5: true, 6: true}}
	for ifIndex, types := range map[int][2]string{1: {"other", "virtual"}, 2: {"lag", "lag"}, 3: {"bridge", "bridge"}, 4: {"other", "other"}, 5: {"1000base-t", "virtual"}, 6: {"lag", "lag"}} {
		assert.Equal(t, types[1], read.cableType(ifIndex, &diode.Interface{Type: &types[0]}), "interface %d", ifIndex)
	}
}

// linksOfBoth reads the lab's two devices and gives the links sent then, each once.
func linksOfBoth(l *cableLab) [][2]string {
	l.t.Helper()
	l.read(0)
	l.read(1)
	l.pause()
	var links [][2]string
	for _, c := range cablesIn(l.client.recorded()...) {
		if ends := endNames(l.t, c); !slices.Contains(links, ends) {
			links = append(links, ends)
		}
	}
	return links
}

// An ifDescr can be text someone typed, such as the name of the port at the other end of
// the cable, and so be another port's ifName. A port ID that is both means the ifName.
func TestAPortIDIsAnIfNameBeforeAnIfDescr(t *testing.T) {
	const ifDescr = ".1.3.6.1.2.1.2.2.1.2."
	typed := func(hears ...lldpHeard) map[string]snmp.PDU {
		rows := swB(lldpPort{ifIndex: 5, name: "port5"}, lldpPort{ifIndex: 24, name: "port24", hears: hears})
		rows[ifDescr+"5"] = snmp.PDU{Type: gosnmp.OctetString, Value: "port24"}
		rows[ifDescr+"24"] = snmp.PDU{Type: gosnmp.OctetString, Value: "uplink"}
		return rows
	}
	noOwnIDs := typed()
	maps.DeleteFunc(noOwnIDs, func(oid string, _ snmp.PDU) bool { return strings.HasPrefix(oid, oidLLDPLocal+"7.") })
	for name, rows := range map[string]map[string]snmp.PDU{
		"both ends hear the link":                typed(heard("sw-a", chassisA, "Ethernet1")),
		"one end hears it":                       typed(),
		"and the other gives no port of its own": noOwnIDs,
	} {
		t.Run(name, func(t *testing.T) {
			lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
				hostA: swA(ethernet1(heard("sw-b", chassisB, "port24"))), hostB: rows,
			})
			assert.Equal(t, [][2]string{{"sw-a/Ethernet1", "sw-b/uplink"}}, linksOfBoth(lab))
		})
	}
}

// A read that does not complete takes its record out of the store, so a later
// read of the other end sends no cable to it.
func TestRecordRemovedWhenRunDoesNotComplete(t *testing.T) {
	// bothRead reads sw-a, then sw-b, which sends the cable.
	bothRead := func(t *testing.T) *cableLab {
		t.Helper()
		lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})
		lab.readAlone(0)
		lab.readAlone(1)
		require.Len(t, cablesIn(lab.client.recorded()...), 1)
		return lab
	}
	// readAAgain reads sw-a with a client that accepts, which must send no cable.
	readAAgain := func(t *testing.T, lab *cableLab) {
		t.Helper()
		accepting := &recordingClient{}
		lab.r.client = accepting
		assert.Equal(t, RunStatusCompleted, lab.readAlone(0).Status)
		batches := accepting.recorded()
		require.NotEmpty(t, batches)
		assert.Empty(t, cablesIn(batches...))
	}

	t.Run("the walks fail", func(t *testing.T) {
		lab := bothRead(t)
		lab.agents.set(hostB, failingWalker{})
		assert.Equal(t, RunStatusFailed, lab.readAlone(1).Status)
		readAAgain(t, lab)
	})
	for name, answer := range map[string]func([]diode.Entity) (*diodepb.IngestResponse, error){
		"the request fails":      failEveryRequest,
		"the request has errors": rejectEveryRequest,
	} {
		t.Run(name, func(t *testing.T) {
			lab := bothRead(t)
			client := &answeringClient{answer: answer}
			lab.r.client = client
			assert.Equal(t, RunStatusFailed, lab.readAlone(1).Status)
			batches := client.recorded()
			require.NotEmpty(t, batches, "sw-b's device was offered")
			assert.Empty(t, cablesIn(batches...))
			readAAgain(t, lab)
		})
	}
}

// Diode refusing the cables costs the device nothing, and keeps the record:
// the next read of the other end sends the cable.
func TestRefusedCablesKeepTheDevice(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: silentSwB()})
	client := &answeringClient{answer: rejectCables}
	lab.r.client = client

	lab.readAlone(1)
	lab.logs.Reset()
	run := lab.readAlone(0)
	assert.Equal(t, RunStatusCompleted, run.Status)
	assert.Len(t, cablesIn(client.recorded()...), 1, "the cable was offered")

	refused := recordsWithMessage(t, lab.logs, cablesRefused)
	require.Len(t, refused, 1)
	assert.Equal(t, "WARN", refused[0]["level"])
	assert.InDelta(t, 1, refused[0]["cables"], 0)
	assert.Contains(t, refused[0]["error"], "cable rejected")
	lines := recordsWithMessage(t, lab.logs, cablesLine)
	require.Len(t, lines, 1)
	assert.InDelta(t, 0, lines[0]["sent"], 0)
	assert.InDelta(t, 0, lines[0]["one_end"], 0)
	assert.Empty(t, recordsWithMessage(t, lab.logs, oneEndLine))

	// sw-b now hears sw-a too: its read proves the link to sw-a's record.
	lab.agents.set(hostB, &rowWalker{rows: swB()})
	accepting := &recordingClient{}
	lab.r.client = accepting
	lab.readAlone(1)
	cables := cablesIn(accepting.recorded()...)
	require.Len(t, cables, 1, "sw-a's record was kept")
	assert.Equal(t, [2]string{"sw-a/Ethernet1", "sw-b/Ethernet7"}, endNames(t, cables[0]))
}

// A stop during the device's request completes its run, and nothing more is
// stored or sent.
func TestStopDuringIngestSendsNoCable(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})
	lab.read(0)
	lab.logs.Reset()

	client := &answeringClient{answer: func(entities []diode.Entity) (*diodepb.IngestResponse, error) {
		for _, e := range entities {
			if d, ok := e.(*diode.Device); ok && d.GetName() != nil && *d.GetName() == "sw-b" {
				lab.r.cancel(errPolicyStopped)
			}
		}
		return &diodepb.IngestResponse{}, nil
	}}
	lab.r.client = client
	run := lab.read(1)

	assert.Equal(t, RunStatusCompleted, run.Status)
	batches := client.recorded()
	require.NotEmpty(t, batches)
	requireDevice(t, batches[0], "sw-b")
	assert.Empty(t, cablesIn(batches...))
	assert.Empty(t, cableWarnings(t, lab.logs))
	assert.Empty(t, recordsWithMessage(t, lab.logs, cablesLine))
	assert.Empty(t, lab.r.neighborStore.Match(lab.key(1)), "sw-b hears sw-a, but nothing was stored")
}

// Cables Diode took while the policy stopped were sent, and are logged; a
// refusal during the stop is not reported.
func TestStopDuringTheCableRequest(t *testing.T) {
	for name, accept := range map[string]bool{"accepted": true, "refused": false} {
		t.Run(name, func(t *testing.T) {
			lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})
			lab.readAlone(0)
			lab.logs.Reset()
			client := &answeringClient{answer: func(entities []diode.Entity) (*diodepb.IngestResponse, error) {
				if len(cablesIn(entities)) == 0 {
					return &diodepb.IngestResponse{}, nil
				}
				lab.r.cancel(errPolicyStopped)
				if accept {
					return &diodepb.IngestResponse{}, nil
				}
				return nil, errors.New("connection refused")
			}}
			lab.r.client = client

			assert.Equal(t, RunStatusCompleted, lab.readAlone(1).Status)
			assert.Len(t, cablesIn(client.recorded()...), 1)
			assert.Empty(t, cableWarnings(t, lab.logs))
			lines := recordsWithMessage(t, lab.logs, cablesLine)
			if !accept {
				assert.Empty(t, lines)
				return
			}
			require.Len(t, lines, 1)
			assert.InDelta(t, 1, lines[0]["sent"], 0)
		})
	}
}

// A stop while the store matches the record sends nothing and logs nothing.
func TestStopDuringTheStoreStepSendsNoCable(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
		hostA: swA(ethernet1(hearsSwB, heard("sw-b", chassisB, "Ethernet9.1"))),
		hostB: swB(),
	})
	var asked atomic.Bool
	lab.r.neighborStore = neighbors.NewStore(func(name string) string {
		if name == "Ethernet9.1" {
			asked.Store(true)
			lab.r.cancel(errPolicyStopped)
		}
		return ""
	}, neighbors.Options{})

	lab.readAlone(1)
	require.False(t, asked.Load())
	lab.logs.Reset()
	before := len(lab.client.recorded())
	run := lab.readAlone(0)

	assert.True(t, asked.Load(), "the store asked for the parent while it built the link")
	assert.Equal(t, RunStatusCompleted, run.Status)
	after := lab.client.recorded()[before:]
	requireDevice(t, slices.Concat(after...), "sw-a")
	assert.Empty(t, cablesIn(after...))
	assert.Empty(t, cableWarnings(t, lab.logs))
	assert.Empty(t, recordsWithMessage(t, lab.logs, cablesLine))
}

// A crawl that fails with one entry's credentials leaves alone what another
// entry's crawl of the same host stored.
func TestFailingEntryKeepsAnotherEntrysRecord(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", `
        - host: 192.0.2.1
        - host: 192.0.2.2
        - host: 192.0.2.2
          authentication:
            protocol_version: SNMPv2c
            community: refused-community`), map[string]map[string]snmp.PDU{hostA: swA(), hostB: silentSwB()})
	lab.agents.refused = "refused-community"

	assert.Equal(t, RunStatusCompleted, lab.readAlone(1).Status)
	assert.Equal(t, RunStatusFailed, lab.readAlone(2).Status)
	lab.readAlone(0)
	cables := cablesIn(lab.client.recorded()...)
	require.Len(t, cables, 1)
	assert.Equal(t, [2]string{"sw-a/Ethernet1", "sw-b/Ethernet7"}, endNames(t, cables[0]))
}

// Two entries that crawl one host store two copies of one device, which count
// once.
func TestHostListedTwiceGetsOneCable(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets+`
        - host: 192.0.2.2`), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})

	assert.Equal(t, RunStatusCompleted, lab.readAlone(1).Status)
	assert.Equal(t, RunStatusCompleted, lab.readAlone(2).Status)
	lab.logs.Reset()
	before := len(lab.client.recorded())
	lab.readAlone(0)

	assert.Len(t, cablesIn(lab.client.recorded()[before:]...), 1)
	lines := recordsWithMessage(t, lab.logs, cablesLine)
	require.Len(t, lines, 1)
	assert.InDelta(t, 1, lines[0]["sent"], 0)
	assert.InDelta(t, 0, lines[0]["one_end"], 0)
}

// A name with a dot is not only a sub-interface's: some devices name their
// ports "1.1" or "port1.0.7", and a cable ends there as on any other port.
func TestPortsWithADotInTheirNamesGetTheirCable(t *testing.T) {
	a := swA(lldpPort{ifIndex: 1, name: "1.1", mac: macA1, hears: []lldpHeard{heard("sw-b", chassisB, "port1.0.7")}})
	b := swB(lldpPort{ifIndex: 7, name: "port1.0.7", mac: macB7, hears: []lldpHeard{heard("sw-a", chassisA, "1.1")}})
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: a, hostB: b})

	lab.readAlone(0)
	lab.readAlone(1)
	cables := cablesIn(lab.client.recorded()...)
	require.Len(t, cables, 1)
	ends := endNames(t, cables[0])
	assert.ElementsMatch(t, []string{"sw-a/1.1", "sw-b/port1.0.7"}, ends[:])
}

// A device name is unique only per site and tenant, and NetBox holds tenants
// of one name in different groups, and an ungrouped one beside them. Two
// devices of one name and site under two such tenants are two devices: sw-a's
// cable to sw-b never ends on the other sw-b, whose port hears nothing. That
// sw-b is listed first, so its read is the first in the store.
func TestTenantGroupsKeepDevicesOfOneNameApart(t *testing.T) {
	const targets = `
        - host: 192.0.2.3
          override_defaults:
            site: site-1
            tenant:%s
        - host: 192.0.2.2
          override_defaults:
            site: site-1
            tenant:
              name: tenant-1
              group: group-1
        - host: 192.0.2.1`
	groupOf := func(d *diode.Device) string {
		if d.Tenant == nil || d.Tenant.Group == nil || d.Tenant.Group.Name == nil {
			return ""
		}
		return *d.Tenant.Group.Name
	}
	otherSwB := lldpAgent("sw-b", "00:00:5e:00:53:04", lldpPort{ifIndex: 7, name: "Ethernet7", mac: "00:00:5e:00:53:47"})

	for _, tenant := range []struct{ name, yaml string }{
		{"another group", "\n              name: tenant-1\n              group: group-2"},
		{"no group", " tenant-1"},
	} {
		for _, both := range []bool{false, true} {
			options := ""
			if both {
				options = "\n        cables_require_both_ends: true"
			}
			for _, onePause := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/both ends %v/one pause %v", tenant.name, both, onePause), func(t *testing.T) {
					lab := newCableLab(t, cablePolicy(options, fmt.Sprintf(targets, tenant.yaml)), map[string]map[string]snmp.PDU{
						"192.0.2.3": otherSwB, hostB: swB(), hostA: swA(),
					})
					if onePause {
						for i := range 3 {
							lab.read(i)
						}
						lab.pause()
					} else {
						for _, i := range []int{0, 1, 2, 1} {
							lab.readAlone(i)
						}
					}

					cables := cablesIn(lab.client.recorded()...)
					require.NotEmpty(t, cables)
					for _, c := range cables {
						ends := endNames(t, c)
						assert.ElementsMatch(t, []string{"sw-a/Ethernet1", "sw-b/Ethernet7"}, ends[:])
						for _, end := range []*diode.Interface{endOf(t, c.ATerminations), endOf(t, c.BTerminations)} {
							if end.Device.Name != nil && *end.Device.Name == "sw-b" {
								assert.Equal(t, "group-1", groupOf(end.Device), "the cable ends on the other sw-b")
							}
						}
					}
				})
			}
		}
	}
}

// Diode trims a tenant's name and group as Python's str.strip does, so two
// entries whose tenants differ only by what it trims name one NetBox tenant.
// One device listed under both is one device, and its cable goes out. Two
// devices of one name and site under them are one NetBox device, and neither
// device's cable goes out onto it.
func TestTenantsDiodeTrimsAlikeNameOneDevice(t *testing.T) {
	const targets = `
        - host: 192.0.2.4
          override_defaults:
            site: site-1
            tenant:
              name: tenant-1
              group: group-1
        - host: 192.0.2.2
          override_defaults:
            site: site-1
            tenant:%s
        - host: 192.0.2.1
        - host: 192.0.2.5`
	const chassisX, chassisY, chassisCore2 = "00:00:5e:00:53:a1", "00:00:5e:00:53:a2", "00:00:5e:00:53:c1"
	core := func(chassis, hears, heardChassis, mac string) map[string]snmp.PDU {
		return lldpAgent("core", chassis, lldpPort{ifIndex: 5, name: "Ethernet5", mac: mac, hears: []lldpHeard{heard(hears, heardChassis, "Ethernet1")}})
	}
	sw := func(name, chassis, coreChassis string) map[string]snmp.PDU {
		return lldpAgent(name, chassis, lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:a5", hears: []lldpHeard{heard("core", coreChassis, "Ethernet5")}})
	}
	for _, tenant := range []struct{ name, yaml string }{
		{"the group written with spaces", "\n              name: tenant-1\n              group: \" group-1\\t\""},
		{"the name ending in a separator", "\n              name: \"tenant-1\\x1f\"\n              group: group-1"},
	} {
		for _, both := range []bool{false, true} {
			options := ""
			if both {
				options = "\n        cables_require_both_ends: true"
			}
			policy := cablePolicy(options, fmt.Sprintf(targets, tenant.yaml))
			t.Run(fmt.Sprintf("%s/both ends %v/one device", tenant.name, both), func(t *testing.T) {
				lab := newCableLab(t, policy, map[string]map[string]snmp.PDU{
					"192.0.2.4": core(chassisB, "sw-x", chassisX, "00:00:5e:00:53:b5"),
					"192.0.2.2": core(chassisB, "sw-x", chassisX, "00:00:5e:00:53:b5"),
					"192.0.2.1": sw("sw-x", chassisX, chassisB),
					"192.0.2.5": sw("sw-y", chassisY, chassisCore2),
				})
				for i := range 4 {
					lab.read(i)
				}
				lab.pause()
				cables := cablesIn(lab.client.recorded()...)
				require.NotEmpty(t, cables)
				for _, c := range cables {
					ends := endNames(t, c)
					assert.ElementsMatch(t, []string{"core/Ethernet5", "sw-x/Ethernet1"}, ends[:])
				}
			})
			t.Run(fmt.Sprintf("%s/both ends %v/two devices", tenant.name, both), func(t *testing.T) {
				lab := newCableLab(t, policy, map[string]map[string]snmp.PDU{
					"192.0.2.4": core(chassisB, "sw-x", chassisX, "00:00:5e:00:53:b5"),
					"192.0.2.2": core(chassisCore2, "sw-y", chassisY, "00:00:5e:00:53:c5"),
					"192.0.2.1": sw("sw-x", chassisX, chassisB),
					"192.0.2.5": sw("sw-y", chassisY, chassisCore2),
				})
				for i := range 4 {
					lab.read(i)
				}
				lab.pause()
				assert.Empty(t, cablesIn(lab.client.recorded()...), "both cables would end on the one NetBox core's Ethernet5")
			})
		}
	}
}

// NetBox takes device names that differ only in case as one device in a site
// and tenant. One device read under two such names is one device, and its cable
// goes out. Two devices under them are one NetBox device, and they send no two
// cables onto one of its ports.
func TestNamesThatDifferOnlyInCaseNameOneDevice(t *testing.T) {
	const chassisX, chassisY, chassisCore2 = "00:00:5e:00:53:a1", "00:00:5e:00:53:a2", "00:00:5e:00:53:c1"
	core := func(name, chassis, hears, heardChassis, mac string) map[string]snmp.PDU {
		return lldpAgent(name, chassis, lldpPort{ifIndex: 5, name: "Ethernet5", mac: mac, hears: []lldpHeard{heard(hears, heardChassis, "Ethernet1")}})
	}
	sw := func(name, chassis, coreChassis string) map[string]snmp.PDU {
		return lldpAgent(name, chassis, lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:a5", hears: []lldpHeard{heard("core", coreChassis, "Ethernet5")}})
	}
	place := entryPlace("site-1", "tenant-1", "group-1")
	targets := "\n        - host: 192.0.2.4" + place + "\n        - host: 192.0.2.2" + place + "\n        - host: 192.0.2.1\n        - host: 192.0.2.5"
	for _, both := range []bool{false, true} {
		options := ""
		if both {
			options = "\n        cables_require_both_ends: true"
		}
		policy := cablePolicy(options, targets)
		t.Run(fmt.Sprintf("both ends %v/one device", both), func(t *testing.T) {
			lab := newCableLab(t, policy, map[string]map[string]snmp.PDU{
				"192.0.2.4": core("core", chassisB, "sw-x", chassisX, "00:00:5e:00:53:b5"),
				"192.0.2.2": core("CORE", chassisB, "sw-x", chassisX, "00:00:5e:00:53:b5"),
				"192.0.2.1": sw("sw-x", chassisX, chassisB),
				"192.0.2.5": sw("sw-y", chassisY, chassisCore2),
			})
			for i := range 4 {
				lab.read(i)
			}
			lab.pause()
			cables := cablesIn(lab.client.recorded()...)
			require.NotEmpty(t, cables)
			for _, c := range cables {
				ends := endNames(t, c)
				assert.ElementsMatch(t, []string{"core/ethernet5", "sw-x/ethernet1"}, []string{strings.ToLower(ends[0]), strings.ToLower(ends[1])})
			}
		})
		t.Run(fmt.Sprintf("both ends %v/two devices", both), func(t *testing.T) {
			lab := newCableLab(t, policy, map[string]map[string]snmp.PDU{
				"192.0.2.4": core("core", chassisB, "sw-x", chassisX, "00:00:5e:00:53:b5"),
				"192.0.2.2": core("CORE", chassisCore2, "sw-y", chassisY, "00:00:5e:00:53:c5"),
				"192.0.2.1": sw("sw-x", chassisX, chassisB),
				"192.0.2.5": sw("sw-y", chassisY, chassisCore2),
			})
			for i := range 4 {
				lab.read(i)
			}
			lab.pause()
			assert.Empty(t, cablesIn(lab.client.recorded()...), "both cables would end on the one NetBox core's Ethernet5")
		})
	}
}

// entryPlace is an entry's override_defaults for a site and, when given, a
// tenant and its group.
func entryPlace(site, tenant, group string) string {
	s := "\n          override_defaults:\n            site: " + site
	switch {
	case group != "":
		s += "\n            tenant:\n              name: " + tenant + "\n              group: " + group
	case tenant != "":
		s += "\n            tenant: " + tenant
	}
	return s
}

// placedEnd names a cable end as device/port in site/tenant/group.
func placedEnd(t *testing.T, terms []*diode.GenericObject) string {
	t.Helper()
	iface := endOf(t, terms)
	text := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	d := iface.Device
	var site, tenant, group string
	if d.Site != nil {
		site = text(d.Site.Name)
	}
	if d.Tenant != nil {
		tenant = text(d.Tenant.Name)
		if d.Tenant.Group != nil {
			group = text(d.Tenant.Group.Name)
		}
	}
	return text(d.Name) + "/" + iface.GetName() + " in " + site + "/" + tenant + "/" + group
}

// NetBox can hold two sites, two tenants or two tenant groups whose names
// differ only in case (one slug set by hand), and devices named İSTANBUL and
// ISTANBUL in one site, so the key keeps each pair apart. Device A's Ethernet5
// hears sw-x, which hears A's chassis; device B, of the other spelling, has a
// chassis of its own and hears nothing. In any order of the targets, the cable
// goes onto A, never onto B.
// One device listed under both spellings of a site, tenant or group is counted
// as device_ambiguous, and no cable goes out.
func TestSpellingsNetBoxCanHoldApartKeepTheirDevicesApart(t *testing.T) {
	const chassisX, chassisA, chassisOther = "00:00:5e:00:53:a1", "00:00:5e:00:53:b1", "00:00:5e:00:53:c1"
	for _, w := range []struct {
		name           string
		aName, bName   string
		aPlace, bPlace string
		inA            string
	}{
		{"sites", "core", "core", entryPlace("Site-1", "", ""), entryPlace("site-1", "", ""), "Site-1//"},
		{"tenants", "core", "core", entryPlace("site-1", "Tenant-1", ""), entryPlace("site-1", "tenant-1", ""), "site-1/Tenant-1/"},
		{"tenant groups", "core", "core", entryPlace("site-1", "tenant-1", "Group-1"), entryPlace("site-1", "tenant-1", "group-1"), "site-1/tenant-1/Group-1"},
		{"names with a dotted capital I", "İSTANBUL", "ISTANBUL", entryPlace("site-1", "", ""), entryPlace("site-1", "", ""), "site-1//"},
	} {
		for _, both := range []bool{false, true} {
			options := ""
			if both {
				options = "\n        cables_require_both_ends: true"
			}
			for _, order := range []string{"sw-x, B, A", "B, A, sw-x", "A, B, sw-x"} {
				t.Run(fmt.Sprintf("%s/both ends %v/%s", w.name, both, order), func(t *testing.T) {
					entry := map[string]string{"sw-x": "\n        - host: 192.0.2.1", "B": "\n        - host: 192.0.2.2" + w.bPlace, "A": "\n        - host: 192.0.2.4" + w.aPlace}
					var targets string
					for _, who := range strings.Split(order, ", ") {
						targets += entry[who]
					}
					lab := newCableLab(t, cablePolicy(options, targets), map[string]map[string]snmp.PDU{
						"192.0.2.1": lldpAgent("sw-x", chassisX, lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:a5", hears: []lldpHeard{heard(w.aName, chassisA, "Ethernet5")}}),
						"192.0.2.2": lldpAgent(w.bName, chassisOther, lldpPort{ifIndex: 5, name: "Ethernet5", mac: "00:00:5e:00:53:c5"}),
						"192.0.2.4": lldpAgent(w.aName, chassisA, lldpPort{ifIndex: 5, name: "Ethernet5", mac: "00:00:5e:00:53:b5", hears: []lldpHeard{heard("sw-x", chassisX, "Ethernet1")}}),
					})
					for i := range 3 {
						lab.read(i)
					}
					lab.pause()
					cables := cablesIn(lab.client.recorded()...)
					require.NotEmpty(t, cables)
					for _, c := range cables {
						a, b := placedEnd(t, c.ATerminations), placedEnd(t, c.BTerminations)
						onA := a == w.aName+"/Ethernet5 in "+w.inA || b == w.aName+"/Ethernet5 in "+w.inA
						toX := strings.HasPrefix(a, "sw-x/Ethernet1 ") || strings.HasPrefix(b, "sw-x/Ethernet1 ")
						assert.True(t, onA && toX, "cable %s <-> %s", a, b)
					}
				})
			}
			if w.aName != w.bName {
				continue
			}
			t.Run(fmt.Sprintf("%s/both ends %v/one device under both spellings", w.name, both), func(t *testing.T) {
				targets := "\n        - host: 192.0.2.4" + w.aPlace + "\n        - host: 192.0.2.2" + w.bPlace + "\n        - host: 192.0.2.1"
				core := func() map[string]snmp.PDU {
					return lldpAgent(w.aName, chassisA, lldpPort{ifIndex: 5, name: "Ethernet5", mac: "00:00:5e:00:53:b5", hears: []lldpHeard{heard("sw-x", chassisX, "Ethernet1")}})
				}
				lab := newCableLab(t, cablePolicy(options, targets), map[string]map[string]snmp.PDU{
					"192.0.2.4": core(),
					"192.0.2.2": core(),
					"192.0.2.1": lldpAgent("sw-x", chassisX, lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:a5", hears: []lldpHeard{heard(w.aName, chassisA, "Ethernet5")}}),
				})
				for i := range 3 {
					lab.read(i)
				}
				lab.pause()
				assert.Empty(t, cablesIn(lab.client.recorded()...), "NetBox may hold one device or two")
				var ambiguous float64
				for _, line := range recordsWithMessage(t, lab.logs, cablesLine) {
					if n, ok := line["no_cable_"+neighbors.ReasonDeviceAmbiguous].(float64); ok {
						ambiguous += n
					}
				}
				assert.Positive(t, ambiguous, "sw-x's neighbor is counted as device_ambiguous")
			})
		}
	}
}

func TestCableLogLine(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
		hostA: swA(ethernet1(hearsSwB), lldpPort{
			ifIndex: 2, name: "Ethernet2", mac: "00:00:5e:00:53:12",
			hears: []lldpHeard{heard("sw-z", "00:00:5e:00:53:09", "Ethernet3")},
		}),
		hostB: swB(),
	})
	lab.readAlone(1)
	lab.logs.Reset()
	lab.readAlone(0)

	lines := recordsWithMessage(t, lab.logs, cablesLine)
	require.Len(t, lines, 1)
	line := lines[0]
	assert.Equal(t, "INFO", line["level"])
	assert.InDelta(t, 1, line["sent"], 0)
	assert.InDelta(t, 0, line["one_end"], 0)
	assert.InDelta(t, 1, line["no_cable_device_not_found"], 0)
	// logRecords fails a key a record carries twice.
	assert.Equal(t, "p1", line["policy"])
	assert.Equal(t, hostA, line["host"])
	assert.InDelta(t, 161, line["port"], 0)
	assert.InDelta(t, 1, line["entry"], 0)

	without := recordsWithMessage(t, lab.logs, noCableLine)
	require.Len(t, without, 1)
	assert.Equal(t, "DEBUG", without[0]["level"])
	assert.Equal(t, "Ethernet2", without[0]["local_port"])
	assert.Equal(t, neighbors.ReasonDeviceNotFound, without[0]["reason"])
	assert.Equal(t, "00005e005309", without[0]["chassis_id"])
	assert.Equal(t, []any{"Ethernet3"}, without[0]["port_ids"])
	assert.Equal(t, []any{"sw-z"}, without[0]["system_names"])
	assert.Empty(t, recordsWithMessage(t, lab.logs, oneEndLine), "the link is confirmed by both ends")
}

// keptLogs is a slog handler that keeps each record's attributes as given:
// the JSON handler would repair bad bytes before a test saw them.
type keptLogs struct {
	mu      *sync.Mutex
	records *[]keptRecord
	attrs   []slog.Attr
}

type keptRecord struct {
	msg   string
	attrs []slog.Attr
}

func newKeptLogs() *keptLogs {
	return &keptLogs{mu: &sync.Mutex{}, records: &[]keptRecord{}}
}

func (h *keptLogs) Enabled(context.Context, slog.Level) bool { return true }

func (h *keptLogs) Handle(_ context.Context, r slog.Record) error {
	attrs := slices.Clone(h.attrs)
	r.Attrs(func(a slog.Attr) bool {
		attrs = append(attrs, a)
		return true
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	*h.records = append(*h.records, keptRecord{msg: r.Message, attrs: attrs})
	return nil
}

func (h *keptLogs) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &keptLogs{mu: h.mu, records: h.records, attrs: append(slices.Clone(h.attrs), attrs...)}
}

// WithGroup keeps no group: no line these tests read uses one.
func (h *keptLogs) WithGroup(string) slog.Handler { return h }

func (h *keptLogs) withMessage(msg string) []keptRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []keptRecord
	for _, r := range *h.records {
		if r.msg == msg {
			out = append(out, r)
		}
	}
	return out
}

// value returns the value of the record's attribute key.
func (r keptRecord) value(t *testing.T, key string) slog.Value {
	t.Helper()
	for _, a := range r.attrs {
		if a.Key == key {
			return a.Value.Resolve()
		}
	}
	require.Failf(t, "no attribute", "%q has no %q", r.msg, key)
	return slog.Value{}
}

// Text a neighbor sent is logged as valid UTF-8 without control characters,
// whatever bytes it holds.
func TestNeighborTextIsLoggedSafely(t *testing.T) {
	const badName = "sw-\x01z\xff"
	kept := newKeptLogs()
	lab := newCableLabLogging(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
		hostA: swA(ethernet1(hearsSwB), lldpPort{
			ifIndex: 2, name: "Ethernet2", mac: "00:00:5e:00:53:12",
			hears: []lldpHeard{{
				chassis: lldpID{subtype: 7, value: "\x01\x02\xff"},
				port:    lldpID{subtype: 7, value: "\x03\xff"},
				sysName: badName,
			}},
		}),
		hostB: silentSwB(),
	}, slog.New(kept))
	lab.readAlone(1)
	lab.readAlone(0)

	var lines []keptRecord
	for _, msg := range []string{cablesLine, oneEndLine, noCableLine} {
		found := kept.withMessage(msg)
		require.NotEmpty(t, found, "a %q line", msg)
		lines = append(lines, found...)
	}
	for _, line := range lines {
		for _, a := range line.attrs {
			var texts []string
			switch v := a.Value.Resolve(); v.Kind() {
			case slog.KindString:
				texts = []string{v.String()}
			case slog.KindAny:
				if s, ok := v.Any().([]string); ok {
					texts = s
				}
			}
			for _, s := range texts {
				assert.True(t, utf8.ValidString(s), "%s %s: %q", line.msg, a.Key, s)
				assert.Equal(t, -1, strings.IndexFunc(s, unicode.IsControl), "%s %s: %q", line.msg, a.Key, s)
			}
		}
	}

	without := kept.withMessage(noCableLine)
	require.Len(t, without, 1)
	assert.Equal(t, "0102ff", without[0].value(t, "chassis_id").String())
	assert.Contains(t, without[0].value(t, "port_ids").Any(), "03ff")
	assert.Contains(t, without[0].value(t, "system_names").Any(), strconv.Quote(badName))
}

// A device the read cannot name gets no record: no sysName, no netbox_id.
func TestDeviceWithoutIdentityGetsNoRecord(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
		hostA: swA(),
		hostB: lldpAgent("", chassisB, lldpPort{
			ifIndex: 7, name: "Ethernet7", mac: macB7,
			hears: []lldpHeard{heard("sw-a", chassisA, "Ethernet1")},
		}),
	})
	lab.read(0)
	assert.Equal(t, RunStatusCompleted, lab.read(1).Status)

	assert.Empty(t, cablesIn(lab.client.recorded()...))
	assert.Empty(t, lab.r.neighborStore.Match(lab.key(1)))
}

// A device that gave no sysName has no name of its own: one on its entity was
// made from a template, so its interfaces stay out.
func TestRecordLeavesOutNamesTheDeviceDidNotGive(t *testing.T) {
	member := &diode.Device{Name: diode.String("-2")}
	iface := &diode.Interface{Name: diode.String("Ethernet1"), Type: diode.String("1000base-t"), Device: member}
	read := func(sysName string) *neighborRead {
		return &neighborRead{
			data: neighbors.SNMPData{
				SysName:    sysName,
				Interfaces: map[int]neighbors.WalkedInterface{1: {Descr: "Ethernet1", Name: "Ethernet1"}},
			},
			ifIndexByIface: map[*diode.Interface]int{iface: 1},
			ifIndexByIP:    map[*diode.IPAddress]int{},
		}
	}
	entities := []diode.Entity{member, iface}

	_, _, ok := buildNeighborRecord(entities, read(""))
	assert.False(t, ok)

	rec, _, ok := buildNeighborRecord(entities, read("sw-a"))
	require.True(t, ok)
	require.Len(t, rec.Interfaces, 1)
	assert.Equal(t, "Ethernet1", rec.Interfaces[0].Name)
	assert.Equal(t, mapping.DeviceKey(member), rec.Interfaces[0].Device)
}

func TestRecordSkipsInterfacesWithoutNameOrType(t *testing.T) {
	dev := &diode.Device{Name: diode.String("sw-a")}
	bare := &diode.Interface{}
	untyped := &diode.Interface{Name: diode.String("Ethernet2"), Device: dev}
	typed := &diode.Interface{Name: diode.String("Ethernet1"), Type: diode.String("1000base-t"), Device: dev}
	read := &neighborRead{
		data:           neighbors.SNMPData{SysName: "sw-a"},
		ifIndexByIface: map[*diode.Interface]int{typed: 1, untyped: 2, bare: 3},
		ifIndexByIP:    map[*diode.IPAddress]int{},
	}

	var rec neighbors.Record
	var ok bool
	require.NotPanics(t, func() { rec, _, ok = buildNeighborRecord([]diode.Entity{dev, typed, untyped, bare}, read) })
	require.True(t, ok)
	var names []string
	for _, f := range rec.Interfaces {
		names = append(names, f.Name)
	}
	assert.Equal(t, []string{"Ethernet1"}, names)
}

// stackRead is a read of a stack of two members, each with no name of its
// own: Ethernet1 on the first, Ethernet2 and its sub-interface on the second.
// Ethernet1 hears sw-b; one row has a port number nothing places and one has
// an index of one part. want is the record the read gives. Every call builds
// everything afresh.
func stackRead() (entities []diode.Entity, read *neighborRead, want neighbors.Record) {
	member1 := &diode.Device{AssetTag: diode.String("A1")}
	member2 := &diode.Device{AssetTag: diode.String("A2")}
	eth1 := &diode.Interface{Name: diode.String("Ethernet1"), Type: diode.String("1000base-t"), Device: member1}
	eth2 := &diode.Interface{Name: diode.String("Ethernet2"), Type: diode.String("1000base-t"), Device: member2}
	sub := &diode.Interface{
		Name: diode.String("Ethernet2.10"), Type: diode.String("virtual"), Device: member2,
		Parent: &diode.Interface{Name: diode.String("Ethernet2"), Device: member2},
	}
	entities = []diode.Entity{member1, member2, eth1, eth2, sub}

	chassis := func(mac string) *neighbors.ID {
		return &neighbors.ID{Subtype: neighbors.ChassisSubtypeMAC, Value: rawMAC(mac)}
	}
	portName := func(name string) *neighbors.ID {
		return &neighbors.ID{Subtype: neighbors.PortSubtypeInterfaceName, Value: name}
	}
	read = &neighborRead{
		data: neighbors.SNMPData{
			SysName: "sw-a",
			Interfaces: map[int]neighbors.WalkedInterface{
				1: {Descr: "port 1", Name: "Ethernet1", MAC: "00005e005311"},
				2: {Descr: "Ethernet2", Name: "Ethernet2", MAC: "00005e005312"},
				3: {Descr: "Ethernet2.10", Name: "Ethernet2.10"},
			},
			BasePorts:  map[int]int{},
			LocChassis: chassis(chassisA),
			LocPorts:   map[int]neighbors.ID{1: *portName("Ethernet1")},
			Rem: []neighbors.RemRow{
				{Index: "0.1.1", PortNum: 1, HasPortNum: true, Chassis: chassis(chassisB), Port: portName("Ethernet7"), PortDesc: "uplink", SysName: "sw-b"},
				{Index: "0.9.1", PortNum: 9, HasPortNum: true, Chassis: chassis("00:00:5e:00:53:03"), SysName: "sw-c"},
				{Index: "5", SysName: "sw-d"},
			},
		},
		lldpRead:       true,
		ifIndexByIface: map[*diode.Interface]int{eth1: 1, eth2: 2, sub: 3},
		ifIndexByIP:    map[*diode.IPAddress]int{},
	}
	want = neighbors.Record{
		Names:     []string{"sw-a"},
		ChassisID: chassis(chassisA),
		LLDPRead:  true,
		Interfaces: []neighbors.Interface{
			{Device: "tag:A1", Name: "Ethernet1", AltNames: []string{"port 1"}, IfName: "Ethernet1", Type: "1000base-t", MAC: "00005e005311", PortID: portName("Ethernet1"), Payload: mapping.CableEnd(eth1)},
			{Device: "tag:A2", Name: "Ethernet2", IfName: "Ethernet2", Type: "1000base-t", MAC: "00005e005312", Payload: mapping.CableEnd(eth2)},
			{Device: "tag:A2", Name: "Ethernet2.10", IfName: "Ethernet2.10", Type: "virtual", Parent: "Ethernet2"},
		},
		Neighbors: []neighbors.Neighbor{
			{LocalPort: "Ethernet1", LocalDevice: "tag:A1", ChassisID: chassis(chassisB), SystemName: "sw-b", PortID: portName("Ethernet7"), PortDesc: "uplink"},
		},
		Unplaced: []neighbors.Neighbor{
			{ChassisID: chassis("00:00:5e:00:53:03"), SystemName: "sw-c"},
			{SystemName: "sw-d"},
		},
	}
	return entities, read, want
}

func TestBuildNeighborRecord(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		entities, read, want := stackRead()
		rec, _, ok := buildNeighborRecord(entities, read)
		require.True(t, ok)
		assert.Equal(t, want, rec)
	})

	// A port that is not sent is there with all that names it, on the first device, and
	// no cable ends on it. Of any other interface that is not sent only the MAC is there,
	// so what is heard on one is on no port.
	t.Run("a port and its sub-interface not sent", func(t *testing.T) {
		entities, read, want := stackRead()
		id := neighbors.ID{Subtype: neighbors.PortSubtypeLocal, Value: "2"}
		delete(read.data.LocPorts, 1) // it is still placed, by its number
		want.Interfaces[0].PortID = nil
		read.data.LocPorts[2] = id
		read.data.LocPorts[3] = neighbors.ID{Subtype: neighbors.PortSubtypeInterfaceName, Value: "Ethernet2.10"}
		read.data.Interfaces[2] = neighbors.WalkedInterface{Descr: "port 2", Name: "Ethernet2", MAC: "00005e005312"}
		read.data.Interfaces[3] = neighbors.WalkedInterface{Name: "Ethernet2.10", MAC: "00005e005313"}
		read.data.Rem = append(read.data.Rem,
			neighbors.RemRow{Index: "0.2.1", PortNum: 2, HasPortNum: true, SysName: "sw-e"},
			neighbors.RemRow{Index: "0.3.1", PortNum: 3, HasPortNum: true, SysName: "sw-f"})
		read.numberIsIfIndex = true
		want.Interfaces = append(want.Interfaces[:1], neighbors.Interface{
			Device: "tag:A1", Name: "Ethernet2", AltNames: []string{"port 2"}, IfName: "Ethernet2", Type: "1000base-t", MAC: "00005e005312", PortID: &id, HearsOnly: true, Unsent: true,
		})
		want.UnsentMACs = []string{"00005e005313"}
		want.Neighbors = append(want.Neighbors, neighbors.Neighbor{LocalPort: "Ethernet2", LocalDevice: "tag:A1", SystemName: "sw-e"})
		want.Unplaced = append(want.Unplaced, neighbors.Neighbor{SystemName: "sw-f"})

		rec, noCable, ok := buildNeighborRecord(entities[:3], read)
		require.True(t, ok)
		assert.Empty(t, noCable)
		assert.Equal(t, want, rec)
	})

	t.Run("a port ID given twice", func(t *testing.T) {
		entities, read, _ := stackRead()
		id := read.data.LocPorts[1]
		read.data.LocPorts[4] = id

		rec, _, ok := buildNeighborRecord(entities, read)
		require.True(t, ok)
		assert.Equal(t, []neighbors.ID{id, id}, rec.SharedPortIDs)
		assert.Nil(t, rec.Interfaces[0].PortID)
	})

	// The neighbor pass decides, not what the device pass left in the data: a
	// mapping may walk LLDP columns there while the pass itself failed.
	t.Run("not read", func(t *testing.T) {
		entities, read, _ := stackRead()
		read.data.LocPorts[4] = read.data.LocPorts[1]
		read.lldpRead = false
		require.NotEmpty(t, read.data.Rem)
		require.NotEmpty(t, read.data.LocPorts)
		require.NotNil(t, read.data.LocChassis)

		rec, _, ok := buildNeighborRecord(entities, read)
		require.True(t, ok)
		assert.False(t, rec.LLDPRead)
		assert.Nil(t, rec.ChassisID)
		assert.Empty(t, rec.Neighbors)
		assert.Empty(t, rec.Unplaced)
		assert.Empty(t, rec.SharedPortIDs)
		assert.Equal(t, []string{"sw-a"}, rec.Names)
		require.Len(t, rec.Interfaces, 3, "its ports can still be a far end")
		for _, f := range rec.Interfaces {
			assert.Nil(t, f.PortID, f.Name)
		}
	})
}

// The store keeps the record it is given, so each build makes one that shares
// no slice and no ID with the read or with another build.
func TestNeighborRecordSharesNothingWithTheRead(t *testing.T) {
	entities, read, want := stackRead()
	first, _, ok := buildNeighborRecord(entities, read)
	require.True(t, ok)
	second, _, ok := buildNeighborRecord(entities, read)
	require.True(t, ok)

	first.Names[0] = "changed"
	first.ChassisID.Value = "changed"
	first.Interfaces[0].AltNames[0] = "changed"
	first.Interfaces[0].PortID.Value = "changed"
	first.Neighbors[0].ChassisID.Value = "changed"
	first.Neighbors[0].PortID.Value = "changed"
	first.Unplaced[0].ChassisID.Value = "changed"

	assert.Equal(t, want, second)
	third, _, ok := buildNeighborRecord(entities, read)
	require.True(t, ok)
	assert.Equal(t, want, third)
	_, fresh, _ := stackRead()
	assert.Equal(t, fresh.data, read.data)
}

// A panic in the cable step is one warning; the device was already sent and
// its run stays completed, and its record goes.
func TestCablePanicKeepsTheDevice(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
		hostA: swA(ethernet1(heard("sw-b", chassisB, "Ethernet9.1"))),
		hostB: swB(),
	})
	lab.r.neighborStore = neighbors.NewStore(func(name string) string {
		if name == "Ethernet9.1" {
			panic("parent name failure")
		}
		return ""
	}, neighbors.Options{})

	lab.readAlone(1)
	require.Empty(t, recordsWithMessage(t, lab.logs, cableStepFailed))
	run := lab.readAlone(0)

	assert.Equal(t, RunStatusCompleted, run.Status)
	batches := lab.client.recorded()
	require.Len(t, batches, 2)
	requireDevice(t, batches[1], "sw-a")
	assert.Empty(t, cablesIn(batches...))
	failed := recordsWithMessage(t, lab.logs, cableStepFailed)
	require.Len(t, failed, 1)
	assert.Equal(t, "WARN", failed[0]["level"])
	assert.Equal(t, "panic: parent name failure", failed[0]["error"])
	assert.Contains(t, failed[0]["stack"], "goroutine")
	assert.Empty(t, lab.r.neighborStore.Match(lab.key(0)))
}

// A read of a target stored while the pause is sending cables keeps its record,
// though the target's earlier read panicked the matching at that pause.
func TestAReadStoredWhileThePauseSendsKeepsItsRecord(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", threeTargets), map[string]map[string]snmp.PDU{
		hostA: swA(),
		hostB: swB(),
		hostC: swC(heard("sw-b", chassisB, "Ethernet9.1")),
	})
	lab.r.neighborStore = neighbors.NewStore(func(name string) string {
		if name == "Ethernet9.1" {
			panic("parent name failure")
		}
		return ""
	}, neighbors.Options{})
	var once sync.Once
	lab.r.client = &answeringClient{answer: func(entities []diode.Entity) (*diodepb.IngestResponse, error) {
		if len(cablesIn(entities)) > 0 {
			once.Do(func() { lab.r.neighborStore.Hold(lab.key(2), neighbors.Record{Names: []string{"sw-c"}}) })
		}
		return &diodepb.IngestResponse{}, nil
	}}
	for i := range 3 {
		lab.read(i)
	}
	lab.pause()

	require.Len(t, recordsWithMessage(t, lab.logs, cableStepFailed), 1)
	assert.True(t, lab.r.neighborStore.MatchEach([]string{lab.key(2)}, nil)[0].Stored, "sw-c's record stored while the pause sent sw-a's cables")
}

// cablePolicyExcluding is cablePolicy over both targets, excluding the
// interfaces pattern matches.
func cablePolicyExcluding(t *testing.T, pattern string) string {
	t.Helper()
	const tags = "        tags: [lab-cables]\n"
	p := cablePolicy("", bothTargets)
	require.Contains(t, p, tags)
	return strings.Replace(p, tags, tags+"        interface_exclude_patterns: ['"+pattern+"']\n", 1)
}

// sharedMAC is the one MAC of the interfaces swAOnlyEthernet2RunsLLDP gives.
const sharedMAC = "00:00:5e:00:53:11"

// swAOnlyEthernet2RunsLLDP is sw-a with Ethernet2 giving its MAC as its LLDP
// port ID and hearing sw-b's Ethernet7, and with other, which holds the same
// MAC and runs no LLDP.
func swAOnlyEthernet2RunsLLDP(other lldpPort) map[string]snmp.PDU {
	byMAC := lldpID{subtype: neighbors.PortSubtypeMAC, value: rawMAC(sharedMAC)}
	other.mac = sharedMAC
	rows := swA(
		lldpPort{ifIndex: 2, name: "Ethernet2", mac: sharedMAC, portID: byMAC, hears: []lldpHeard{hearsSwB}},
		other,
	)
	n := strconv.Itoa(other.ifIndex)
	delete(rows, oidLLDPLocal+"7.1.2."+n)
	delete(rows, oidLLDPLocal+"7.1.3."+n)
	return rows
}

// An excluded port that shares its MAC with a sent port keeps its neighbor off
// the sent port when its LLDP port ID is that MAC.
func TestAnExcludedPortSharingAMACKeepsItsNeighborOffTheSentPort(t *testing.T) {
	lab := newCableLab(t, cablePolicyExcluding(t, "^Ethernet2$"), map[string]map[string]snmp.PDU{
		hostA: swAOnlyEthernet2RunsLLDP(lldpPort{ifIndex: 1, name: "Ethernet1"}),
		hostB: silentSwB(),
	})
	lab.readAlone(1)
	lab.readAlone(0)

	assert.Empty(t, cablesIn(lab.client.recorded()...))
	assert.Equal(t, map[string]string{hostA + "/": "local_port_not_sent"}, noCableReasons(t, lab.logs))
}

// An excluded interface that cannot hold a cable does not stop a port that
// shares its MAC from being placed by it.
func TestAnExcludedVirtualInterfaceSharingAMACLeavesThePortPlaced(t *testing.T) {
	rows := swAOnlyEthernet2RunsLLDP(lldpPort{ifIndex: 3, name: "Vlan1"})
	rows[".1.3.6.1.2.1.2.2.1.3.3"] = snmp.PDU{Type: gosnmp.Integer, Value: 135} // l2vlan
	lab := newCableLab(t, cablePolicyExcluding(t, "^Vlan1$"), map[string]map[string]snmp.PDU{
		hostA: rows,
		hostB: silentSwB(),
	})
	lab.readAlone(1)
	lab.readAlone(0)

	cables := cablesIn(lab.client.recorded()...)
	require.Len(t, cables, 1)
	assert.ElementsMatch(t, []string{"sw-a/Ethernet2", "sw-b/Ethernet7"}, endNames(t, cables[0]))
}

// A MAC that an excluded port shares with a sent port, as a bridge does with its port on
// some systems, leaves the sent port its cable: a port found by its MAC needs the far
// end's word, and that is heard on one of the two.
func TestAMACOfAnExcludedPortAndASentPortIsTheSentPorts(t *testing.T) {
	byMAC := lldpHeard{chassis: lldpID{value: chassisB}, port: lldpID{subtype: neighbors.PortSubtypeMAC, value: rawMAC(macB7)}, sysName: "sw-b"}
	back := []lldpHeard{heard("sw-a", chassisA, "Ethernet1")}
	for _, tt := range []struct {
		name           string
		sent, excluded []lldpHeard // what the two ports of sw-b hear
		cable          bool
	}{
		{name: "the sent port hears sw-a", sent: back, cable: true},
		{name: "the excluded port hears sw-a", excluded: back},
		{name: "none hears sw-a"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lab := newCableLab(t, cablePolicyExcluding(t, "^br0$"), map[string]map[string]snmp.PDU{
				hostA: swA(ethernet1(byMAC)),
				hostB: swB(
					lldpPort{ifIndex: 7, name: "Ethernet7", mac: macB7, hears: tt.sent},
					lldpPort{ifIndex: 8, name: "br0", mac: macB7, hears: tt.excluded},
				),
			})
			lab.read(0)
			lab.read(1)
			lab.pause()

			cables := cablesIn(lab.client.recorded()...)
			if !tt.cable {
				assert.Empty(t, cables)
				return
			}
			require.NotEmpty(t, cables)
			assert.ElementsMatch(t, []string{"sw-a/Ethernet1", "sw-b/Ethernet7"}, endNames(t, cables[0]))
		})
	}
}

// A device that does not serve LLDP-MIB is known by the MAC of one of its ports. That of
// one an exclude pattern drops can be its own, as a management port's is, or that of a
// guest behind it, so the device's system name has to come with it.
func TestAChassisIDThatIsTheMACOfAnExcludedInterface(t *testing.T) {
	const macB0 = "00:00:5e:00:53:20"
	for _, tt := range []struct {
		name, sysName string
		excluded      bool
		ifType        int    // 0 for that of a port
		reason        string // "" for a cable
	}{
		{name: "sent, with the device's name", sysName: "sw-b"},
		{name: "sent, without a name"},
		{name: "excluded, with the device's name", sysName: "sw-b", excluded: true},
		{name: "excluded, without a name", excluded: true, reason: "device_not_found"},
		{name: "excluded, with another name", sysName: "guest", excluded: true, reason: "device_not_found"},
		{name: "a VLAN interface, excluded, with the device's name", sysName: "sw-b", excluded: true, ifType: 53},
		{name: "a VLAN interface, excluded, without a name", excluded: true, ifType: 53, reason: "device_not_found"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pattern := "^none$"
			if tt.excluded {
				pattern = "^if1$"
			}
			far := lldpAgent("sw-b", "", lldpPort{ifIndex: 1, name: "if1", mac: macB0}, lldpPort{ifIndex: 7, name: "Ethernet7", mac: macB7})
			if tt.ifType != 0 {
				far[".1.3.6.1.2.1.2.2.1.3.1"] = snmp.PDU{Type: gosnmp.Integer, Value: tt.ifType}
			}
			lab := newCableLab(t, cablePolicyExcluding(t, pattern), map[string]map[string]snmp.PDU{
				hostA: swA(ethernet1(heard(tt.sysName, macB0, "Ethernet7"))),
				hostB: far,
			})
			lab.read(0)
			lab.read(1)
			lab.pause()

			cables := cablesIn(lab.client.recorded()...)
			if tt.reason != "" {
				assert.Empty(t, cables)
				assert.Equal(t, map[string]string{hostA + "/Ethernet1": tt.reason}, noCableReasons(t, lab.logs))
				return
			}
			require.Len(t, cables, 1)
			assert.ElementsMatch(t, []string{"sw-a/Ethernet1", "sw-b/Ethernet7"}, endNames(t, cables[0]))
		})
	}
}

// An LLDP port that the read cannot place says nothing against the port its ID names, but
// one of two that lead to one interface does: "PortE2", which IF-MIB lacks, is not "Port2".
func TestAPortIDOfAnLLDPPortThatIsNotPlaced(t *testing.T) {
	const ifType = ".1.3.6.1.2.1.2.2.1.3."
	notInIFMIB := []string{".1.3.6.1.2.1.2.2.1.2.3", ifType + "3", ".1.3.6.1.2.1.31.1.1.1.1.3"}
	notInLLDP := []string{oidLLDPLocal + "7.1.2.3", oidLLDPLocal + "7.1.3.3"}
	for _, tt := range []struct {
		name    string
		heard   []string // the port IDs of sw-b that sw-a hears
		other   string   // what sw-b has beside Port2
		missing []string // rows of it that sw-b does not serve
		ifType  int      // its type, 0 for that of a port
		reason  string   // "" for a cable to Port2
	}{
		{name: "like the name of a port", heard: []string{"PortE2"}, other: "PortE2", missing: notInIFMIB, reason: "port_not_found"},
		{name: "the name that another is like", heard: []string{"Port2"}, other: "PortE2", missing: notInIFMIB},
		{name: "both", heard: []string{"Port2", "PortE2"}, other: "PortE2", missing: notInIFMIB, reason: "port_ambiguous"},
		{name: "of a sub-interface that is excluded", heard: []string{"Port2", "Port2.10"}, other: "Port2.10"},
		{name: "the name of a VLAN interface too", heard: []string{"Port2"}, other: "Port2", missing: notInLLDP, ifType: 53},
	} {
		t.Run(tt.name, func(t *testing.T) {
			far := swB(lldpPort{ifIndex: 2, name: "Port2", mac: macB7}, lldpPort{ifIndex: 3, name: tt.other})
			if tt.ifType != 0 {
				far[ifType+"3"] = snmp.PDU{Type: gosnmp.Integer, Value: tt.ifType}
			}
			for _, oid := range tt.missing {
				require.Contains(t, far, oid)
				delete(far, oid)
			}
			rows := make([]lldpHeard, 0, len(tt.heard))
			for _, id := range tt.heard {
				rows = append(rows, heard("sw-b", chassisB, id))
			}
			lab := newCableLab(t, cablePolicyExcluding(t, `\.10$`), map[string]map[string]snmp.PDU{hostA: swA(ethernet1(rows...)), hostB: far})
			lab.read(0)
			lab.read(1)
			lab.pause()

			cables := cablesIn(lab.client.recorded()...)
			if tt.reason != "" {
				assert.Empty(t, cables)
				assert.Equal(t, map[string]string{hostA + "/Ethernet1": tt.reason}, noCableReasons(t, lab.logs))
				return
			}
			require.Len(t, cables, 1, "%v", noCableReasons(t, lab.logs))
			assert.ElementsMatch(t, []string{"sw-a/Ethernet1", "sw-b/Port2"}, endNames(t, cables[0]))
		})
	}
}

// A device can give an LLDP port an ID that is the name of another of its ports, such as
// its ifIndex. When nothing tells which interface that LLDP port is, a neighbor that
// hears the ID gets no cable to the port with the name.
func TestAPortIDThatIsAnotherPortsNameIsNotTakenForIt(t *testing.T) {
	number := func(n int) lldpID {
		return lldpID{subtype: neighbors.PortSubtypeLocal, value: strconv.Itoa(n)}
	}
	for _, excluded := range []bool{false, true} {
		t.Run(fmt.Sprintf("excluded: %t", excluded), func(t *testing.T) {
			pattern := "^none$"
			if excluded {
				pattern = "^Ethernet2$"
			}
			lab := newCableLab(t, cablePolicyExcluding(t, pattern), map[string]map[string]snmp.PDU{
				hostA: swA(ethernet1(lldpHeard{chassis: lldpID{value: chassisB}, port: number(2), sysName: "sw-b"})),
				hostB: swB(
					lldpPort{ifIndex: 2, name: "Ethernet2", mac: macB7, portID: number(2), hears: []lldpHeard{heard("sw-a", chassisA, "Ethernet1")}},
					lldpPort{ifIndex: 5, name: "2", mac: "00:00:5e:00:53:25"},
				),
			})
			lab.read(0)
			lab.read(1)
			lab.pause()

			assert.Empty(t, cablesIn(lab.client.recorded()...))
			assert.Equal(t, map[string]string{hostA + "/Ethernet1": "port_not_found", hostB + "/": "local_port_not_sent"}, noCableReasons(t, lab.logs))
		})
	}
}

// A port ID can name a port that no cable goes to: one an exclude pattern drops, or one
// the device lists over LLDP only, as some do their management port. No cable goes to a
// port with a name like it instead.
func TestAPortThatIsNotSentIsNotTakenForOneWithANameLikeIt(t *testing.T) {
	const macB8 = "00:00:5e:00:53:28"
	unlisted := func(rows map[string]snmp.PDU, ifIndex int) map[string]snmp.PDU {
		maps.DeleteFunc(rows, func(oid string, _ snmp.PDU) bool {
			return strings.HasSuffix(oid, "."+strconv.Itoa(ifIndex)) && (strings.HasPrefix(oid, ".1.3.6.1.2.1.2.2.1.") || strings.HasPrefix(oid, ".1.3.6.1.2.1.31.1.1.1."))
		})
		return rows
	}
	for _, tt := range []struct {
		name          string
		port, another string // of sw-b; sw-a hears the first
		excluded      bool
		unlisted      bool
		label         string // the LLDP port ID of the other one, its name when empty
	}{
		{name: "both sent", port: "PortE7", another: "Port7"},
		{name: "excluded", port: "PortE7", another: "Port7", excluded: true},
		{name: "excluded, and its name is the short one", port: "Port7", another: "PortE7", excluded: true},
		{name: "excluded, and the other port has a label", port: "PortE7", another: "Port7", excluded: true, label: "uplink"},
		{name: "a management port, both sent", port: "eth0", another: "Ethernet0"},
		{name: "a management port, excluded", port: "eth0", another: "Ethernet0", excluded: true},
		{name: "a management port, unlisted", port: "eth0", another: "Ethernet0", unlisted: true},
		{name: "a management port, unlisted, and the other port has a label", port: "eth0", another: "Ethernet0", unlisted: true, label: "uplink"},
		{name: "beside a management port, unlisted", port: "Ethernet0", another: "eth0", unlisted: true},
	} {
		for _, lldp := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, sw-b gives LLDP-MIB: %t", tt.name, lldp), func(t *testing.T) {
				chassis, seenAs := chassisB, chassisB
				if !lldp {
					chassis, seenAs = "", macB8 // the MAC of a port it sends
				}
				other := lldpPort{ifIndex: 8, name: tt.another, mac: macB8}
				if tt.label != "" {
					other.portID = lldpID{subtype: neighbors.PortSubtypeLocal, value: tt.label}
				}
				b := lldpAgent("sw-b", chassis, lldpPort{ifIndex: 7, name: tt.port, mac: macB7, hears: []lldpHeard{heard("sw-a", chassisA, "Ethernet1")}}, other)
				if tt.unlisted {
					b = unlisted(b, 7)
				}
				pattern := "^none$"
				if tt.excluded {
					pattern = "^" + tt.port + "$"
				}
				lab := newCableLab(t, cablePolicyExcluding(t, pattern), map[string]map[string]snmp.PDU{
					hostA: swA(ethernet1(heard("sw-b", seenAs, tt.port))),
					hostB: b,
				})
				lab.read(0)
				lab.read(1)
				lab.pause()

				cables, reasons := cablesIn(lab.client.recorded()...), noCableReasons(t, lab.logs)
				if !tt.excluded && !tt.unlisted {
					require.NotEmpty(t, cables)
					assert.ElementsMatch(t, []string{"sw-a/Ethernet1", "sw-b/" + tt.port}, endNames(t, cables[0]))
					return
				}
				assert.Empty(t, cables)
				want := map[string]string{hostA + "/Ethernet1": "port_not_found"}
				switch {
				case !lldp:
				case tt.excluded:
					want[hostB+"/"+tt.port] = "local_port_not_sent"
				default:
					want[hostB+"/"] = "local_port_not_sent"
				}
				assert.Equal(t, want, reasons)
			})
		}
	}
}

// A device can give two ports one ifName, which each of them gives as its port ID. No
// cable goes to either then, whatever their ifDescr, and none when one is excluded or
// when the device gives one of them no MAC.
func TestTwoPortsWithOneIfNameAreNotToldApart(t *testing.T) {
	const macB8, macB9, ifName = "00:00:5e:00:53:28", "00:00:5e:00:53:29", ".1.3.6.1.2.1.31.1.1.1.1."
	for _, excluded := range []string{"^none$", "^uplink.primary.$", "^uplink$"} {
		for _, lldp := range []bool{true, false} {
			for _, macs := range [][2]string{{macB7, macB8}, {"", macB8}, {macB7, ""}, {"00:00:00:00:00:00", macB8}} {
				t.Run(fmt.Sprintf("excluded: %s, sw-b gives LLDP-MIB: %t, MACs: %q", excluded, lldp, macs), func(t *testing.T) {
					chassis, seenAs := chassisB, chassisB
					if !lldp {
						chassis, seenAs = "", macB9
					}
					b := lldpAgent("sw-b", chassis,
						lldpPort{ifIndex: 7, name: "uplink(primary)", mac: macs[0], portID: lldpID{value: "uplink"}},
						lldpPort{ifIndex: 8, name: "uplink", mac: macs[1]},
						lldpPort{ifIndex: 9, name: "Ethernet9", mac: macB9},
					)
					b[ifName+"7"] = b[ifName+"8"]
					lab := newCableLab(t, cablePolicyExcluding(t, excluded), map[string]map[string]snmp.PDU{
						hostA: swA(ethernet1(heard("sw-b", seenAs, "uplink"))),
						hostB: b,
					})
					lab.read(0)
					lab.read(1)
					lab.pause()

					assert.Empty(t, cablesIn(lab.client.recorded()...))
					assert.Equal(t, map[string]string{hostA + "/Ethernet1": "port_ambiguous"}, noCableReasons(t, lab.logs))
				})
			}
		}
	}
}

// The ports of a small router's switch can have the ifName of the interface they belong to.
// By that name they are one interface in NetBox, and a port ID with it means that one. By
// their ifDescr they are interfaces of their own, and the port ID does not tell which it is.
func TestPortsThatAreOneInterfaceInNetBoxShareItsCable(t *testing.T) {
	const ifName = ".1.3.6.1.2.1.31.1.1.1.1."
	for _, tc := range []struct {
		source string
		want   [][2]string
	}{
		{"auto", [][2]string{{"sw-a/Ethernet1", "sw-b/et0/0"}}},
		{"ifname", [][2]string{{"sw-a/Ethernet1", "sw-b/et0/0"}}},
		{"ifdescr", nil},
	} {
		for _, lldp := range []bool{true, false} { // what sw-b gives, and if both ends have to
			t.Run(fmt.Sprintf("%s, sw-b gives LLDP-MIB: %t", tc.source, lldp), func(t *testing.T) {
				chassis, seenAs := chassisB, chassisB
				if !lldp {
					chassis, seenAs = "", macB7
				}
				b := lldpAgent("sw-b", chassis, lldpPort{ifIndex: 1, name: "et0/0", mac: macB7, hears: []lldpHeard{heard("sw-a", chassisA, "Ethernet1")}})
				maps.Copy(b, lldpAgent("sw-b", "", lldpPort{ifIndex: 2, name: "Switch port: 1, interface: et0/0"}, lldpPort{ifIndex: 3, name: "Switch port: 2, interface: et0/0"}))
				b[ifName+"2"], b[ifName+"3"] = b[ifName+"1"], b[ifName+"1"]
				options := fmt.Sprintf("\n        cables_require_both_ends: %t\n        interface_name_source: %s", lldp, tc.source)
				lab := newCableLab(t, cablePolicy(options, bothTargets), map[string]map[string]snmp.PDU{
					hostA: swA(ethernet1(heard("sw-b", seenAs, "et0/0"))),
					hostB: b,
				})
				assert.Equal(t, tc.want, linksOfBoth(lab))
			})
		}
	}
}

// The port ID that ports with one ifName give still tells how the device numbers its
// LLDP ports, and so where a port with a label as its ID is.
func TestPortsWithOneIfNameShowHowPortsAreNumbered(t *testing.T) {
	const ifDescr, ifName, ifType = ".1.3.6.1.2.1.2.2.1.2.", ".1.3.6.1.2.1.31.1.1.1.1.", ".1.3.6.1.2.1.2.2.1.3."
	label := lldpID{subtype: neighbors.PortSubtypeInterfaceAlias, value: "core"}
	// device gives sw-b with interfaces of these ifDescrs, by ifIndex. Those that start with
	// "uplink" have that as their ifName. LLDP's ports are those of ids, by their numbers, and
	// the one with the label hears sw-a.
	device := func(interfaces map[int]string, ids map[int]lldpID) map[string]snmp.PDU {
		var ports []lldpPort
		for n, id := range ids {
			port := lldpPort{ifIndex: n, portID: id}
			if id == label {
				port.hears = []lldpHeard{heard("sw-a", chassisA, "Ethernet1")}
			}
			ports = append(ports, port)
		}
		rows := swB(ports...)
		maps.DeleteFunc(rows, func(oid string, _ snmp.PDU) bool {
			return strings.HasPrefix(oid, ".1.3.6.1.2.1.2.2.") || strings.HasPrefix(oid, ".1.3.6.1.2.1.31.")
		})
		for ifIndex, descr := range interfaces {
			n, name := strconv.Itoa(ifIndex), descr
			if strings.HasPrefix(descr, "uplink") {
				name = "uplink"
			}
			rows[ifDescr+n] = snmp.PDU{Type: gosnmp.OctetString, Value: descr}
			rows[ifName+n] = snmp.PDU{Type: gosnmp.OctetString, Value: name}
			rows[ifType+n] = snmp.PDU{Type: gosnmp.Integer, Value: 6}
		}
		return rows
	}
	uplink := lldpID{value: "uplink"}
	for name, tc := range map[string]struct {
		rows map[string]snmp.PDU
		want [][2]string
	}{
		"by their ifIndexes": {
			rows: device(map[int]string{1: "uplink", 2: "uplink(primary)", 3: "Ethernet3", 4: "Ethernet4"}, map[int]lldpID{1: uplink, 3: label}),
			want: [][2]string{{"sw-a/Ethernet1", "sw-b/Ethernet3"}},
		},
		// LLDP counts the ports from 1, so its port 4 is Ethernet12.
		"not by their ifIndexes, though the number of another port is its ifIndex": {
			rows: device(map[int]string{1: "Ethernet1", 4: "Ethernet4", 10: "uplink", 11: "uplink(primary)", 12: "Ethernet12"},
				map[int]lldpID{1: {value: "Ethernet1"}, 2: uplink, 3: uplink, 4: label}),
		},
		"nor when a third port has that ifName": {
			rows: device(map[int]string{1: "Ethernet1", 4: "Ethernet4", 10: "uplink", 11: "uplink(primary)", 12: "uplink(backup)", 13: "Ethernet13"},
				map[int]lldpID{1: {value: "Ethernet1"}, 2: uplink, 3: uplink, 4: label}),
		},
	} {
		t.Run(name, func(t *testing.T) {
			lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
				hostA: swA(ethernet1(lldpHeard{chassis: lldpID{value: chassisB}, port: label, sysName: "sw-b"})),
				hostB: tc.rows,
			})
			assert.Equal(t, tc.want, linksOfBoth(lab))
		})
	}
}

// A device that sends none of its interfaces has nothing to end a cable on.
func TestAReadThatSendsNoInterfaceGivesNoRecord(t *testing.T) {
	entities, read, _ := stackRead()
	_, _, ok := buildNeighborRecord(entities[:2], read)
	assert.False(t, ok)
}

const (
	hostC    = "192.0.2.3"
	chassisC = "00:00:5e:00:53:03"
	macC3    = "00:00:5e:00:53:33"
)

// threeTargets lists sw-a's, sw-b's and sw-c's addresses.
const threeTargets = bothTargets + `
        - host: 192.0.2.3`

// swC is sw-c, whose Ethernet3 hears the rows it is given.
func swC(hears ...lldpHeard) map[string]snmp.PDU {
	return lldpAgent("sw-c", chassisC, lldpPort{ifIndex: 3, name: "Ethernet3", mac: macC3, hears: hears})
}

// pause ends the lab's run as the policy's reads pausing does.
func (l *cableLab) pause() {
	l.t.Helper()
	l.r.paused(l.r.cables.pause)
}

// readAlone reads target i as a read no other runs with: its round ends with
// it, so its cables go out before the call returns.
func (l *cableLab) readAlone(i int) *Run {
	l.t.Helper()
	run := l.read(i)
	l.pause()
	return run
}

// The pause before a round's cables is an hour in tests, so no timer sends
// cables a test did not ask for; a test that wants the timer sets it.
func TestMain(m *testing.M) {
	cablePause = time.Hour
	os.Exit(m.Run())
}

// noCableReasons returns the reasons of the "neighbor without a cable" lines,
// as host and local port to reason.
func noCableReasons(t *testing.T, logs *lockedBuffer) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range recordsWithMessage(t, logs, noCableLine) {
		out[fmt.Sprintf("%v/%v", line["host"], line["local_port"])] = fmt.Sprint(line["reason"])
	}
	return out
}

// sw-a's Ethernet1 and sw-c's Ethernet3 each hear sw-b's Ethernet7 by name,
// and Ethernet7 hears nothing: the three share a segment, so neither link is
// a cable, whichever read finishes first.
func TestNoCableFromTheOrderReadsFinishIn(t *testing.T) {
	for _, order := range [][]int{{1, 2, 0}, {1, 0, 2}, {0, 2, 1}, {2, 0, 1}} {
		lab := newCableLab(t, cablePolicy("", threeTargets), map[string]map[string]snmp.PDU{
			hostA: swA(ethernet1(hearsSwB)), hostB: silentSwB(), hostC: swC(hearsSwB),
		})
		for _, i := range order {
			lab.read(i)
		}
		lab.pause()
		assert.Empty(t, cablesIn(lab.client.recorded()...), "reads in order %v", order)
		assert.Equal(t, map[string]string{hostA + "/Ethernet1": "port_claimed_twice", hostC + "/Ethernet3": "port_claimed_twice"},
			noCableReasons(t, lab.logs), "reads in order %v", order)
	}
}

// sw-c hears sw-b's Ethernet7 only by its MAC, so its report needs Ethernet7's
// own, and Ethernet7 hears nothing: sw-a's link to Ethernet7 by name is held
// back, whichever read finishes first.
func TestAWeakReportHoldsBackALinkWhicheverReadFinishesFirst(t *testing.T) {
	byMAC := lldpHeard{chassis: lldpID{value: chassisB}, port: lldpID{subtype: neighbors.PortSubtypeMAC, value: rawMAC(macB7)}, sysName: "sw-b"}
	for _, order := range [][]int{{1, 2, 0}, {1, 0, 2}} {
		lab := newCableLab(t, cablePolicy("", threeTargets), map[string]map[string]snmp.PDU{
			hostA: swA(ethernet1(hearsSwB)), hostB: silentSwB(), hostC: swC(byMAC),
		})
		for _, i := range order {
			lab.read(i)
		}
		lab.pause()
		assert.Empty(t, cablesIn(lab.client.recorded()...), "reads in order %v", order)
		assert.Equal(t, map[string]string{hostA + "/Ethernet1": "contradicted", hostC + "/Ethernet3": "not_confirmed"},
			noCableReasons(t, lab.logs), "reads in order %v", order)
	}
}

// withChassis adds an inventory of chassis alone to rows, the entity numbers
// given.
func withChassis(rows map[string]snmp.PDU, entities ...string) map[string]snmp.PDU {
	for i, entity := range entities {
		rows[oidEntPhysical+"4."+entity] = snmp.PDU{Type: gosnmp.Integer, Value: 0}
		rows[oidEntPhysical+"5."+entity] = snmp.PDU{Type: gosnmp.Integer, Value: 3}
		rows[oidEntPhysical+"6."+entity] = snmp.PDU{Type: gosnmp.Integer, Value: i + 1}
		rows[oidEntPhysical+"7."+entity] = snmp.PDU{Type: gosnmp.OctetString, Value: fmt.Sprintf("Switch %d", i+1)}
		rows[oidEntPhysical+"11."+entity] = snmp.PDU{Type: gosnmp.OctetString, Value: fmt.Sprintf("SN%d", i+1)}
	}
	return rows
}

// Gi2/0/1 is a port of a stack's second member. A read that lost that member's
// row of entPhysicalClass, or the inventory whole, has it on the first: the
// device goes out so, and no cable on that port does, neither from that read
// nor, as the far end, from sw-b's. When a second read gives the row, the port
// is on its member and so are the cables.
func TestAStackReadInPartMovesNoCable(t *testing.T) {
	stack := withChassis(lldpAgent("stack", chassisA,
		lldpPort{ifIndex: 1, name: "Gi1/0/1", mac: "00:00:5e:00:53:11"},
		lldpPort{ifIndex: 2, name: "Gi2/0/1", mac: "00:00:5e:00:53:12", hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet1")}}),
		"1", "1000")
	cut := maps.Clone(stack)
	delete(cut, oidEntPhysical+"5.1000")
	gone := maps.Clone(stack)
	maps.DeleteFunc(gone, func(oid string, _ snmp.PDU) bool { return strings.HasPrefix(oid, oidEntPhysical) })
	firstMember := maps.Clone(stack)
	maps.DeleteFunc(firstMember, func(oid string, _ snmp.PDU) bool {
		return strings.HasPrefix(oid, oidEntPhysical) && strings.HasSuffix(oid, ".1000")
	})

	// Every table ends after the first member's row, so none of them shows that
	// rows are missing: only how they ended tells.
	endedAt := func(err error, vendor bool) func() snmp.Walker {
		rows := maps.Clone(firstMember)
		if vendor {
			rows[".1.3.6.1.2.1.1.2.0"] = snmp.PDU{Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.9.1.1208"}
		}
		return func() snmp.Walker {
			return &secondReadWalker{
				scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: rows}, script: map[string]walkScript{strings.TrimSuffix(oidEntPhysical, "."): {err: err}}},
				second:         (&rowWalker{rows: stack}).Walk,
			}
		}
	}

	const restarted = "the process that serves it restarted"
	for name, inPart := range map[string]func() snmp.Walker{
		"an SNMP error": func() snmp.Walker {
			return &scriptedWalker{rowWalker: rowWalker{rows: cut}, script: map[string]walkScript{oidEntPhysical + "5": {err: snmp.ErrWalkErrored}}}
		},
		"an SNMP error in each table":                       endedAt(snmp.ErrWalkErrored, false),
		"an SNMP error in each table, then a vendor's walk": endedAt(snmp.ErrWalkErrored, true),
		"a row it gave before":                              endedAt(snmp.ErrWalkRepeated, false),
		"a row it gave before, then a vendor's walk":        endedAt(snmp.ErrWalkRepeated, true),
		"the process that serves it ended": func() snmp.Walker {
			return &secondReadWalker{scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: cut}}, second: (&rowWalker{rows: gone}).Walk}
		},
		restarted: func() snmp.Walker {
			return &secondReadWalker{scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: cut}}, second: (&rowWalker{rows: stack}).Walk}
		},
		"the process that serves it ended after its first table": func() snmp.Walker {
			w := &leavingWalker{rowWalker: rowWalker{rows: stack}, left: gone}
			w.stays.Store(2) // the device's name comes before that table
			return w
		},
		"the process that serves it was away for the crawl": func() snmp.Walker {
			return &secondReadWalker{scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: gone}}, second: (&rowWalker{rows: stack}).Walk}
		},
	} {
		t.Run(name, func(t *testing.T) {
			lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
				hostA: nil,
				hostB: lldpAgent("sw-b", chassisB, lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:21", hears: []lldpHeard{heard("stack", chassisA, "Gi2/0/1")}}),
			})
			link := [2]string{"stack-2/Gi2/0/1", "sw-b/Ethernet1"}
			whole := [][2]string{link, link} // one from each read
			var fromPart [][2]string
			failed := 2
			if name == restarted {
				fromPart, failed = whole, 0
			}
			for _, round := range []struct {
				stack snmp.Walker
				want  [][2]string
			}{
				{inPart(), fromPart},
				{&rowWalker{rows: stack}, whole},
				{inPart(), fromPart},
			} {
				lab.agents.set(hostA, round.stack)
				sent := len(lab.client.recorded())
				lab.read(0)
				lab.read(1)
				lab.pause()
				var got [][2]string
				for _, c := range cablesIn(lab.client.recorded()[sent:]...) {
					got = append(got, endNames(t, c))
				}
				assert.Equal(t, round.want, got)
			}
			assert.Len(t, recordsWithMessage(t, lab.logs, neighborReadFailed), failed)
		})
	}
}

// Some agents end a table by giving a row of it again, every time. The rows
// before it are all the device gives, so its cables are sent.
func TestAnAgentThatRepeatsRowsKeepsItsCables(t *testing.T) {
	stack := withChassis(lldpAgent("stack", chassisA,
		lldpPort{ifIndex: 1, name: "Gi1/0/1", mac: "00:00:5e:00:53:11"},
		lldpPort{ifIndex: 2, name: "Gi2/0/1", mac: "00:00:5e:00:53:12", hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet1")}}),
		"1", "1000")
	const ifTable, ifXTable, entity = ".1.3.6.1.2.1.2", ".1.3.6.1.2.1.31", ".1.3.6.1.2.1.47"
	for name, tables := range map[string][]string{
		"of ifTable":    {ifTable},
		"of ifXTable":   {ifXTable},
		"of ENTITY-MIB": {entity},
		"of all three":  {ifTable, ifXTable, entity},
	} {
		t.Run(name, func(t *testing.T) {
			lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
				hostB: swB(lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:21"}),
			})
			script := map[string]walkScript{}
			for _, table := range tables {
				script[table] = walkScript{err: snmp.ErrWalkRepeated}
			}
			lab.agents.set(hostA, &scriptedWalker{rowWalker: rowWalker{rows: stack}, script: script})
			lab.read(0)
			lab.read(1)
			lab.pause()
			cables := cablesIn(lab.client.recorded()...)
			require.Len(t, cables, 1)
			assert.Equal(t, [2]string{"stack-2/Gi2/0/1", "sw-b/Ethernet1"}, endNames(t, cables[0]))
			assert.Empty(t, recordsWithMessage(t, lab.logs, neighborReadFailed))
		})
	}
}

// While the first member of a stack is out, a read lists the second alone, and
// its ports go on the device named after the stack, the first member's. NetBox
// has them on the second member's own device, so no cable goes where that read
// puts them: neither from the read nor, as the far end, from sw-b's or sw-c's.
// Ports the read leaves where they were keep theirs.
func TestAStackWithoutOneOfItsMembersMovesNoCable(t *testing.T) {
	const portsMoved = "stack ports may be on another member's device; no cable is sent on them"
	port := func(member, ifIndex int, hears ...lldpHeard) lldpPort {
		return lldpPort{ifIndex: ifIndex, name: fmt.Sprintf("Gi%d/0/%d", member, ifIndex), mac: fmt.Sprintf("00:00:5e:00:53:1%d", ifIndex), hears: hears}
	}
	toB, toC, toC4 := heard("sw-b", chassisB, "Ethernet1"), heard("sw-c", chassisC, "Ethernet3"), heard("sw-c", chassisC, "Ethernet4")
	stack := func(ports ...lldpPort) map[string]snmp.PDU { return lldpAgent("stack", chassisA, ports...) }
	whole := withChassis(stack(port(1, 1, toB), port(2, 2, toC), port(2, 4)), "1", "1000")
	gone := func(rows map[string]snmp.PDU, entity string) map[string]snmp.PDU {
		maps.DeleteFunc(rows, func(oid string, _ snmp.PDU) bool {
			return strings.HasPrefix(oid, oidEntPhysical) && strings.HasSuffix(oid, "."+entity)
		})
		return rows
	}
	second := gone(withChassis(stack(port(2, 2, toC)), "1", "1000"), "1")
	first := gone(withChassis(stack(port(1, 1, toB), port(2, 2, toC), port(2, 3), port(2, 4)), "1", "1000"), "1000")
	noInventory := stack(port(1, 1, toB), port(2, 2, toC))
	alone := withChassis(stack(port(1, 1, toB)), "1")
	joining := withChassis(stack(port(1, 1, toB), port(2, 2, toC)), "1")
	renamed := withChassis(lldpAgent("core", chassisA, port(1, 1, toB), port(2, 2, toC)), "1", "1000")
	renamedAlone := withChassis(lldpAgent("core", chassisA, port(1, 1, toB)), "1")
	renamedNoInventory := lldpAgent("core", chassisA, port(1, 1, toB), port(2, 2, toC))
	// These list the ports of a member they do not have.
	third := func(entities []string, hears ...lldpHeard) map[string]snmp.PDU {
		return withChassis(stack(port(1, 1, toB), port(2, 2, toC), port(3, 5, hears...)), entities...)
	}
	two, three := []string{"1", "1000"}, []string{"1", "1000", "2000"}
	mapped := func(rows map[string]snmp.PDU) map[string]snmp.PDU { // its first port alone
		rows[".1.3.6.1.2.1.47.1.3.2.1.2.1.0"] = snmp.PDU{Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.2.1.2.2.1.1.1"}
		return rows
	}
	aloneBefore := mapped(withChassis(stack(port(1, 1, toB), port(2, 2)), "1"))
	aloneJoining := mapped(withChassis(stack(port(1, 1, toB), port(2, 2, toC)), "1"))
	aloneJoined := mapped(withChassis(stack(port(1, 1, toB), port(2, 2, toC)), "1", "1000"))
	named := func(sysName string) map[string]map[string]snmp.PDU {
		return map[string]map[string]snmp.PDU{
			hostB: lldpAgent("sw-b", chassisB, lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:21", hears: []lldpHeard{heard(sysName, chassisA, "Gi1/0/1")}}),
			hostC: lldpAgent("sw-c", chassisC,
				lldpPort{ifIndex: 3, name: "Ethernet3", mac: macC3, hears: []lldpHeard{heard(sysName, chassisA, "Gi2/0/2")}},
				lldpPort{ifIndex: 4, name: "Ethernet4", mac: "00:00:5e:00:53:34", hears: []lldpHeard{heard(sysName, chassisA, "Gi3/0/5")}}),
		}
	}
	link1, link2, link3 := "stack/Gi1/0/1 sw-b/Ethernet1", "stack-2/Gi2/0/2 sw-c/Ethernet3", "stack-3/Gi3/0/5 sw-c/Ethernet4"
	both, all := []string{link2, link1}, []string{link2, link3, link1}
	renamedBoth := []string{"core-2/Gi2/0/2 sw-c/Ethernet3", "core/Gi1/0/1 sw-b/Ethernet1"}

	type round struct {
		stack map[string]snmp.PDU // nil: no answer
		want  []string
		moved float64 // ports the warning counts, 0 for none
	}
	for name, rounds := range map[string][]round{
		"the first member":                         {{whole, both, 0}, {second, nil, 1}, {second, nil, 1}, {whole, both, 0}},
		"the second member, its ports still there": {{whole, both, 0}, {first, []string{link1}, 2}, {whole, both, 0}},
		"the whole inventory":                      {{whole, both, 0}, {noInventory, []string{link1}, 1}, {whole, both, 0}},
		"after a read that failed":                 {{whole, both, 0}, {nil, nil, 0}, {second, nil, 1}, {whole, both, 0}},
		// Nothing tells that this read is not of the device NetBox should have.
		"in the first read of the policy":               {{second, []string{"stack/Gi2/0/2 sw-c/Ethernet3"}, 0}, {whole, both, 0}},
		"none, but another name":                        {{whole, both, 0}, {renamed, renamedBoth, 0}},
		"the second member for good, and another name":  {{whole, both, 0}, {alone, []string{link1}, 0}, {renamedAlone, renamedBoth[1:], 0}},
		"the whole inventory, and it gets another name": {{whole, both, 0}, {renamedNoInventory, renamedBoth[1:], 1}, {renamed, renamedBoth, 0}},
		"one that joins, its ports ahead of it":         {{alone, []string{link1}, 0}, {joining, []string{link1}, 0}, {whole, both, 0}},
		"one that joins, and the first is out":          {{alone, []string{link1}, 0}, {second, nil, 1}, {whole, both, 0}},
		// Its link is there before the read that lists it: sw-c reports it at once.
		"one that joins, its ports always there":           {{third(two), both, 0}, {third(two, toC4), both, 0}, {third(three, toC4), all, 0}},
		"one that joins one alone, its ports always there": {{aloneBefore, []string{link1}, 0}, {aloneJoining, []string{link1}, 0}, {aloneJoined, both, 0}},
		"the third member for good, its ports still there": {{third(three, toC4), all, 0}, {third(two), both, 0}, {third(two), both, 0}},
		// Its other ports have such names as a second member's.
		"a switch that is no stack":           {{alone, []string{link1}, 0}, {joining, []string{link1}, 0}, {joining, []string{link1, "stack/Gi2/0/2 sw-c/Ethernet3"}, 0}},
		"a switch replaced by one numbered 2": {{alone, []string{link1}, 0}, {second, nil, 1}, {second, []string{"stack/Gi2/0/2 sw-c/Ethernet3"}, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			lab := newCableLab(t, cablePolicy("", threeTargets), map[string]map[string]snmp.PDU{})
			for i, round := range rounds {
				lab.agents.set(hostA, &rowWalker{rows: round.stack})
				if round.stack == nil {
					lab.agents.set(hostA, &scriptedWalker{script: map[string]walkScript{oidSysName: {err: errors.New("request timeout (after 0 retries)")}}})
				}
				sysName, _ := round.stack[oidSysName].Value.(string)
				for host, rows := range named(sysName) {
					lab.agents.set(host, &rowWalker{rows: rows})
				}
				lab.logs.Reset()
				sent := len(lab.client.recorded())
				for target := range 3 {
					lab.read(target)
				}
				lab.pause()
				got := map[string]bool{}
				for _, c := range cablesIn(lab.client.recorded()[sent:]...) {
					ends := endNames(t, c)
					got[ends[0]+" "+ends[1]] = true
				}
				assert.Equal(t, round.want, slices.Sorted(maps.Keys(got)), "round %d", i)
				var moved float64
				for _, w := range recordsWithMessage(t, lab.logs, portsMoved) {
					assert.Equal(t, "WARN", w["level"])
					moved += w["ports"].(float64)
				}
				assert.Equal(t, round.moved, moved, "round %d", i)
			}
		})
	}
}

// Some stacks map a port to its member only while an optic is in it. When its name
// does not tell the member either, an empty port is on the stack's own device, and
// moves to its member's once the map has it. No cable goes to it before: it would
// stay there. The management port is where the active member is.
func TestAPortItsStackMapsLate(t *testing.T) {
	const first, second, late, mgmt = "FiftyGigE1/1/0/1", "FiftyGigE2/1/0/1", "FiftyGigE2/1/0/2", "GigabitEthernet0/0"
	const chassis1, chassis2 = "1", "1000"
	type wires map[string]string // a port of the stack to one of sw-b
	links := wires{first: "Ethernet1", second: "Ethernet2"}
	with := func(more ...string) wires {
		w := maps.Clone(links)
		for i := 0; i < len(more); i += 2 {
			w[more[i]] = more[i+1]
		}
		return w
	}
	type round struct {
		out      string            // the chassis that is out, if any
		mapped   map[string]string // the ports the map has, each to its chassis
		untyped  string            // the port that gives no ifType, if any
		alike    bool              // whether all ports have one ifDescr
		noIfName string            // the port without an ifName row, if any
		wires    wires
		want     []string
	}
	two := map[string]string{first: chassis1, second: chassis2}
	three := map[string]string{first: chassis1, second: chassis2, late: chassis2}
	active1 := map[string]string{first: chassis1, second: chassis2, mgmt: chassis1}
	active2 := map[string]string{first: chassis1, second: chassis2, mgmt: chassis2}
	link1, link2 := "core/"+first+" sw-b/Ethernet1", "core-2/"+second+" sw-b/Ethernet2"

	empty := round{mapped: two, wires: links, want: []string{link1, link2}}
	linked := round{mapped: three, wires: with(late, "Ethernet3"), want: []string{link1, link2, "core-2/" + late + " sw-b/Ethernet3"}}
	early := round{mapped: two, wires: linked.wires, want: empty.want} // the read of the map came first
	single := round{mapped: map[string]string{first: chassis1}, wires: wires{first: "Ethernet1"}, want: []string{link1}}
	lost := round{wires: links, want: []string{link1}} // the map is gone
	never := round{mapped: two, wires: linked.wires, want: []string{link1, link2, "core/" + late + " sw-b/Ethernet3"}}
	alone := round{out: chassis1, mapped: three, wires: linked.wires}
	noMap := round{wires: linked.wires, want: []string{link1, "core/" + second + " sw-b/Ethernet2", "core/" + late + " sw-b/Ethernet3"}}
	first1 := round{mapped: active1, wires: with(mgmt, "Ethernet8"), want: []string{link1, link2, "core/" + mgmt + " sw-b/Ethernet8"}}
	second2 := round{mapped: active2, wires: with(mgmt, "Ethernet9"), want: []string{link1, link2, "core-2/" + mgmt + " sw-b/Ethernet9"}}
	restart1 := round{out: chassis1, mapped: active2, wires: second2.wires}
	linkedUntyped := round{mapped: three, untyped: late, wires: linked.wires, want: empty.want}
	firstRow := round{mapped: map[string]string{second: chassis2}, untyped: second, wires: linked.wires, want: []string{link1}}
	alike := round{mapped: two, alike: true, wires: links, want: []string{link1, link2}}
	alikeInPart := round{mapped: two, alike: true, noIfName: second, wires: links} // all go by that ifDescr
	alikeLost := round{alike: true, wires: links}
	alikeBoth := round{alike: true, noIfName: second, wires: links}
	for name, rounds := range map[string][]round{
		"an optic goes in":                         {empty, linked, alone, alone, linked},
		"the link is up ahead of its row":          {empty, early, linked, alone, linked},
		"the link is up ahead of its row at once":  {early, linked, alone, linked},
		"the link is up while a member is out":     {empty, alone, alone, linked},
		"the map never has it":                     {early, never, never, empty, early, never},
		"the stack maps no port":                   {noMap, noMap},
		"the first link of a member without a map": {single, lost, empty},
		"another member is active":                 {first1, second2, first1},
		"the active member goes out":               {first1, restart1, second2, restart1, first1},
		"it gives no ifType, then the map lost it": {linkedUntyped, early, early, linked},
		"the one port the map has gives no ifType": {firstRow, linked},
		"an ifName is missing, then the map":       {alike, alikeInPart, alikeLost, alikeLost, alike},
		"an ifName is missing with the map":        {alike, alikeBoth, alikeLost, alike},
		"the first read lacks an ifName":           {alikeInPart, alikeLost, alike},
	} {
		t.Run(name, func(t *testing.T) {
			lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{})
			for i, round := range rounds {
				var core, swB []lldpPort
				entities := map[string]snmp.PDU{}
				for n, name := range []string{first, second, late, mgmt} {
					if name == first && round.out == chassis1 {
						continue
					}
					port := lldpPort{ifIndex: n + 1, name: name, mac: fmt.Sprintf("00:00:5e:00:53:1%d", n)}
					if far, wired := round.wires[name]; wired {
						port.hears = []lldpHeard{heard("sw-b", chassisB, far)}
						swB = append(swB, lldpPort{ifIndex: n + 1, name: far, mac: fmt.Sprintf("00:00:5e:00:53:2%d", n), hears: []lldpHeard{heard("core", chassisA, name)}})
					}
					core = append(core, port)
					if chassis, mapped := round.mapped[name]; mapped {
						optic := strconv.Itoa(2000 + n)
						entities[oidEntPhysical+"4."+optic] = snmp.PDU{Type: gosnmp.OctetString, Value: chassis}
						entities[oidEntPhysical+"5."+optic] = snmp.PDU{Type: gosnmp.Integer, Value: 10}
						entities[oidEntPhysical+"6."+optic] = snmp.PDU{Type: gosnmp.Integer, Value: 1}
						entities[oidEntPhysical+"7."+optic] = snmp.PDU{Type: gosnmp.OctetString, Value: name}
						entities[oidEntPhysical+"11."+optic] = snmp.PDU{Type: gosnmp.OctetString, Value: ""}
						entities[".1.3.6.1.2.1.47.1.3.2.1.2."+optic+".0"] = snmp.PDU{Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.2.1.2.2.1.1." + strconv.Itoa(n+1)}
					}
				}
				pair := withChassis(lldpAgent("core", chassisA, core...), chassis1, chassis2)
				maps.Copy(pair, entities)
				maps.DeleteFunc(pair, func(oid string, _ snmp.PDU) bool {
					return round.out != "" && strings.HasPrefix(oid, oidEntPhysical) && strings.HasSuffix(oid, "."+round.out)
				})
				ports := []string{first, second, late, mgmt}
				if round.untyped != "" {
					delete(pair, ".1.3.6.1.2.1.2.2.1.3."+strconv.Itoa(1+slices.Index(ports, round.untyped)))
				}
				if round.alike {
					for n := range ports {
						pair[".1.3.6.1.2.1.2.2.1.2."+strconv.Itoa(n+1)] = snmp.PDU{Type: gosnmp.OctetString, Value: "Ethernet Interface"}
					}
				}
				if round.noIfName != "" {
					delete(pair, ".1.3.6.1.2.1.31.1.1.1.1."+strconv.Itoa(1+slices.Index(ports, round.noIfName)))
				}
				lab.agents.set(hostA, &rowWalker{rows: pair})
				lab.agents.set(hostB, &rowWalker{rows: lldpAgent("sw-b", chassisB, swB...)})
				sent := len(lab.client.recorded())
				lab.read(0)
				lab.read(1)
				lab.pause()
				got := map[string]bool{}
				for _, c := range cablesIn(lab.client.recorded()[sent:]...) {
					ends := endNames(t, c)
					got[ends[0]+" "+ends[1]] = true
				}
				assert.ElementsMatch(t, round.want, slices.Collect(maps.Keys(got)), "round %d", i)
			}
		})
	}
}

// An interface that comes up while the crawl reads, or goes away, as those of a
// stack's member do, can have a row of only one of ifDescr and ifName. When that
// is not the one it is named by, it goes by its name in this read only, so no
// cable goes to it. Interfaces that share an ifDescr go by their ifNames when each
// has one, so one without it changes the names of all.
func TestAPortWithANameOfOneReadGetsNoCable(t *testing.T) {
	const ifDescr, ifName, none = ".1.3.6.1.2.1.2.2.1.2.", ".1.3.6.1.2.1.31.1.1.1.1.", "-"
	const byIfName = "\n        interface_name_source: ifname"
	type texts [4]string // the ifDescr, or the ifName, of ports 1 to 3 and of one more interface
	long := texts{"Ethernet port 1", "Ethernet port 2", "Ethernet port 3", "loopback"}
	short := texts{"Eth1", "Eth2", "Eth3", "Lo"}
	without := func(of texts, n int) texts { of[n-1] = none; return of }
	hardware := texts{"Unit: 1 Port: 1", "Unit: 1 Port: 2", "Unit: 1 Port: 3", "loopback"}
	same := texts{"Ethernet", "Ethernet", "Ethernet", "loopback"}
	for name, tc := range map[string]struct {
		options       string
		descrs, names texts
		want          texts // the names of ports 1 to 3 on their cables
	}{
		"each has both":                               {"", long, short, long},
		"one has no ifDescr":                          {"", without(long, 2), short, without(long, 2)},
		"one has no ifDescr, named by ifName":         {byIfName, without(long, 2), short, short},
		"one has an empty ifDescr":                    {"", texts{long[0], "", long[2], long[3]}, short, texts{long[0], short[1], long[2]}},
		"one has no ifName":                           {"", long, without(short, 2), long},
		"one has no ifName, named by ifName":          {byIfName, long, without(short, 2), without(short, 2)},
		"one has no ifName, ifDescr tells what it is": {"", hardware, without(short, 2), without(short, 2)},
		"one has no ifName, all of one ifDescr":       {"", same, without(short, 2), texts{none, none, none}},
		"one has no ifName, and shares an ifDescr":    {"", texts{same[0], same[1], long[2], long[3]}, without(short, 2), texts{none, none, long[2]}},
		"all of one ifDescr":                          {"", same, short, short},
		"the ports have no ifDescr, others do":        {"", texts{none, none, none, long[3]}, texts{short[0], short[1], short[2], none}, short},
		"none has an ifDescr":                         {"", texts{none, none, none, none}, short, short},
	} {
		// Three ports of one name end no cable whatever the rule. One of them could.
		for _, wired := range [][]int{{1, 2, 3}, {1}, {2}, {3}} {
			t.Run(fmt.Sprintf("%s, wired %v", name, wired), func(t *testing.T) {
				var near, far []lldpPort
				var want []string
				for n := 1; n <= 3; n++ {
					eth, ethernet := fmt.Sprintf("Eth%d", n), fmt.Sprintf("Ethernet%d", n)
					a := lldpPort{ifIndex: n, name: eth, mac: fmt.Sprintf("00:00:5e:00:53:1%d", n)}
					b := lldpPort{ifIndex: n, name: ethernet, mac: fmt.Sprintf("00:00:5e:00:53:2%d", n)}
					if slices.Contains(wired, n) {
						a.hears, b.hears = []lldpHeard{heard("sw-b", chassisB, ethernet)}, []lldpHeard{heard("sw-a", chassisA, eth)}
						if tc.want[n-1] != none {
							want = append(want, tc.want[n-1])
						}
					}
					near, far = append(near, a), append(far, b)
				}
				rows := lldpAgent("sw-a", chassisA, near...)
				for n := range 4 {
					for column, text := range map[string]string{ifDescr: tc.descrs[n], ifName: tc.names[n]} {
						oid := column + strconv.Itoa(n+1)
						delete(rows, oid)
						if text != none {
							rows[oid] = snmp.PDU{Type: gosnmp.OctetString, Value: text}
						}
					}
				}
				lab := newCableLab(t, cablePolicy(tc.options, bothTargets), map[string]map[string]snmp.PDU{
					hostA: rows,
					hostB: lldpAgent("sw-b", chassisB, far...),
				})
				lab.read(0)
				lab.read(1)
				lab.pause()
				got := map[string]bool{}
				for _, c := range cablesIn(lab.client.recorded()...) {
					near, _ := strings.CutPrefix(endNames(t, c)[0], "sw-a/")
					got[near] = true
				}
				assert.ElementsMatch(t, want, slices.Collect(maps.Keys(got)))
			})
		}
	}
}

// Each case lists the reads of one target: the serial number of the chassis each
// device is, and the ports, as "device port". A mark after a port name says that
// nothing puts the port on a member, and what its name tells: nothing ?, another
// member !, one that is not there %, or one the read does not list ^. One with *
// hears a neighbor. A port that ends no cable begins with -, or with ~ when it has
// no warning. An id is the chassis ID the device gives of itself over LLDP.
func TestStackPortsHold(t *testing.T) {
	type read struct{ chassis, ports string }
	const both, all = "st=1 st-2=2", "st=1 st-2=2 st-3=3"
	whole := read{both, "st 1/1, st Vlan1, st-2 2/1"}
	three := read{all, "st 1/1, st-2 2/1, st-3 3/1"}
	second := read{"st=2", "-st 2/1, st Vlan1"} // the second member alone
	noInventory := read{"", "st 1/1?, -st 2/1?"}
	for name, reads := range map[string][]read{
		"a stack with all its members":                            {whole, whole},
		"the first member out for two reads":                      {whole, second, second, whole},
		"the first member out at first":                           {{second.chassis, "st 2/1, st Vlan1"}, whole, second, whole},
		"the first member out, it had no port":                    {{both, "st Vlan1, st-2 2/1"}, second},
		"the first member out, no other had a port":               {{both, "st 1/1"}, second, {both, "st 1/1, st-2 2/1"}},
		"the first member out, and a port is new":                 {whole, {"st=2", "-st 2/1, -st 2/2"}, {both, "st 1/1, st-2 2/1, st-2 2/2"}},
		"the first member of three out, and a port is new":        {three, {"st=2 st-3=3", "-st 2/1, st-3 3/1, st-3 3/2"}, three},
		"the first member out, and one more comes":                {whole, {"st=2 st-3=3", "-st 2/1, st-3 3/1"}, three},
		"the first member out, and the stack has another name":    {whole, {"core=2", "-core 2/1"}, {"core=1 core-2=2", "core 1/1, core-2 2/1"}},
		"the second member out, its ports listed later on":        {whole, {"st=1", "st 1/1"}, {"st=1", "st 1/1"}, {"st=1", "st 1/1, -st 2/1?"}, whole},
		"the second member out, and ports are new":                {whole, {"st=1", "st 1/1, st 1/2, -st 2/1?, ~st 2/2?"}, {both, "st 1/1, st 1/2, st-2 2/1, st-2 2/2"}},
		"the second member out, and only a new port of it listed": {whole, {"st=1", "st 1/1, st 2/2?"}, {both, "st 1/1, st-2 2/1, st-2 2/2"}},
		"no inventory":                                             {whole, noInventory, noInventory, whole},
		"no inventory, and a port is new":                          {whole, {"", "st 1/1?, -st 2/1?, ~st 2/2?"}, whole},
		"members numbered by who is there":                         {three, {"st=1 st-2=3", "st 1/1, -st-2 3/1"}, {"st=2 st-2=3", "-st 2/1, -st-2 3/1"}, three},
		"members numbered by who is there, the first out at first": {{"st=2 st-2=3", "st 2/1, st-2 3/1"}, three, three},
		"members that swap numbers":                                {whole, {"st=2 st-2=1", whole.ports}, whole},
		"a member replaced":                                        {whole, {"st=9 st-2=2", whole.ports}, {"st=9 st-2=8", whole.ports}, {"st=8", "-st 2/1"}, {"st=2", "st 1/1"}},
		"a member more":                                            {whole, three, whole},
		"the last member gone for good, and then another name": {
			three,
			whole,
			{"core=1 core-2=2", "core 1/1, core-2 2/1, core B?"},
			{"core=1 core-2=2", "core 1/1, core-2 2/1"},
			{"core=2", "-core 2/1"},
		},
		"the last member gone for good, and another gets a new number": {three, whole, {"st=1 st-5=2", "st 1/1, st-5 5/1"}, {"st=2", "-st 5/1"}},
		"the last member gone for good, and one gets the number another had": {
			{"st=1 st-2=2 st-3=3 st-4=4", "st 1/1, st-2 2/1, st-3 3/1, st-4 4/1"},
			{"st=1 st-3=3 st-5=2", "st 1/1, st-3 3/1, st-5 5/1"},
			{"st=1 st-2=3 st-5=2", "st 1/1, st-2 2/1, st-5 5/1"},
		},
		"another name, and a port loses its member": {
			{both, "st 1/1, st-2 A"},
			{"core=1 core-2=2", "core 1/1, -core A?, ~core B?"},
			{"core=1 core-2=2", "core 1/1, core-2 A, core B?"},
		},
		"every member replaced":                             {whole, {"st=7 st-2=8", "st 1/1, st A?, st-2 2/1"}, {"st=8", "-st 2/1"}},
		"the first member replaced while the second is out": {whole, {"st=7", "st 1/1"}, second, {"st=7 st-2=2", whole.ports}},
		// Nothing tells it from another device.
		"no inventory, and another name": {whole, {"", "core 1/1?, core 2/1?"}},
		"no inventory, and another name for one chassis ID": {
			{"id=a " + both, whole.ports},
			whole,
			{"id=a", "core 1/1?, -core 2/1?"},
			{"id=b", "core 1/1?, -core 2/1?"},
			{"id=a", "sw 1/1?, sw 2/1?"},
		},
		"another name, and the first one again": {whole, {"core=1 core-2=2", "core 1/1, core-2 2/1"}, whole},
		"another name, a port gone and back": {
			{both, "st 1/1, st 1/9?, st-2 2/1"},
			{"core=1 core-2=2", "core 1/1, core-2 2/1"},
			{"core=1 core-2=2", "core 1/1, core 1/9?, core-2 2/1"},
		},
		"another stack, whose members swap numbers": {whole, {"sw=7 sw-2=8", "sw 1/1, sw-2 2/1"}, {"sw=8 sw-2=7", "sw 1/1, sw-2 2/1"}},
		// Two that share an address, such as a gateway's.
		"another device answers now and then": {
			whole,
			{"gw=9", "gw 1/1, gw 2/1?"},
			{"st=2", "-st 2/1, -st 2/2"},
			{"", "sw 1/1?, sw 2/1?"},
			{"st=2", "-st 2/1, -st 2/2"},
			{"gw=9", "gw 1/1, gw 2/1?, ~gw 3/1^"},
			whole,
			{"gw=9", "gw 1/1, gw 2/1?, gw 3/1^"},
		},
		"another stack answers now and then": {whole, {"sw=7 sw-2=8", "sw 1/1, sw-2 2/1"}, second, {"sw=8", "-sw 2/1"}, whole},
		// They all are on the stack's own device in every read, whichever chassis it is.
		"a stack whose ports nothing puts on a member": {
			{both, "st 1/1?, st 2/1?, st Vlan1"},
			{"st=2", "st 2/1?, st 2/2?, st 3/1^"},
			{"st#4=9", "st 4/1?"},
			{both, "st 1/1?, st 2/1?, st 2/2?"},
		},
		"a stack whose first member is out when it puts a port on one": {
			{both, "st A?, st B?"},
			{"st=2", "-st B, -st C?"},
			{both, "st A, st-2 B, st-2 C"},
		},
		"the first member out, and only a new port that nothing puts on a member": {whole, {"st=2", "-st A?"}, {"st=2", "-st A?"}, whole},
		"a read that puts no port on a member": {
			{both, "st A, st B?"},
			{both, "st A?, st B?, ~st C?"},
			{both, "st A?, st B?, st C?, st D?"},
			{both, "st A, st B?, st C?, st E?"},
			{both, "st A?, st B?, ~st F?, st Vlan1"},
		},
		"a device alone": {{"st=1", "st 1/1"}, {"st=2", "~st 2/1?"}, {"st=2", "st 2/1?"}, {"", "st 1/1?, st 2/1?"}},
		"a chassis not known in the place of the first": {
			whole,
			{"st#3=9", "-st 3/1"},
			whole,
			{"st#3=9", "-st 3/1"},
			{"st#3=8", "-st 3/1"},
			{"st#3=8", "st 3/1"},
			{"st#3=8", "st 3/1"},
			{"st#3=9", "st 3/1"},
		},
		"the second member replaced while the first is out": {
			whole,
			{"st#2=9", "-st 2/1"},
			{"st#2=9", "-st 2/1, -st 2/2"},
			{"st#2=9", "-st 2/1, -st 2/2"},
			{"st=1 st-2=9", whole.ports},
			{"st#2=9", "-st 2/1"},
		},
		"the second member replaced some reads after the first is out": {
			whole,
			{"st#2=2", "-st 2/1"},
			{"st#2=2", "-st 2/1"},
			{"st#2=9", "-st 2/1, -st 2/2"},
			{"st#2=9", "st 2/1, st 2/2"},
			{"st#2=9", "st 2/1, st 2/2"},
		},
		"a chassis not known in the place of the first, and then no inventory": {whole, {"st#3=9", "-st 3/1"}, {"", "st 1/1?, -st 2/1?"}, whole},
		"a chassis not known in the place of the first, and another member is there": {
			{all, "st 1/1, st-2 2/1, st-3 3/1"}, {"st#2=9 st-3=3", "-st 2/1, st-3 3/1"},
		},
		// The lowest number has the stack's own name, whoever else is there.
		"a chassis not known with a lower number than the first, while another member is out": {
			{"st#2=2 st-3=3", "st 2/1, st-3 3/1"},
			{"st=1 st-2=2", "st 1/1, st-2 2/1"},
			{"st=1 st-2=2 st-3=3", "st 1/1, st-2 2/1, st-3 3/1"},
		},
		"the first member gets another number while the second is out": {
			whole,
			{"st#4=1", "-st 4/1"},
			{"st#2=2 st-4=1", "st 2/1, st-4 4/1"},
			{"st-4=1 st#2=2", "st 2/1, st-4 4/1"},
			{"st#4=1", "-st 4/1"},
			{"st#4=1", "-st 4/1"},
		},
		"the first member gets another number, and then the second is out": {
			whole,
			{"st#4=1", "-st 4/1"},
			{"st#4=1", "st 4/1"},
			{"st#2=2", "-st 2/1"},
			{"st#2=2", "-st 2/1"},
		},
		"the second member in the place of the first for two reads": {whole, {"st#2=2", "-st 2/1"}, {"st#2=2", "-st 2/1"}, whole},
		"a device alone replaced by one with another number":        {{"st=1", "st 1/1"}, {"st#2=9", "-st 2/1"}, {"st#2=9", "st 2/1"}, {"st#2=9", "st 2/1"}},
		"a device alone replaced by one with its number":            {{"st=1", "st 1/1"}, {"st=9", "st 1/1, st 1/2"}},
		"a device alone gets a member, and the read has only that one": {
			{"st=1", "st 1/1"}, {"st#2=2", "-st 2/1"}, whole, {"st#2=2", "-st 2/1"}, whole,
		},
		"a port of a member that is not there": {
			{both, "st 1/1, st-2 2/1, ~st 3/1%"},
			{both, "st 1/1, st-2 2/1, ~st 3/1%, ~st 3/2%"},
			{both, "st 1/1, st-2 2/1, ~st 3/1%*, ~st 3/2%"},
			{all, "st 1/1, st-2 2/1, st-3 3/1*, st-3 3/2"},
		},
		"a port of a member that is not there, with a neighbor in two reads in a row": {
			{both, "st 1/1, st-2 2/1, ~st 3/1%*"},
			{both, "st 1/1, st-2 2/1, st 3/1%*"},
			{both, "st 1/1, st-2 2/1, ~st 3/1%"},
			{both, "st 1/1, st-2 2/1, ~st 3/1%*"},
			{both, "st 1/1, st-2 2/1, st 3/1%*"},
		},
		"a port of a member that is not there, then of one it is not on": {
			whole,
			{both, "st 1/1, st-2 2/1, ~st 3/1%*"},
			{all, "st 1/1, st-2 2/1, ~st 3/1!*"},
			{both, "st 1/1, st-2 2/1, ~st 3/1%*"},
			{all, "st 1/1, st-2 2/1, ~st 3/1!*"},
			{all, "st 1/1, st-2 2/1, st 3/1!*"},
		},
		"a port of a member that is not there, and another loses its member": {
			{both, "st 1/1, st-2 A"},
			{both, "st 1/1, -st A?, ~st 3/1%*"},
			{both, "st 1/1, -st A?, ~st 3/1%*"},
			{both, "st 1/1, st-2 A, ~st 3/1%*"},
			{both, "st 1/1, st-2 A, st 3/1%*"},
		},
		// A port that hears nothing is no reason to hold a new one that nothing names.
		"the last member gone, its ports listed": {
			three,
			{both, "st 1/1, st-2 2/1, ~st 3/1%, st A?"},
			{both, "st 1/1, st-2 2/1, -st 3/1%*, st A?, ~st B?"},
			{both, "st 1/1, st-2 2/1, ~st 3/1%, st A?, st B?"},
			{all, "st 1/1, st-2 2/1, st-3 3/1, st A?, st B?"},
		},
		"a port of a member that is not listed": {
			{"st=1", "st 1/1"},
			{"st=1", "st 1/1, ~st 3/1^"},
			{"st=1", "st 1/1, st 3/1^"},
			{"st=1", "st 1/1, st 3/1^, ~st 3/2^*"},
			{"st=1 st-3=3", "st 1/1, st-3 3/1, st-3 3/2"},
			{"st=1", "st 1/1, -st 3/1^, -st 3/2^"},
		},
		"a port of a member that is not listed, not in two reads in a row": {
			{"st=1", "st 1/1"},
			{"st=1", "st 1/1, ~st 3/1^"},
			{"st=1", "st 1/1"},
			{"st=1", "st 1/1, ~st 3/1^"},
			{"st=1", "st 1/1, ~st 3/2^, st 3/1^"},
		},
		"a port of a member that is not listed, in the first read": {
			{"st=1", "st 1/1, st 101/1^"},
			{"st=1", "st 1/1, st 101/1^, ~st 101/2^"},
		},
		"a port of a second member on a device alone": {
			{"st=1", "st 1/1"},
			{"st=1", "st 1/1, ~st 2/1^, st 1/2, st A?"},
			{"st=1", "st 1/1, st 2/1^, st 1/2, st A?"},
			{both, "st 1/1, st-2 2/1, st 1/2, st A?"},
		},
		// As a cage the device maps only while an optic is in it.
		"a port that gets its member": {
			{both, "st 1/1, st A?, st-2 2/1"},
			{both, "st 1/1, st-2 A, st-2 2/1, st-2 B"},
			{"st=2", "-st A, -st B, -st 2/1"},
			{both, "st 1/1, st-2 A, st-2 2/1, st-2 B"},
		},
		"a port that loses its member": {
			{both, "st 1/1, st-2 A"},
			{both, "st 1/1, -st A?, st-2 C"},
			{both, "st 1/1, -st A?, st-2 C, ~st D?"},
			{both, "st 1/1, -st A?, st-2 C, ~st D?"},
			{both, "st 1/1, st-2 A, st-2 C, st D?"},
		},
		// As the management port, which is where the active member is.
		"a port that goes from member to member": {
			{both, "st 1/1, st mgmt, st-2 2/1"},
			{both, "st 1/1, st-2 mgmt, st-2 2/1"},
			{both, "st 1/1, st mgmt, st-2 2/1"},
			{"st=2", "-st mgmt, -st 2/1"},
		},
		"a port that goes to the member that is left": {{both, "st 1/1, st-2 mgmt"}, {"st=1", "st 1/1, st mgmt"}, {both, "st 1/1, st mgmt?, st-2 2/1"}},
		"a port gone, then back without a member":     {whole, {both, "st 1/1, st-2 2/2"}, {both, "st 1/1, -st 2/1?, st-2 2/2"}, whole},
		"a port that moves while it is not listed": {
			{both, "st 1/1, st mgmt, st-2 2/1"},
			{both, "st 1/1, st-2 2/1"},
			{both, "st 1/1?, -st 2/1?, ~st mgmt?"},
		},
		"a port listed twice": {{both, "st 1/1, st A?, st-2 2/1"}, {both, "st 1/1, st A?, st A?, st-2 2/1"}},
		"a port name each member has": {
			{both, "st 1/1, st mgmt?, st-2 mgmt"},
			{both, "st 1/1, st-2 mgmt, st mgmt?"},
			{"st=2", "-st mgmt"},
			{"st=1", "st 1/1, st mgmt"},
			{both, "st 1/1, st mgmt, st-2 mgmt"},
			{"st=1", "st 1/1, -st mgmt?"},
		},
		"a port name each member has, and one more comes": {{both, "st 1/1, st mgmt?, st-2 mgmt"}, {all, "st 1/1, st mgmt?, st-2 mgmt, st-3 mgmt"}},
		"a port name each member has, gone for a read": {
			{both, "st 1/1, st mgmt, st-2 mgmt, st-2 2/1"},
			{both, "st 1/1, st-2 2/1"},
			{both, "st 1/1, -st mgmt?, st-2 2/1"},
		},
		"a port name a second member has too, with no member for one of them": {
			{both, "st 1/1, st mgmt, st-2 2/1"},
			{both, "st 1/1, -st mgmt?, -st-2 mgmt, st-2 2/1"},
			{both, "st 1/1, -st mgmt?, -st-2 mgmt, st-2 2/1"},
			{both, "st 1/1, st mgmt, st-2 mgmt, st-2 2/1"},
		},
		"a VLAN interface on another device":  {{both, "st 1/1, st-2 2/1, st-2 Vlan1"}, {both, "st 1/1, st-2 2/1, st Vlan1?, st 1/2"}},
		"a port without a name on one member": {{both, "st 1/1, st unknown, st-2 2/1, st-2 unknown"}, {both, "st 1/1, st unknown?, st 1/2, st-2 2/1"}},
		"a port named for another member, with no neighbor": {
			{both, "st 1/1, ~st 2/9!, st-2 2/1"},
			{both, "st 1/1, ~st 2/9!, st-2 2/1"},
			{both, "st 1/1, ~st 2/9!*, st-2 2/1"},
		},
		"a port named for another member, with a neighbor in two reads in a row": {
			{both, "st 1/1, ~st 2/9!*, st-2 2/1"},
			{both, "st 1/1, st 2/9!*, st-2 2/1"},
			{both, "st 1/1, ~st 2/9!, st-2 2/1"},
			{both, "st 1/1, ~st 2/9!*, st-2 2/1"},
			{both, "st 1/1, st 2/9!*, st-2 2/1"},
		},
		// The first one hears its neighbor, so its optic is in and this read lacks it.
		"ports named for another member, one of which was there": {
			{both, "st 1/1, st-2 2/1*"},
			{both, "st 1/1, -st 2/1!*, ~st 2/9!*"},
			{both, "st 1/1, -st 2/1!*, ~st 2/9!*"},
			{both, "st 1/1, ~st 2/1!, ~st 2/9!*"},
			{both, "st 1/1, ~st 2/1!, st 2/9!*"},
			{both, "st 1/1, st-2 2/1*, st-2 2/9*"},
		},
		"ports named for another member, one of which was there, and a port is new": {
			{both, "st 1/1, st-2 2/1*"},
			{both, "st 1/1, -st 2/1!*, ~st A?"},
			{both, "st 1/1, ~st 2/1!, st A?"},
		},
		"ports named for another member or for one that is not there, their neighbors on their sub-interfaces": {
			{both, "st 1/1, st-2 2/1, ~st 2/9!, st 2/9.7!*, ~st 3/9%, st 3/9.7%*"},
			{both, "st 1/1, st-2 2/1, st 2/9!, st 2/9.7!*, st 3/9%, st 3/9.7%*"},
		},
		"a port named for another member, its neighbor on one of its lanes": {
			{both, "st 1/1, st-2 2/1, ~st 2/9!, ~st 2/9:1!*"},
			{both, "st 1/1, st-2 2/1, ~st 2/9!, st 2/9:1!*"},
		},
		"a port named for another member that gets there": {
			{both, "st 1/1, ~st 2/9!*, st-2 2/1"},
			{both, "st 1/1, st-2 2/9*, st-2 2/1"},
			{both, "st 1/1, -st 2/9!*, st-2 2/1"},
			{both, "st 1/1, -st 2/9!*, st-2 2/1"},
			{"st=2", "-st 2/9*, -st 2/1"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var s stackPorts
			for i, r := range reads {
				var rec neighbors.Record
				told := stackView{numbers: map[string]int{}, chassis: map[int]string{}, placed: map[string]bool{}, unplaced: map[string]mapping.Unplaced{}}
				for _, member := range strings.Fields(r.chassis) {
					device, serial, _ := strings.Cut(member, "=")
					if device == "id" {
						rec.ChassisID = &neighbors.ID{Subtype: neighbors.ChassisSubtypeMAC, Value: serial}
						continue
					}
					device, first, renumbered := strings.Cut(device, "#")
					_, number, others := strings.Cut(device, "-")
					told.numbers[device], _ = strconv.Atoi(number)
					told.chassis[told.numbers[device]] = serial
					if renumbered {
						told.first, _ = strconv.Atoi(first)
					} else if !others {
						told.first = 1
					}
				}
				moved, held := 0, []bool{}
				for _, p := range strings.Split(r.ports, ", ") {
					p, counts := strings.CutPrefix(p, "-")
					p, waits := strings.CutPrefix(p, "~")
					p, hears := strings.CutSuffix(p, "*")
					device, port, _ := strings.Cut(p, " ")
					name, _, _ := strings.Cut(device, "-")
					rec.Names = []string{name}
					nowhere := false
					for mark, why := range map[string]mapping.Unplaced{"?": mapping.Untold, "!": mapping.Astray, "%": mapping.Absent, "^": mapping.Unlisted} {
						if name, marked := strings.CutSuffix(port, mark); marked {
							port, told.unplaced[name], nowhere = name, why, true
						}
					}
					if !nowhere {
						told.placed[port] = true
					}
					if counts {
						moved++
					}
					f := neighbors.Interface{Device: device, Name: port, Type: "1000base-t", HearsOnly: port == mapping.DefaultInterfaceName}
					held = append(held, counts || waits || f.HearsOnly)
					if strings.HasPrefix(port, "Vlan") {
						f.Type = "virtual"
					}
					if parent, _, sub := strings.Cut(port, "."); sub {
						f.Type, f.Parent = "virtual", parent
					}
					if parent, _, lane := strings.Cut(port, ":"); lane {
						f.Parent = parent
					}
					rec.Interfaces = append(rec.Interfaces, f)
					if hears {
						rec.Neighbors = append(rec.Neighbors, neighbors.Neighbor{LocalPort: port, LocalDevice: device})
					}
				}
				assert.Equal(t, moved, s.hold("sw", told, &rec), "read %d", i)
				for j, f := range rec.Interfaces {
					assert.Equal(t, held[j], f.HearsOnly, "read %d, %s", i, f.Name)
				}
			}
			other := neighbors.Record{Names: []string{"st"}, Interfaces: []neighbors.Interface{{Device: "st", Name: "2/1", Type: "1000base-t"}}}
			assert.Zero(t, s.hold("another", stackView{chassis: map[int]string{0: "2"}}, &other))
		})
	}
}

// Without a chassis there is no member to tell, so a new port of such a device
// does not wait, whatever number its name begins with.
func TestADeviceThatNeverListsAChassisIsNotKept(t *testing.T) {
	var s stackPorts
	for _, ports := range [][]string{{"1/1"}, {"1/1", "2/1"}} {
		rec, view := neighbors.Record{Names: []string{"sw"}}, stackView{unplaced: map[string]mapping.Unplaced{}}
		for _, port := range ports {
			rec.Interfaces = append(rec.Interfaces, neighbors.Interface{Device: "sw", Name: port, Type: "1000base-t"})
			view.unplaced[port] = mapping.Unlisted
		}
		assert.Zero(t, s.hold("sw", view, &rec))
		for _, f := range rec.Interfaces {
			assert.False(t, f.HearsOnly, f.Name)
		}
	}
	assert.Empty(t, s.stacks)
}

// Interfaces that name each other as their parent lead to no port.
func TestParentsThatNameEachOtherAreClimbedOnce(t *testing.T) {
	rec := neighbors.Record{
		Names: []string{"st"},
		Interfaces: []neighbors.Interface{
			{Device: "st", Name: "a", Type: "virtual", Parent: "b"},
			{Device: "st", Name: "b", Type: "virtual", Parent: "a"},
			{Device: "st", Name: "1/1", Type: "1000base-t"},
		},
		Neighbors: []neighbors.Neighbor{{LocalPort: "a"}},
	}
	var s stackPorts
	assert.Zero(t, s.hold("sw", stackView{chassis: map[int]string{0: "1"}}, &rec))
	assert.False(t, rec.Interfaces[2].HearsOnly)
}

// The crawls of a policy end at the same time as each other.
func TestStacksHeldAtOnce(t *testing.T) {
	var s stackPorts
	var reads sync.WaitGroup
	for stack := range 4 {
		reads.Go(func() {
			key := strconv.Itoa(stack)
			for range 50 {
				rec := neighbors.Record{Interfaces: []neighbors.Interface{{Device: "st", Name: "1/1", Type: "1000base-t"}, {Device: "st-2", Name: "2/1", Type: "1000base-t"}}}
				view := stackView{numbers: map[string]int{"st-2": 2}, chassis: map[int]string{0: "1", 2: "2"}, placed: map[string]bool{"1/1": true, "2/1": true}}
				assert.Zero(t, s.hold(key, view, &rec))
			}
		})
	}
	reads.Wait()
	assert.Len(t, s.stacks, 4)
}

// Only the map of its parts to its interfaces tells that the stack's eth2 is on
// the second member. The crawl lost that member's row and, while the process was
// away, the map. A second read of the row alone would make the device a stack
// with every port on the first member.
func TestAStackASecondReadShowsNeedsItsMap(t *testing.T) {
	const aliasMap = ".1.3.6.1.2.1.47.1.3.2.1.2"
	stack := withChassis(lldpAgent("stack", chassisA,
		lldpPort{ifIndex: 1, name: "eth1", mac: "00:00:5e:00:53:11"},
		lldpPort{ifIndex: 2, name: "eth2", mac: "00:00:5e:00:53:12", hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet1")}}),
		"1", "1000")
	stack[aliasMap+".1.0"] = snmp.PDU{Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.2.1.2.2.1.1.1"}
	stack[aliasMap+".1000.0"] = snmp.PDU{Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.2.1.2.2.1.1.2"}
	cut := maps.Clone(stack)
	maps.DeleteFunc(cut, func(oid string, _ snmp.PDU) bool {
		return oid == oidEntPhysical+"5.1000" || strings.HasPrefix(oid, aliasMap)
	})
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
		hostA: nil,
		hostB: lldpAgent("sw-b", chassisB, lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:21", hears: []lldpHeard{heard("stack", chassisA, "eth2")}}),
	})
	link := [2]string{"stack-2/eth2", "sw-b/Ethernet1"}
	for _, round := range []struct {
		stack snmp.Walker
		want  [][2]string
	}{
		{&secondReadWalker{scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: cut}}, second: (&rowWalker{rows: stack}).Walk}, nil},
		{&rowWalker{rows: stack}, [][2]string{link, link}},
	} {
		lab.agents.set(hostA, round.stack)
		sent := len(lab.client.recorded())
		lab.read(0)
		lab.read(1)
		lab.pause()
		var got [][2]string
		for _, c := range cablesIn(lab.client.recorded()[sent:]...) {
			got = append(got, endNames(t, c))
		}
		assert.Equal(t, round.want, got)
	}
}

// A MIB that comes and goes may be away each time the crawl asks for a table a
// port needs, and there for another table. Then a stack's ports are on no member
// but the first, and a bridge port's number is read as an interface's: no cable
// goes out. An agent that serves no more than that other table keeps its cable.
func TestAMIBSeenInOneTableIsNotMissing(t *testing.T) {
	stack := withChassis(lldpAgent("stack", chassisA,
		lldpPort{ifIndex: 1, name: "Gi1/0/1", mac: "00:00:5e:00:53:11"},
		lldpPort{ifIndex: 2, name: "Gi2/0/1", mac: "00:00:5e:00:53:12", hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet1")}}),
		"1", "1000")
	name, alias := lldpID{subtype: neighbors.PortSubtypeInterfaceName, value: "Gi2/0/1"}, lldpID{subtype: neighbors.PortSubtypeInterfaceAlias, value: "uplink"}
	// Port 1 has the number of its interface, and bridge port 2 is Gi1/0/12.
	numbered := lldpAgent("stack", chassisA,
		lldpPort{ifIndex: 1, name: "Gi1/0/1", mac: "00:00:5e:00:53:11"},
		lldpPort{ifIndex: 2, name: "Gi2/0/1", mac: "00:00:5e:00:53:12", portID: alias, hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet1")}},
		lldpPort{ifIndex: 12, name: "Gi1/0/12", mac: "00:00:5e:00:53:1c"})
	delete(numbered, oidLLDPLocal+"7.1.2.12")
	delete(numbered, oidLLDPLocal+"7.1.3.12")
	numbered[".1.3.6.1.2.1.17.1.4.1.2.1"] = snmp.PDU{Type: gosnmp.Integer, Value: 1}
	numbered[".1.3.6.1.2.1.17.1.4.1.2.2"] = snmp.PDU{Type: gosnmp.Integer, Value: 12}

	seen := 0
	for _, mib := range []struct {
		root   string
		tables tableGroup
		rows   map[string]snmp.PDU
		port   lldpID // as sw-b hears it
	}{
		{".1.3.6.1.2.1.47.", portTables[0], stack, name},
		{".1.3.6.1.2.1.17.", bridgePorts, numbered, alias},
	} {
		away := maps.Clone(mib.rows)
		maps.DeleteFunc(away, func(oid string, _ snmp.PDU) bool { return strings.HasPrefix(oid, mib.root) })
		for _, other := range mib.tables.others {
			require.True(t, strings.HasPrefix(other, mib.root), other)
			seen++
			t.Run(other, func(t *testing.T) {
				once := maps.Clone(away)
				once[other+".2"] = snmp.PDU{Type: gosnmp.OctetString, Value: "2"}
				for state, tc := range map[string]struct {
					second map[string]snmp.PDU
					want   int
				}{
					"away again":     {away, 0},
					"back":           {mib.rows, 0},
					"never has more": {once, 2},
				} {
					lab := newCableLab(t, cablePolicy("\n        "+strings.TrimSpace(everyInventoryTable), bothTargets), map[string]map[string]snmp.PDU{
						hostA: nil,
						hostB: lldpAgent("sw-b", chassisB, lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:21", hears: []lldpHeard{{chassis: lldpID{value: chassisA}, port: mib.port, sysName: "stack"}}}),
					})
					lab.agents.set(hostA, &secondReadWalker{scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: once}}, second: (&rowWalker{rows: tc.second}).Walk})
					lab.read(0)
					lab.read(1)
					lab.pause()
					assert.Len(t, cablesIn(lab.client.recorded()...), tc.want, state)
				}
			})
		}
	}
	assert.Equal(t, 7, seen, "tables tried")
}

// A port number of LLDP's is placed on no interface when two share the MAC its
// port ID gives, or when the bridge ports do not number as the interfaces do. A
// read that lost the row that shows it sends no cable either.
func TestAPortNumberIsNotPlacedByTablesReadInPart(t *testing.T) {
	const ifMAC, bridgePort = ".1.3.6.1.2.1.2.2.1.6.", ".1.3.6.1.2.1.17.1.4.1.2."
	const mac = "00:00:5e:00:53:11"
	hears := []lldpHeard{heard("sw-b", chassisB, "Ethernet1")}
	alias := lldpID{subtype: neighbors.PortSubtypeInterfaceAlias, value: "uplink"}
	macID := lldpID{subtype: neighbors.PortSubtypeMAC, value: rawMAC(mac)}
	noLLDP := func(rows map[string]snmp.PDU, ifIndex string) {
		delete(rows, oidLLDPLocal+"7.1.2."+ifIndex)
		delete(rows, oidLLDPLocal+"7.1.3."+ifIndex)
	}
	shared := swA(lldpPort{ifIndex: 1, name: "Ethernet1", mac: mac}, lldpPort{ifIndex: 2, name: "Ethernet2", mac: mac, portID: macID, hears: hears})
	noLLDP(shared, "1")
	// Bridge port 2 is Ethernet12, and Ethernet2 no bridge port.
	numbered := swA(lldpPort{ifIndex: 1, name: "Ethernet1", mac: mac}, lldpPort{ifIndex: 2, name: "Ethernet2", mac: "00:00:5e:00:53:12", portID: alias, hears: hears},
		lldpPort{ifIndex: 12, name: "Ethernet12", mac: "00:00:5e:00:53:1c"})
	noLLDP(numbered, "12")
	numbered[bridgePort+"1"] = snmp.PDU{Type: gosnmp.Integer, Value: 1}
	numbered[bridgePort+"2"] = snmp.PDU{Type: gosnmp.Integer, Value: 12}
	// Bridge port 1 is Ethernet11. That a number is an ifIndex shows on port 2,
	// and that it is a bridge port as well only by the row of port 2.
	tells := swA(lldpPort{ifIndex: 1, name: "Ethernet1", mac: mac, portID: alias, hears: hears}, lldpPort{ifIndex: 2, name: "Ethernet2", mac: "00:00:5e:00:53:12"},
		lldpPort{ifIndex: 11, name: "Ethernet11", mac: "00:00:5e:00:53:1b"})
	noLLDP(tells, "11")
	tells[bridgePort+"1"] = snmp.PDU{Type: gosnmp.Integer, Value: 11}
	tells[bridgePort+"2"] = snmp.PDU{Type: gosnmp.Integer, Value: 2}
	// The numbers in the port IDs are those of Ethernet1 to 3, and of the bridge
	// ports Port1 to 3 too.
	local := func(n int) lldpID {
		return lldpID{subtype: neighbors.PortSubtypeLocal, value: fmt.Sprintf("port-%d", n)}
	}
	var ports []lldpPort
	for n := 1; n <= 3; n++ {
		ports = append(ports, lldpPort{ifIndex: n, name: fmt.Sprintf("Ethernet%d", n), portID: local(n)}, lldpPort{ifIndex: 10 + n, name: fmt.Sprintf("Port%d", n)})
	}
	ports[4].hears = hears
	byID := swA(ports...)
	for n := 1; n <= 3; n++ {
		noLLDP(byID, strconv.Itoa(10+n))
		byID[bridgePort+strconv.Itoa(n)] = snmp.PDU{Type: gosnmp.Integer, Value: 10 + n}
	}

	for name, tc := range map[string]struct {
		rows  map[string]snmp.PDU
		table string
		lost  string // the row
		port  lldpID // as sw-b hears it
	}{
		"a MAC two interfaces share": {shared, ifMAC, "2", macID},
		"a bridge port":              {numbered, bridgePort, "2", alias},
		"the bridge port that tells": {tells, bridgePort, "2", alias},
		"a bridge port of numbers":   {byID, bridgePort, "3", local(3)},
	} {
		t.Run(name, func(t *testing.T) {
			cut, gone := maps.Clone(tc.rows), maps.Clone(tc.rows)
			delete(cut, tc.table+tc.lost)
			maps.DeleteFunc(gone, func(oid string, _ snmp.PDU) bool { return strings.HasPrefix(oid, tc.table) })
			for state, a := range map[string]snmp.Walker{
				"whole": &rowWalker{rows: tc.rows},
				"in part": &secondReadWalker{
					scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: cut}, script: map[string]walkScript{strings.TrimSuffix(tc.table, "."): {err: snmp.ErrWalkErrored}}},
					second:         (&rowWalker{rows: tc.rows}).Walk,
				},
				"in part, without an error": &secondReadWalker{
					scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: cut}},
					second:         (&rowWalker{rows: tc.rows}).Walk,
				},
				"in part, and gone since": &secondReadWalker{
					scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: cut}},
					second:         (&rowWalker{rows: gone}).Walk,
				},
			} {
				lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{
					hostA: nil,
					hostB: lldpAgent("sw-b", chassisB, lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:21", hears: []lldpHeard{{chassis: lldpID{value: chassisA}, port: tc.port, sysName: "sw-a"}}}),
				})
				lab.agents.set(hostA, a)
				lab.read(0)
				lab.read(1)
				lab.pause()
				assert.Empty(t, cablesIn(lab.client.recorded()...), state)
			}
		})
	}
}

// shortTableWalker ends tables early, as a process does that leaves the agent for
// a moment: read i of a table gives its first short[table][i] rows, and the reads
// after those give them all.
type shortTableWalker struct {
	scriptedWalker
	short map[string][]int
	reads map[string]int // by table
}

// newShortTableWalker serves rows, less what short leaves out.
func newShortTableWalker(rows map[string]snmp.PDU, short map[string][]int) *shortTableWalker {
	return &shortTableWalker{scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: rows}}, short: short, reads: map[string]int{}}
}

func (w *shortTableWalker) dial(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
	return w, nil
}

func (w *shortTableWalker) Walk(ctx context.Context, oid string, identifierSize int) (map[string]snmp.PDU, error) {
	rows, err := w.scriptedWalker.Walk(ctx, oid, identifierSize)
	if snmp.MaxRows(ctx, oid) == 1 { // whether the MIB is there still
		return rows, err
	}
	read := w.reads[oid]
	if w.reads[oid]++; read < len(w.short[oid]) {
		for i, name := range slices.SortedFunc(maps.Keys(rows), neighbors.CompareIndex) {
			if i >= w.short[oid][read] {
				delete(rows, name)
			}
		}
	}
	return rows, err
}

// lldpColumns are the objects of the neighbor pass but the sysName, in the order
// it reads them.
func lldpColumns() []string { return slices.Concat(neighbors.LLDPTables()...) }

// absences are the ways one absence of the LLDP process can cut the neighbor pass
// of a device with rows: it leaves in a column, after any of its rows, and is back
// for a later one. One that takes every row is left out: the device is then like
// one without LLDP.
func absences(rows map[string]snmp.PDU) []map[string][]int {
	columns := lldpColumns()
	has := make([]int, len(columns)) // rows by column
	for i, column := range columns {
		for oid := range rows {
			if strings.HasPrefix(oid, column+".") {
				has[i]++
			}
		}
	}
	total := func(of []int) (n int) {
		for _, rows := range of {
			n += rows
		}
		return n
	}
	var all []map[string][]int
	for from, column := range columns {
		for keep := range max(has[from], 1) {
			for back := from + 1; back <= len(columns); back++ {
				if total(has[:from])+keep+total(has[back:]) == 0 {
					continue
				}
				short := map[string][]int{column: {keep}}
				for _, away := range columns[from+1 : back] {
					short[away] = []int{0}
				}
				all = append(all, short)
			}
		}
	}
	return all
}

// A process that leaves the agent for a moment, while the neighbor pass reads,
// costs a device rows without any error: the end of one column, or of one and all
// of those after it until the process is back. What they say can be all that keeps
// a cable off another port, or off another device. Wherever it leaves and comes
// back, the cables of that run are those of a whole read.
func TestAnAbsenceOfTheLLDPProcessMovesNoCable(t *testing.T) {
	const hostC = "192.0.2.3"
	silent := lldpAgent("sw-b", chassisB, lldpPort{ifIndex: 1, name: "Ethernet1", mac: macB7})
	// The port numbered 3 is Ethernet13, which its ID says.
	renumbered := swA(lldpPort{ifIndex: 1, name: "Ethernet1"}, lldpPort{ifIndex: 2, name: "Ethernet2"},
		lldpPort{ifIndex: 3, name: "Ethernet3", portID: lldpID{value: "Ethernet13"}, hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet1")}}, lldpPort{ifIndex: 13, name: "Ethernet13"})
	delete(renumbered, oidLLDPLocal+"7.1.2.13")
	delete(renumbered, oidLLDPLocal+"7.1.3.13")
	// Ethernet3 hears a device with sw-b's chassis ID and a name of its own.
	clone := swA(lldpPort{ifIndex: 1, name: "Ethernet1", hears: []lldpHeard{heard("sw-x", "00:00:5e:00:53:e1", "Ethernet1")}}, lldpPort{ifIndex: 2, name: "Ethernet2", hears: []lldpHeard{heard("sw-y", "00:00:5e:00:53:e2", "Ethernet1")}},
		lldpPort{ifIndex: 3, name: "Ethernet3", hears: []lldpHeard{heard("sw-c", chassisB, "Ethernet1")}})
	// Ethernet1 hears sw-x, and sw-b still says that it hears Ethernet1.
	moved := swA(lldpPort{ifIndex: 1, name: "Ethernet1", hears: []lldpHeard{heard("sw-x", "00:00:5e:00:53:e1", "Ethernet1")}})
	hearsA := lldpAgent("sw-b", chassisB, lldpPort{ifIndex: 1, name: "Ethernet1", mac: macB7, hears: []lldpHeard{heard("sw-a", chassisA, "Ethernet1")}})
	// sw-a and sw-c give one chassis ID, and sw-b hears it without a name.
	nameless := lldpAgent("sw-b", chassisB, lldpPort{ifIndex: 1, name: "Ethernet1", mac: macB7, hears: []lldpHeard{heard("", chassisA, "Ethernet1")}})

	for name, tc := range map[string]struct {
		rows   map[string]snmp.PDU
		others map[string]map[string]snmp.PDU
		want   [][2]string
	}{
		"a port numbered as another is":      {renumbered, map[string]map[string]snmp.PDU{hostB: silent}, [][2]string{{"sw-a/Ethernet13", "sw-b/Ethernet1"}}},
		"a neighbor with another's ID":       {clone, map[string]map[string]snmp.PDU{hostB: silent}, nil},
		"a port that hears another neighbor": {moved, map[string]map[string]snmp.PDU{hostB: hearsA}, nil},
		"a chassis ID another device has": {
			swA(lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:11"}),
			map[string]map[string]snmp.PDU{hostB: nameless, hostC: lldpAgent("sw-c", chassisA, lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:31"})},
			nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			targets := "\n        - host: " + hostA
			for _, host := range slices.Sorted(maps.Keys(tc.others)) {
				targets += "\n        - host: " + host
			}
			ways := absences(tc.rows)
			require.Greater(t, len(ways), 40)
			for _, short := range append(ways, nil) {
				lab := newCableLabLogging(t, cablePolicy("", targets), tc.others, slog.New(slog.DiscardHandler))
				lab.agents.set(hostA, newShortTableWalker(tc.rows, short))
				for i := range 1 + len(tc.others) {
					lab.read(i)
				}
				lab.pause()
				var got [][2]string
				for _, cable := range cablesIn(lab.client.recorded()...) {
					if ends := endNames(t, cable); !slices.Contains(got, ends) {
						got = append(got, ends)
					}
				}
				require.Equal(t, tc.want, got, "rows of the first read: %v", short)
			}
		})
	}
}

// A column that lacks the last row of its LLDP table is read again, once. The
// device is taken at its word when it ends there again, and the rows it gives now
// are the ones the first read missed.
func TestAnLLDPColumnThatEndsEarlyIsReadAgain(t *testing.T) {
	var ports []lldpPort
	for n := 9; n <= 11; n++ {
		name := fmt.Sprintf("Ethernet%d", n)
		ports = append(ports, lldpPort{ifIndex: n, name: name, hears: []lldpHeard{heard("sw-b", chassisB, name)}})
	}
	rows := swA(ports...)
	for n := 9; n <= 11; n++ {
		rows[fmt.Sprintf("%s8.0.%d.1", oidLLDPRemote, n)] = snmp.PDU{Type: gosnmp.OctetString, Value: fmt.Sprintf("port %d", n)}
	}
	query := func(t *testing.T, w *shortTableWalker) (*neighborRead, *lockedBuffer) {
		logs := &lockedBuffer{}
		r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, jsonLogger(logs))
		logs.Reset()
		entities, read, err := queryNeighbors(t, r)
		require.NoError(t, err)
		requireDevice(t, entities, "sw-a")
		require.NotNil(t, read, "the device's ports are known")
		return read, logs
	}
	whole, _ := query(t, newShortTableWalker(rows, nil))
	require.True(t, whole.lldpRead)

	tables := neighbors.LLDPTables()
	require.Len(t, tables, 3)
	chassis, local, remote := tables[0], tables[1], tables[2]
	all := lldpColumns()
	require.Len(t, all, 10)
	type reads struct {
		short  map[string][]int
		twice  []string // the columns read twice
		failed string   // the one whose second read settles nothing
		less   bool     // the read lacks rows of the device
	}
	cases := map[string]reads{
		"every column ends as it should":                              {},
		"the ports' first column in part and the other without a row": {short: map[string][]int{local[0]: {1}, local[1]: {0}}, twice: local},
		"no row of the ports":                                         {short: map[string][]int{local[0]: {0}, local[1]: {0}}, twice: local},
		"no row of the neighbors":                                     {short: map[string][]int{remote[0]: {0}, remote[1]: {0}, remote[2]: {0}, remote[3]: {0}, remote[4]: {0}, remote[5]: {0}}, twice: remote},
		"no chassis ID":                                               {short: map[string][]int{chassis[0]: {0}, chassis[1]: {0}}, twice: chassis},
		"no chassis ID each time":                                     {short: map[string][]int{chassis[0]: {0, 0}, chassis[1]: {0, 0}}, twice: chassis[:1], less: true},
	}
	for _, column := range all {
		cases[column+" without a row, once"] = reads{short: map[string][]int{column: {0}}, twice: []string{column}}
		cases[column+" without a row each time"] = reads{short: map[string][]int{column: {0, 0}}, twice: []string{column}, less: true}
	}
	for _, column := range slices.Concat(local, remote) {
		cases[column+" in part, once"] = reads{short: map[string][]int{column: {2}}, twice: []string{column}}
		cases[column+" in part each time"] = reads{short: map[string][]int{column: {2, 2}}, twice: []string{column}, less: true}
		cases[column+" in part, and less the second time"] = reads{short: map[string][]int{column: {2, 1}}, twice: []string{column}, failed: column}
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newShortTableWalker(rows, tc.short)
			read, logs := query(t, w)
			for _, column := range all {
				want := 1
				if slices.Contains(tc.twice, column) {
					want = 2
				}
				assert.Equal(t, want, w.reads[column], column)
			}
			records := recordsWithMessage(t, logs, neighborWalkFailed)
			assert.Equal(t, tc.failed == "", read.lldpRead)
			if tc.failed != "" {
				require.Len(t, records, 1)
				assert.Equal(t, "a second read of "+tc.failed+" gave other rows", records[0]["error"])
				return
			}
			assert.Empty(t, records)
			if tc.less {
				assert.NotEqual(t, whole.data, read.data)
			} else {
				assert.Equal(t, whole.data, read.data)
			}
		})
	}
}

// A device that hears no neighbor is asked for one twice, and for no other column.
func TestADeviceWithoutNeighborsIsAskedForThemOnceMore(t *testing.T) {
	w := newShortTableWalker(lldpAgent("sw-a", chassisA, lldpPort{ifIndex: 1, name: "Ethernet1"}), nil)
	r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, slog.New(slog.DiscardHandler))
	_, read, err := queryNeighbors(t, r)
	require.NoError(t, err)
	require.True(t, read.lldpRead)
	for _, column := range lldpColumns() {
		want := 1
		if column == neighbors.LLDPTables()[2][0] {
			want = 2
		}
		assert.Equal(t, want, w.reads[column], column)
	}
}

// Some agents give their neighbor rows a new time mark, which is part of the
// index, whenever they fill the table. When one does during the pass, the columns
// read before it lack the last row, and the second read has it.
func TestNeighborsWithANewTimeMarkKeepTheirCables(t *testing.T) {
	marked := func(rows map[string]snmp.PDU, mark string) map[string]snmp.PDU {
		out := map[string]snmp.PDU{}
		for oid, pdu := range rows {
			if rest, isRow := strings.CutPrefix(oid, oidLLDPRemote); isRow {
				column, index, _ := strings.Cut(rest, ".0.")
				oid = oidLLDPRemote + column + "." + mark + "." + index
			}
			out[oid] = pdu
		}
		return out
	}
	rows := swA(lldpPort{ifIndex: 1, name: "Ethernet1", hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet1")}}, lldpPort{ifIndex: 2, name: "Ethernet2", hears: []lldpHeard{heard("sw-b", chassisB, "Ethernet2")}})
	swB := lldpAgent("sw-b", chassisB, lldpPort{ifIndex: 1, name: "Ethernet1", mac: macB7}, lldpPort{ifIndex: 2, name: "Ethernet2", mac: "00:00:5e:00:53:28"})
	for _, column := range neighbors.LLDPTables()[2][1:] {
		t.Run(column, func(t *testing.T) {
			lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: nil, hostB: swB})
			w := &scriptedWalker{rowWalker: rowWalker{rows: marked(rows, "100")}}
			w.script = map[string]walkScript{column: {before: func() { w.rows = marked(rows, "200") }}}
			lab.agents.set(hostA, w)
			lab.read(0)
			lab.read(1)
			lab.pause()
			got := map[[2]string]bool{}
			for _, cable := range cablesIn(lab.client.recorded()...) {
				got[endNames(t, cable)] = true
			}
			assert.Equal(t, map[[2]string]bool{{"sw-a/Ethernet1", "sw-b/Ethernet1"}: true, {"sw-a/Ethernet2", "sw-b/Ethernet2"}: true}, got)
		})
	}
}

// Only a port number needs the bridge ports. A device whose ports give IDs that
// find their interfaces keeps its cables whatever those answer, and reads them
// once. Where one gives none, they are read again, and must give the same rows.
func TestBridgePortsAreReadAgainForAPortNumber(t *testing.T) {
	const bridgePort, pvid = ".1.3.6.1.2.1.17.1.4.1.2", ".1.3.6.1.2.1.17.7.1.4.5.1.1"
	alias := lldpID{subtype: neighbors.PortSubtypeInterfaceAlias, value: "uplink"}
	named, numbered := swA(), swA(lldpPort{ifIndex: 1, name: "Ethernet1", mac: "00:00:5e:00:53:11"},
		lldpPort{ifIndex: 2, name: "Ethernet2", mac: "00:00:5e:00:53:12", portID: alias, hears: []lldpHeard{hearsSwB}})
	named[bridgePort+".1"], numbered[bridgePort+".1"] = snmp.PDU{Type: gosnmp.Integer, Value: 1}, snmp.PDU{Type: gosnmp.Integer, Value: 1}
	for _, rows := range []map[string]snmp.PDU{named, numbered} {
		rows[pvid+".1"] = snmp.PDU{Type: gosnmp.Gauge32, Value: uint(1)}
	}
	juniper := maps.Clone(numbered)
	juniper[oidSysObjectID] = snmp.PDU{Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.2636.1.1.1.2.31"}
	refused := errors.New("request timeout (after 0 retries)")
	for name, tc := range map[string]struct {
		rows   map[string]snmp.PDU
		crawl  error // ends the table in the crawl
		second error // and the second read of it
		reads  int
		failed string
	}{
		"IDs":                              {rows: named, reads: 1},
		"IDs, and an SNMP error":           {rows: named, crawl: snmp.ErrWalkErrored, reads: 1},
		"IDs, and a row given again":       {rows: named, crawl: snmp.ErrWalkRepeated, reads: 1},
		"a number":                         {rows: numbered, reads: 2},
		"a number, and a row given again":  {rows: numbered, crawl: snmp.ErrWalkRepeated, second: snmp.ErrWalkRepeated, reads: 2},
		"a number, and an SNMP error":      {rows: numbered, crawl: snmp.ErrWalkErrored, reads: 2},
		"a number, and an error each time": {rows: numbered, crawl: snmp.ErrWalkErrored, second: snmp.ErrWalkErrored, reads: 2, failed: snmp.ErrWalkErrored.Error()},
		"a number, and no second answer":   {rows: numbered, second: refused, reads: 2, failed: refused.Error()},
		"a number that is an ifIndex":      {rows: juniper, reads: 1},
	} {
		t.Run(name, func(t *testing.T) {
			script := func(err error) map[string]walkScript {
				if err == nil {
					return nil
				}
				return map[string]walkScript{bridgePort: {err: err}}
			}
			w := &secondReadWalker{
				scriptedWalker: scriptedWalker{rowWalker: rowWalker{rows: tc.rows}, script: script(tc.crawl)},
				second:         (&scriptedWalker{rowWalker: rowWalker{rows: tc.rows}, script: script(tc.second)}).Walk,
			}
			logs := &lockedBuffer{}
			r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, jsonLogger(logs))
			logs.Reset()
			entities, read, err := queryNeighbors(t, r)
			require.NoError(t, err)
			requireDevice(t, entities, "sw-a")
			require.NotNil(t, read, "the device's ports are known")
			assert.Equal(t, tc.failed == "", read.lldpRead)
			reads := map[string]int{}
			for _, oid := range w.walked() {
				reads[oid]++
			}
			assert.Equal(t, tc.reads, reads[bridgePort])
			assert.Equal(t, 1, reads[pvid], "the table has rows of its own to tell by")
			assert.Empty(t, recordsWithMessage(t, logs, neighborReadFailed))
			records := recordsWithMessage(t, logs, neighborWalkFailed)
			if tc.failed == "" {
				assert.Empty(t, records)
				return
			}
			require.Len(t, records, 1)
			assert.Equal(t, "a second read of "+bridgePort+": "+tc.failed, records[0]["error"])
		})
	}
}

// Reads store what they heard and send no cable: the cables of the reads
// stored since the policy's reads last paused go out when they pause again,
// each read's in a request of its own after its device's.
func TestCablesGoOutWhenTheReadsPause(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})

	runA, runB := lab.read(0), lab.read(1)
	batches := lab.client.recorded()
	require.Len(t, batches, 2, "the two devices")
	assert.Empty(t, cablesIn(batches...))
	assert.Empty(t, recordsWithMessage(t, lab.logs, cablesLine), "nothing matched yet")

	lab.pause()
	batches = lab.client.recorded()
	require.Len(t, batches, 4, "then one cable request per read")
	for i, run := range []*Run{runA, runB} {
		cable := onlyCable(t, batches[2+i])
		assert.Equal(t, [2]string{"sw-a/Ethernet1", "sw-b/Ethernet7"}, endNames(t, cable))
		assert.Equal(t, run.ID, cable.Metadata["run_id"])
	}
	lines := recordsWithMessage(t, lab.logs, cablesLine)
	require.Len(t, lines, 2)
	assert.Equal(t, []any{hostA, hostB}, []any{lines[0]["host"], lines[1]["host"]})

	lab.pause()
	assert.Len(t, lab.client.recorded(), 4, "nothing new was read")
}

// Cables wait for the policy's reads to pause. When the reads never do, every crawl
// succeeds and no cable is sent, so a warning says so: once for each time the devices
// are read, from the third since the last pause.
func TestReadsThatNeverPauseGiveAWarning(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})
	readBoth := func() []map[string]any {
		lab.logs.Reset()
		lab.read(0)
		lab.read(1)
		return recordsWithMessage(t, lab.logs, noPauseLine)
	}
	for range 2 {
		lab.r.readStarted() // a slow crawl or a long scan
		assert.Empty(t, readBoth())
		assert.Less(t, time.Since(lab.r.cables.since), time.Minute, "counted from the first read since the pause")
		lab.r.cables.since = lab.r.cables.since.Add(-10 * time.Minute)
		assert.Empty(t, readBoth(), "one run over the next is no reason to warn")
		for _, reads := range []float64{3, 4} {
			warnings := readBoth()
			require.Len(t, warnings, 1, "one for the run, not one per device")
			assert.Equal(t, []any{"WARN", "p1", reads}, []any{warnings[0]["level"], warnings[0]["policy"], warnings[0]["reads"]})
			waiting, err := time.ParseDuration(fmt.Sprint(warnings[0]["waiting"]))
			require.NoError(t, err)
			assert.InDelta(t, 10.5, waiting.Minutes(), 0.5)
			assert.NotContains(t, warnings[0], "host")
		}
		assert.Empty(t, cablesIn(lab.client.recorded()...))

		lab.r.readEnded()
		lab.pause()
		assert.Len(t, cablesIn(lab.client.recorded()...), 2, "the cables of the last reads")
		lab.client.mu.Lock()
		lab.client.batches = nil // the next round counts from this pause
		lab.client.mu.Unlock()
	}
}

// withCablePause sets how long the policy's reads must pause for, for one test.
func withCablePause(t *testing.T, d time.Duration) {
	t.Helper()
	old := cablePause
	cablePause = d
	t.Cleanup(func() { cablePause = old })
}

// A read still under way holds the cables back; once the last read ends and
// none starts for the pause, they go out on their own.
func TestAReadUnderWayHoldsTheCablesBack(t *testing.T) {
	withCablePause(t, 20*time.Millisecond)
	lab := newCableLab(t, cablePolicy("", threeTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB(), hostC: swC()})
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	lab.agents.set(hostC, &scriptedWalker{rowWalker: rowWalker{rows: swC()}, script: map[string]walkScript{
		"1.3.6.1.2.1.1": {before: func() { once.Do(func() { close(started) }); <-release }},
	}})

	done := make(chan struct{})
	go func() {
		defer close(done)
		lab.r.runWithMetadata(2, lab.r.scope.Targets[2], "")
	}()
	<-started
	lab.r.runWithMetadata(0, lab.r.scope.Targets[0], "")
	lab.r.runWithMetadata(1, lab.r.scope.Targets[1], "")
	time.Sleep(10 * cablePause)
	assert.Empty(t, cablesIn(lab.client.recorded()...), "sw-c's read is under way")

	close(release)
	<-done
	assert.Eventually(t, func() bool { return len(cablesIn(lab.client.recorded()...)) == 2 }, 5*time.Second, cablePause)
}

// The end of a pause whose timer fired before a read started, and ran only
// after that read ended, sends nothing: the reads pause again from that read's
// end.
func TestAPauseEndOvertakenByAReadSendsNothing(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})
	lab.r.runWithMetadata(0, lab.r.scope.Targets[0], "")
	overtaken := lab.r.cables.pause
	lab.r.runWithMetadata(1, lab.r.scope.Targets[1], "")

	lab.r.paused(overtaken)
	assert.Empty(t, cablesIn(lab.client.recorded()...))

	lab.r.paused(lab.r.cables.pause)
	assert.Len(t, cablesIn(lab.client.recorded()...), 2)
}

// matchingHold holds the first matching of sw-c's read once armed, in the
// store, until release.
type matchingHold struct {
	armed    atomic.Bool
	matching chan struct{} // closed once the armed matching holds
	release  chan struct{}
}

// newMatchingHoldLab reads three targets into a store whose matching of sw-c's
// read can be held: sw-c hears a port sw-b does not have, so matching it asks
// for that name's parent, which holds once armed.
func newMatchingHoldLab(t *testing.T) (*cableLab, *matchingHold) {
	t.Helper()
	lab := newCableLab(t, cablePolicy("", threeTargets), map[string]map[string]snmp.PDU{
		hostA: swA(),
		hostB: swB(),
		hostC: swC(heard("sw-b", chassisB, "Ethernet9.1")),
	})
	h := &matchingHold{matching: make(chan struct{}), release: make(chan struct{})}
	lab.r.neighborStore = neighbors.NewStore(func(string) string {
		if h.armed.CompareAndSwap(true, false) {
			close(h.matching)
			<-h.release
		}
		return ""
	}, neighbors.Options{})
	for i := range 3 {
		lab.read(i)
	}
	return lab, h
}

// held waits for the armed matching to hold.
func (h *matchingHold) held(t *testing.T) {
	t.Helper()
	select {
	case <-h.matching:
	case <-time.After(5 * time.Second):
		t.Fatal("no matching held")
	}
}

// A read that starts once a pause has found the policy's reads paused waits
// until the store is locked for their matching, even while the store is busy
// with something else: nothing the read stores is matched with them, or
// against them, while others of its round are still under way.
func TestAReadStartingBeforeThePauseHasTheStoreWaits(t *testing.T) {
	lab, h := newMatchingHoldLab(t)
	h.armed.Store(true)
	busy := make(chan struct{})
	go func() {
		defer close(busy)
		lab.r.neighborStore.Match(lab.key(2))
	}()
	h.held(t)

	paused := make(chan struct{})
	go func() {
		defer close(paused)
		lab.r.paused(lab.r.cables.pause)
	}()
	c := &lab.r.cables
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if !c.mu.TryLock() {
			break // the pause has the round's lock
		}
		c.mu.Unlock()
	}
	started := make(chan struct{})
	go func() {
		lab.r.readStarted()
		close(started)
	}()
	select {
	case <-started:
		t.Error("a read started before the pause had the store for the reads it found paused")
	case <-time.After(200 * time.Millisecond):
	}
	close(h.release)
	<-busy
	<-paused
	<-started
	lab.r.readEnded()
	assert.Len(t, cablesIn(lab.client.recorded()...), 2, "the paused reads' cables")
}

// A read can start while a pause matches the reads it found paused, however
// long the matching takes: the round's lock is let go once the store is
// locked for the matching, and what the read stores waits for the store.
func TestAReadStartsWhileThePauseMatches(t *testing.T) {
	lab, h := newMatchingHoldLab(t)
	h.armed.Store(true)
	paused := make(chan struct{})
	go func() {
		defer close(paused)
		lab.r.paused(lab.r.cables.pause)
	}()
	h.held(t)

	started := make(chan struct{})
	go func() {
		lab.r.readStarted()
		close(started)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Error("no read could start while the pause matched the reads it found paused")
	}
	close(h.release)
	<-paused
	<-started
	lab.r.readEnded()
	assert.Len(t, cablesIn(lab.client.recorded()...), 2, "the paused reads' cables")
}

// A read queued on the round's lock just behind a pause, while the lock
// starves, gets the lock whenever the pause lets it go: Go's mutex hands a
// starving lock to the waiter at the front of its queue. The pause holds the
// round's lock from its check until the store is locked, and the store stays
// busy here, so a read that starts before the store is released started
// before the pause checked, and the pause then matches nothing.
func TestAReadQueuedBehindThePauseWaitsForTheStore(t *testing.T) {
	for range 3 {
		lab, h := newMatchingHoldLab(t)
		c := &lab.r.cables
		pause := c.pause
		h.armed.Store(true)
		busy := make(chan struct{})
		go func() {
			defer close(busy)
			lab.r.neighborStore.Match(lab.key(2))
		}()
		h.held(t)

		c.mu.Lock()
		paused := make(chan struct{})
		go func() {
			defer close(paused)
			lab.r.paused(pause)
		}()
		time.Sleep(2 * time.Millisecond)
		started := make(chan struct{})
		go func() {
			lab.r.readStarted()
			close(started)
		}()
		time.Sleep(3 * time.Millisecond)
		// The pause wakes after waiting over 1 ms and finds the lock taken
		// back, so the lock starves with the pause at the front of its queue.
		c.mu.Unlock()
		if c.mu.TryLock() {
			time.Sleep(2 * time.Millisecond)
			c.mu.Unlock()
		}
		early := false
		select {
		case <-started:
			early = true
		case <-time.After(200 * time.Millisecond):
		}
		close(h.release)
		<-busy
		<-paused
		<-started
		lab.r.readEnded()
		sent := len(cablesIn(lab.client.recorded()...))
		require.Contains(t, []int{0, 2}, sent)
		require.False(t, early && sent > 0, "a read queued behind the pause started before the pause had the store, and the pause matched the reads")
	}
}

// A policy stopped before its reads pause sends none of their cables.
func TestStopBeforeThePauseSendsNoCable(t *testing.T) {
	withCablePause(t, 20*time.Millisecond)
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})
	lab.r.runWithMetadata(0, lab.r.scope.Targets[0], "")
	lab.r.runWithMetadata(1, lab.r.scope.Targets[1], "")
	require.NoError(t, lab.r.Stop())
	time.Sleep(10 * cablePause)
	assert.Empty(t, cablesIn(lab.client.recorded()...))
}

// A scan under way holds the cables back too: the crawls it starts may hear
// what the reads already stored do not.
func TestAScanUnderWayHoldsTheCablesBack(t *testing.T) {
	withCablePause(t, 20*time.Millisecond)
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	lab.agents.set(hostC, &scriptedWalker{rowWalker: rowWalker{rows: swC()}, script: map[string]walkScript{
		defaultSNMPProbeOID: {before: func() { once.Do(func() { close(started) }); <-release }},
	}})

	done := make(chan struct{})
	go func() {
		defer close(done)
		lab.r.runScanWithOriginal(0, []config.Target{{Host: hostC, Port: 161}}, hostC+"/32")
	}()
	<-started
	lab.r.runWithMetadata(0, lab.r.scope.Targets[0], "")
	lab.r.runWithMetadata(1, lab.r.scope.Targets[1], "")
	time.Sleep(10 * cablePause)
	assert.Empty(t, cablesIn(lab.client.recorded()...), "the scan is under way")

	close(release)
	<-done
	assert.Eventually(t, func() bool { return len(cablesIn(lab.client.recorded()...)) == 2 }, 5*time.Second, cablePause)
}

// A stop waits for a pause that is sending cables, as it waits for a job, and
// sends nothing after it.
func TestStopWaitsForAPauseSendingCables(t *testing.T) {
	withCablePause(t, 20*time.Millisecond)
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})
	sending, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	client := &answeringClient{answer: func(entities []diode.Entity) (*diodepb.IngestResponse, error) {
		if len(cablesIn(entities)) > 0 {
			once.Do(func() { close(sending) })
			<-release
		}
		return &diodepb.IngestResponse{}, nil
	}}
	lab.r.client = client
	lab.r.runWithMetadata(0, lab.r.scope.Targets[0], "")
	lab.r.runWithMetadata(1, lab.r.scope.Targets[1], "")
	<-sending

	stopped := make(chan struct{})
	go func() {
		_ = lab.r.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("the stop did not wait for the cables being sent")
	case <-time.After(10 * cablePause):
	}
	close(release)
	<-stopped
	assert.Len(t, cablesIn(client.recorded()...), 1, "sw-a's request; sw-b's is not sent once stopped")
}

// A read that a later failed read of the same entry took out of the store
// before the pause sends nothing and logs no cables line.
func TestAReadTakenOutBeforeThePauseLogsNoLine(t *testing.T) {
	lab := newCableLab(t, cablePolicy("", bothTargets), map[string]map[string]snmp.PDU{hostA: swA(), hostB: swB()})
	lab.readAlone(1)
	lab.logs.Reset()

	assert.Equal(t, RunStatusCompleted, lab.read(0).Status)
	lab.agents.set(hostA, failingWalker{})
	assert.Equal(t, RunStatusFailed, lab.read(0).Status)
	before := len(lab.client.recorded())
	lab.pause()

	assert.Empty(t, cablesIn(lab.client.recorded()[before:]...))
	assert.Empty(t, recordsWithMessage(t, lab.logs, cablesLine))
}

// cappingWalker answers as its rowWalker does and, as the SNMP client does,
// ends a table at the walk's row cap. It records the cap each table was first
// walked with: the neighbor walk asks for one table again at its end.
type cappingWalker struct {
	rowWalker
	mu   sync.Mutex
	caps map[string]int
}

func (w *cappingWalker) dial(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
	return w, nil
}

func (w *cappingWalker) Walk(ctx context.Context, oid string, identifierSize int) (map[string]snmp.PDU, error) {
	rows, err := w.rowWalker.Walk(ctx, oid, identifierSize)
	limit := snmp.MaxRows(ctx, oid)
	w.mu.Lock()
	if _, walked := w.caps[oid]; !walked {
		w.caps[oid] = limit
	}
	w.mu.Unlock()
	if err != nil || len(rows) <= limit {
		return rows, err
	}
	kept := map[string]snmp.PDU{}
	for _, k := range slices.Sorted(maps.Keys(rows))[:limit] {
		kept[k] = rows[k]
	}
	if limit < snmp.MaxRows(context.Background(), oid) {
		return kept, snmp.ErrWalkCapped
	}
	return kept, snmp.ErrWalkTruncated
}

// The neighbor walk stops one row past the limit, so a device that serves
// more rows than any device has costs no more than that to read; it is then
// read as a table over the limit.
func TestNeighborWalkStopsPastTheRowLimit(t *testing.T) {
	hears := make([]lldpHeard, neighbors.MaxRemoteRows+5)
	for i := range hears {
		hears[i] = heard(fmt.Sprintf("sw-%05d", i), chassisB, "Ethernet7")
	}
	w := &cappingWalker{rowWalker: rowWalker{rows: swA(ethernet1(hears...))}, caps: map[string]int{}}
	logs := &lockedBuffer{}
	r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, jsonLogger(logs))
	logs.Reset()

	entities, read, err := queryNeighbors(t, r)
	require.NoError(t, err)
	requireDevice(t, entities, "sw-a")
	require.NotNil(t, read)
	assert.False(t, read.lldpRead)
	for oid, limit := range w.caps {
		if strings.HasPrefix(oid, "."+strings.TrimPrefix(oidLLDPRemote, ".")) {
			assert.Equal(t, neighbors.MaxRemoteRows+1, limit, "%s", oid)
		}
	}
	assert.Empty(t, recordsWithMessage(t, logs, neighborWalkFailed))
	records := recordsWithMessage(t, logs, neighborTableOverLimit)
	require.Len(t, records, 1)
	assert.InDelta(t, neighbors.MaxRemoteRows+1, records[0]["rows"], 0)
	assert.InDelta(t, neighbors.MaxRemoteRows, records[0]["limit"], 0)
}

// The row limit is the remote table's: a device with more LLDP local ports
// than that and one neighbor is read whole, its local tables under the walk's
// own cap.
func TestManyLocalPortsAreReadWhole(t *testing.T) {
	ports := []lldpPort{ethernet1(heard("sw-b", chassisB, "Ethernet7"))}
	for i := 2; i <= neighbors.MaxRemoteRows+2; i++ {
		ports = append(ports, lldpPort{ifIndex: i, name: fmt.Sprintf("Ethernet%d", i)})
	}
	w := &cappingWalker{rowWalker: rowWalker{rows: swA(ports...)}, caps: map[string]int{}}
	logs := &lockedBuffer{}
	logger := jsonLogger(logs)
	r, _ := newPolicyRunner(t, neighborPolicy, w.dial, &recordingClient{}, logger)
	auth := &config.Authentication{ProtocolVersion: "SNMPv2c", Community: "public"}
	host := snmp.NewHost("192.0.2.1", 161, 0, time.Second, auth, logger, w.dial)
	logs.Reset()

	values, ok, err := r.walkNeighbors(r.ctx, logger, host, nil, mapping.ObjectIDValueMap{oidSysName: {Value: "sw-a"}}, "")
	require.NoError(t, err)
	assert.True(t, ok, "the neighbors are read")
	data := neighbors.ParseSNMP(func(yield func(string, string) bool) {
		for k, v := range values {
			if !yield(k, v.Value) {
				return
			}
		}
	})
	assert.Len(t, data.LocPorts, neighbors.MaxRemoteRows+2)
	assert.Len(t, data.Rem, 1)
	assert.Empty(t, recordsWithMessage(t, logs, neighborTableOverLimit))
	assert.Empty(t, recordsWithMessage(t, logs, neighborWalkFailed))
	for oid, limit := range w.caps {
		if !strings.HasPrefix(oid, oidLLDPRemote) {
			assert.Greater(t, limit, neighbors.MaxRemoteRows+2, "%s", oid)
		}
	}
}
