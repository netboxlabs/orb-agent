package policy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/neighbors"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/snmp"
)

const (
	oidLLDPLocal  = ".1.0.8802.1.1.2.1.3."
	oidLLDPRemote = ".1.0.8802.1.1.2.1.4.1.1."
	oidLLDP       = ".1.0.8802"

	neighborWalkFailed = "neighbor walk failed; the device is sent without cables"
	neighborReadFailed = "neighbor data could not be read; the device is sent without cables"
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
	// a walk can end short at, as the SNMP client does, and alone otherwise.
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
	case s.err == nil, errors.Is(s.err, snmp.ErrWalkTruncated), errors.Is(s.err, snmp.ErrWalkRepeated):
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

// A neighbor table cut short is no read: the rows that came are not used.
func TestQueryTargetNeighborTruncationIsNotRead(t *testing.T) {
	w := &scriptedWalker{rowWalker: rowWalker{rows: swA()}, script: map[string]walkScript{
		oidLLDPRemote + "9": {err: snmp.ErrWalkTruncated},
	}}
	r, _ := newNeighborRunner(t, neighborPolicy, w)

	entities, read, err := queryNeighbors(t, r)
	require.NoError(t, err)
	requireDevice(t, entities, "sw-a")
	require.NotNil(t, read)
	assert.False(t, read.lldpRead)
	assert.Empty(t, read.data.Rem)
	assert.Nil(t, read.data.LocChassis)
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
	assert.Len(t, recordsWithMessage(t, logs, neighborWalkFailed), 1)
}

// A policy stopped during the neighbor walk ends the crawl as stopped, not
// as a failed neighbor walk.
func TestQueryTargetStoppedDuringNeighborWalk(t *testing.T) {
	var r *Runner
	w := &scriptedWalker{rowWalker: rowWalker{rows: swA()}, script: map[string]walkScript{
		oidLLDP: {
			before: func() { r.cancel(errPolicyStopped) },
			err:    errors.New("request timeout (after 0 retries)"),
		},
	}}
	r, logs := newNeighborRunner(t, neighborPolicy, w)

	entities, read, err := queryNeighbors(t, r)
	require.ErrorIs(t, err, errPolicyStopped)
	assert.Nil(t, entities)
	assert.Nil(t, read)
	assert.Empty(t, recordsWithMessage(t, logs, neighborWalkFailed))
}

// A device that answers the LLDP walk with nothing has not been read.
func TestQueryTargetEmptyLLDPIsNotRead(t *testing.T) {
	w := &scriptedWalker{rowWalker: rowWalker{rows: lldpAgent("sw-a", "", lldpPort{ifIndex: 1, name: "Ethernet1"})}}
	r, _ := newNeighborRunner(t, neighborPolicy, w)

	entities, read, err := queryNeighbors(t, r)
	require.NoError(t, err)
	requireDevice(t, entities, "sw-a")
	require.NotNil(t, read)
	assert.False(t, read.lldpRead)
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
	read := r.readNeighbors(jsonLogger(logs), nil, nil, false, "", []diode.Entity{(*diode.IPAddress)(nil)}, nil)
	assert.Nil(t, read)
	records := recordsWithMessage(t, logs, neighborReadFailed)
	require.Len(t, records, 1)
	assert.Equal(t, "WARN", records[0]["level"])
	assert.Contains(t, records[0]["stack"], "goroutine")
	assert.Len(t, logRecords(t, logs.String()), 1)
}
