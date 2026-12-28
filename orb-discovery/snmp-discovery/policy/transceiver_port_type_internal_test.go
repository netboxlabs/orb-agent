package policy

import (
	"log/slog"
	"maps"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/snmp"
)

// transceiverSwitchRows is a fixed-port switch with two SFP+ ports, one
// holding an optic, an SFP port holding one, a subinterface of the populated
// SFP+ port, an optic-less copper port, a QSFP optic split into lanes, and a
// module with a port of its own and a transceiver container holding an optic
// with a part number of no known family.
func transceiverSwitchRows() map[string]snmp.PDU {
	str := func(v string) snmp.PDU { return snmp.PDU{Type: gosnmp.OctetString, Value: v} }
	num := func(v int) snmp.PDU { return snmp.PDU{Type: gosnmp.Integer, Value: v} }
	gauge := func(v uint) snmp.PDU { return snmp.PDU{Type: gosnmp.Gauge32, Value: v} }
	oid := func(v string) snmp.PDU { return snmp.PDU{Type: gosnmp.ObjectIdentifier, Value: v} }

	rows := map[string]snmp.PDU{
		".1.3.6.1.2.1.1.1.0": str("test device"),
		".1.3.6.1.2.1.1.5.0": str("sw1"),
	}
	ports := []struct {
		ifIndex  string
		name     string
		ifType   int
		highMbps uint
	}{
		{"1", "TenGigabitEthernet1/49", 6, 10000},
		{"2", "TenGigabitEthernet1/50", 6, 10000},
		{"3", "GigabitEthernet1/1", 6, 1000},
		{"4", "GigabitEthernet1/2", 6, 100},
		{"5", "TenGigabitEthernet1/49.10", 135, 10000},
		{"6", "Ethernet49/1", 6, 10000},
		{"7", "Ethernet49/2", 6, 10000},
		{"8", "GigabitEthernet1/3", 6, 1000},
		{"9", "GigabitEthernet1/4", 6, 1000},
	}
	for _, p := range ports {
		rows[".1.3.6.1.2.1.2.2.1.2."+p.ifIndex] = str(p.name)
		rows[".1.3.6.1.2.1.2.2.1.3."+p.ifIndex] = num(p.ifType)
		rows[".1.3.6.1.2.1.31.1.1.1.1."+p.ifIndex] = str(p.name)
		rows[".1.3.6.1.2.1.31.1.1.1.15."+p.ifIndex] = gauge(p.highMbps)
	}
	entity := func(idx, containedIn string, class int, name, serial, model, descr string) {
		rows[".1.3.6.1.2.1.47.1.1.1.1.2."+idx] = str(descr)
		rows[".1.3.6.1.2.1.47.1.1.1.1.4."+idx] = num(atoiOrZero(containedIn))
		rows[".1.3.6.1.2.1.47.1.1.1.1.5."+idx] = num(class)
		rows[".1.3.6.1.2.1.47.1.1.1.1.6."+idx] = num(1)
		rows[".1.3.6.1.2.1.47.1.1.1.1.7."+idx] = str(name)
		rows[".1.3.6.1.2.1.47.1.1.1.1.11."+idx] = str(serial)
		rows[".1.3.6.1.2.1.47.1.1.1.1.13."+idx] = str(model)
	}
	entity("1001", "0", 3, "Switch 1", "SN0001", "PN-SW-52", "PN-SW-52")
	entity("1011", "1001", 5, "Te1/49 Container", "", "", "Te1/49 Container")
	entity("1012", "1011", 9, "TenGigabitEthernet1/49", "OPT0001", "SFP-10G-LR", "SFP-10GBase-LR")
	entity("1021", "1001", 5, "Gi1/1 Container", "", "", "Gi1/1 Container")
	entity("1022", "1021", 9, "GigabitEthernet1/1", "OPT0002", "GLC-SX-MMD", "1000BaseSX SFP")
	// A QSFP optic split into lanes, each its own interface.
	entity("1031", "1001", 5, "Ethernet49 Container", "", "", "Ethernet49 Container")
	entity("1032", "1031", 9, "Ethernet49", "OPT0003", "QSFP-40G-SR4", "40GBASE-SR4 QSFP")
	entity("1033", "1032", 10, "Ethernet49/1", "", "", "Ethernet49/1")
	entity("1034", "1032", 10, "Ethernet49/2", "", "", "Ethernet49/2")
	rows[".1.3.6.1.2.1.47.1.3.2.1.2.1033.0"] = oid(".1.3.6.1.2.1.2.2.1.1.6")
	rows[".1.3.6.1.2.1.47.1.3.2.1.2.1034.0"] = oid(".1.3.6.1.2.1.2.2.1.1.7")
	rows[".1.3.6.1.2.1.47.1.3.2.1.2.1012.0"] = oid(".1.3.6.1.2.1.2.2.1.1.1")
	rows[".1.3.6.1.2.1.47.1.3.2.1.2.1022.0"] = oid(".1.3.6.1.2.1.2.2.1.1.3")
	entity("1041", "1001", 9, "subslot 0/1", "SN0004", "SYN-MOD-4", "Synthetic 4-port module")
	entity("1042", "1041", 5, "subslot 0/1 transceiver container 3", "", "", "Transceiver container")
	entity("1043", "1042", 9, "subslot 0/1 transceiver 3", "OPT0004", "SYN-LX-1G", "1000BASE-LX SFP")
	entity("1044", "1043", 10, "GigabitEthernet1/3", "", "", "Port")
	rows[".1.3.6.1.2.1.47.1.3.2.1.2.1044.0"] = oid(".1.3.6.1.2.1.2.2.1.1.8")
	entity("1045", "1041", 10, "GigabitEthernet1/4", "", "", "Port")
	rows[".1.3.6.1.2.1.47.1.3.2.1.2.1045.0"] = oid(".1.3.6.1.2.1.2.2.1.1.9")
	return rows
}

func atoiOrZero(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

// crawlTransceiverSwitch runs one crawl of the switch with the given options
// block and returns the interfaces sent, by name.
func crawlTransceiverSwitch(t *testing.T, options string) map[string]*diode.Interface {
	t.Helper()
	agent := func(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
		return &rowWalker{rows: maps.Clone(transceiverSwitchRows())}, nil
	}
	client := &recordingClient{}
	r, _ := newPolicyRunner(t, `
policies:
  p1:
    config:
      defaults:
        site: DC1
`+options+`
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: public
      targets:
        - host: 192.0.2.7
`, agent, client, discardLogger())

	r.run(0, config.Target{Host: "192.0.2.7", Port: 161})

	client.mu.Lock()
	defer client.mu.Unlock()
	require.NotEmpty(t, client.batches, "the crawl ingested nothing")
	out := map[string]*diode.Interface{}
	for _, batch := range client.batches {
		for _, e := range batch {
			if i, ok := e.(*diode.Interface); ok {
				out[i.GetName()] = i
			}
		}
	}
	return out
}

// With modules discovered in full, a port holding a transceiver is typed as
// the cage of its rate, and the subinterface's parent reference agrees.
func TestCrawlTypesTransceiverPortsAsCages(t *testing.T) {
	ifaces := crawlTransceiverSwitch(t, `
      options:
        discover_modules: full`)

	require.Contains(t, ifaces, "TenGigabitEthernet1/49")
	assert.Equal(t, "10gbase-x-sfpp", ifaces["TenGigabitEthernet1/49"].GetType())
	assert.Equal(t, "SFP-10G-LR", ifaces["TenGigabitEthernet1/49"].GetModule().GetModuleType().GetModel())
	assert.Equal(t, "10gbase-t", ifaces["TenGigabitEthernet1/50"].GetType(), "no optic in it")
	assert.Equal(t, "1000base-x-sfp", ifaces["GigabitEthernet1/1"].GetType())
	assert.Equal(t, "1000base-t", ifaces["GigabitEthernet1/2"].GetType(), "no optic in it")
	for _, lane := range []string{"Ethernet49/1", "Ethernet49/2"} {
		require.Contains(t, ifaces, lane)
		assert.Equal(t, "QSFP-40G-SR4", ifaces[lane].GetModule().GetModuleType().GetModel(), lane)
		assert.Equal(t, "10gbase-t", ifaces[lane].GetType(), "%s: a lane of a QSFP optic is no SFP+ cage", lane)
	}

	require.Contains(t, ifaces, "TenGigabitEthernet1/49.10")
	unit := ifaces["TenGigabitEthernet1/49.10"]
	assert.Equal(t, "virtual", unit.GetType())
	require.NotNil(t, unit.GetParent())
	assert.Equal(t, "10gbase-x-sfpp", unit.GetParent().GetType(), "the parent reference carries the same type")
}

// A port holding an optic whose part number names no known family is typed
// as the SFP cage of its rate.
func TestCrawlTypesPortHoldingUnrecognizedOpticAsCage(t *testing.T) {
	ifaces := crawlTransceiverSwitch(t, `
      options:
        discover_modules: full`)

	require.Contains(t, ifaces, "GigabitEthernet1/3")
	assert.Equal(t, "SYN-LX-1G", ifaces["GigabitEthernet1/3"].GetModule().GetModuleType().GetModel())
	assert.Equal(t, "1000base-x-sfp", ifaces["GigabitEthernet1/3"].GetType())

	require.Contains(t, ifaces, "GigabitEthernet1/4")
	assert.Equal(t, "SYN-MOD-4", ifaces["GigabitEthernet1/4"].GetModule().GetModuleType().GetModel())
	assert.Equal(t, "1000base-t", ifaces["GigabitEthernet1/4"].GetType(), "a port of the module holding the cage")
}

// Without transceivers in the payload, the types are what they were.
func TestCrawlLeavesPortTypesWithoutTransceiverModules(t *testing.T) {
	for name, options := range map[string]string{
		"off": "",
		"linecards": `
      options:
        discover_modules: linecards`,
	} {
		t.Run(name, func(t *testing.T) {
			ifaces := crawlTransceiverSwitch(t, options)
			assert.Equal(t, "10gbase-t", ifaces["TenGigabitEthernet1/49"].GetType())
			assert.Equal(t, "1000base-t", ifaces["GigabitEthernet1/1"].GetType())
			assert.Equal(t, "1000base-t", ifaces["GigabitEthernet1/3"].GetType())
		})
	}
}

// The user's patterns still decide the ports they match, a copper type
// included.
func TestCrawlKeepsPatternTypedTransceiverPorts(t *testing.T) {
	ifaces := crawlTransceiverSwitch(t, `
        interface_patterns:
          - match: "^TenGigabitEthernet1/49$"
            type: "10gbase-lr"
          - match: "^GigabitEthernet1/1$"
            type: "1000base-t"
      options:
        discover_modules: full`)

	assert.Equal(t, "10gbase-lr", ifaces["TenGigabitEthernet1/49"].GetType())
	assert.Equal(t, "1000base-t", ifaces["GigabitEthernet1/1"].GetType())
}
