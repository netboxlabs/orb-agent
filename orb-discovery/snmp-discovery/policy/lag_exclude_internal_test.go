package policy

import (
	"log/slog"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/snmp"
)

// A crawl links a member to its LAG, unless the policy excludes the LAG.
func TestCrawlLinksMembersOnlyToLagsItSends(t *testing.T) {
	agent := func(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
		rows := map[string]snmp.PDU{
			".1.3.6.1.2.1.1.1.0": {Type: gosnmp.OctetString, Value: "test device"},
			".1.3.6.1.2.1.1.5.0": {Type: gosnmp.OctetString, Value: "sw1"},
		}
		for ifIndex, r := range map[string]struct {
			name           string
			ifType, ifAggr int
		}{
			"1":  {"port1.0.1", 6, 10},
			"2":  {"port1.0.2", 6, 11},
			"10": {"po1", 1, 0},
			"11": {"sa1", 1, 0},
		} {
			rows[".1.3.6.1.2.1.2.2.1.2."+ifIndex] = snmp.PDU{Type: gosnmp.OctetString, Value: r.name}
			rows[".1.3.6.1.2.1.2.2.1.3."+ifIndex] = snmp.PDU{Type: gosnmp.Integer, Value: r.ifType}
			if r.ifAggr != 0 {
				rows[".1.2.840.10006.300.43.1.2.1.1.13."+ifIndex] = snmp.PDU{Type: gosnmp.Integer, Value: r.ifAggr}
			}
		}
		return &rowWalker{rows: rows}, nil
	}
	client := &recordingClient{}
	r, _ := newPolicyRunner(t, `
policies:
  p1:
    config:
      defaults:
        site: DC1
        interface_exclude_patterns: ['^po\d+$']
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: public
      targets:
        - host: 192.0.2.7
`, agent, client, discardLogger())

	r.run(0, config.Target{Host: "192.0.2.7", Port: 161})

	sent := map[string]*diode.Interface{}
	for _, batch := range client.batches {
		for _, e := range batch {
			if iface, ok := e.(*diode.Interface); ok {
				sent[iface.GetName()] = iface
			}
		}
	}
	require.Contains(t, sent, "port1.0.1")
	require.Contains(t, sent, "port1.0.2")
	assert.NotContains(t, sent, "po1")
	assert.Nil(t, sent["port1.0.1"].Lag, "its LAG is excluded")
	require.NotNil(t, sent["port1.0.2"].Lag)
	assert.Equal(t, "sa1", sent["port1.0.2"].Lag.GetName())
}
