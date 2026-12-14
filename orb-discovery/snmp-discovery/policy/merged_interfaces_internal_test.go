package policy

import (
	"context"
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

// A crawl warns when two interfaces of the device are sent under one name.
func TestQueryTargetWarnsAboutMergedInterfaces(t *testing.T) {
	agent := func(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
		return &rowWalker{rows: map[string]snmp.PDU{
			".1.3.6.1.2.1.1.1.0":        {Type: gosnmp.OctetString, Value: "test device"},
			".1.3.6.1.2.1.1.5.0":        {Type: gosnmp.OctetString, Value: "sw1"},
			".1.3.6.1.2.1.2.2.1.2.1":    {Type: gosnmp.OctetString, Value: "eth0"},
			".1.3.6.1.2.1.2.2.1.3.1":    {Type: gosnmp.Integer, Value: 6},
			".1.3.6.1.2.1.31.1.1.1.1.1": {Type: gosnmp.OctetString, Value: "eth0"},
			".1.3.6.1.2.1.2.2.1.2.2":    {Type: gosnmp.OctetString, Value: "eth0"},
			".1.3.6.1.2.1.2.2.1.3.2":    {Type: gosnmp.Integer, Value: 6},
			".1.3.6.1.2.1.31.1.1.1.1.2": {Type: gosnmp.OctetString, Value: "eth0"},
		}}, nil
	}
	var logs lockedBuffer
	r, _ := newPolicyRunner(t, `
policies:
  p1:
    config:
      defaults:
        site: DC1
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: public
      targets:
        - host: 192.0.2.7
`, agent, &recordingClient{}, slogText(&logs))

	_, _, _, err := r.queryTarget(context.Background(), 0, config.Target{Host: "192.0.2.7", Port: 161})
	require.NoError(t, err)
	assert.Contains(t, logs.String(), "NetBox merges them into one")
	assert.Contains(t, logs.String(), "device=sw1")
	assert.Contains(t, logs.String(), "name=eth0")
}

// On a stack, interfaces that share a name on different members are kept
// apart in NetBox, so the crawl does not warn.
func TestQueryTargetDoesNotWarnAcrossStackMembers(t *testing.T) {
	agent := func(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
		return &rowWalker{rows: map[string]snmp.PDU{
			".1.3.6.1.2.1.1.1.0":     {Type: gosnmp.OctetString, Value: "test device"},
			".1.3.6.1.2.1.1.5.0":     {Type: gosnmp.OctetString, Value: "stack1"},
			".1.3.6.1.2.1.2.2.1.2.1": {Type: gosnmp.OctetString, Value: "Port 1"},
			".1.3.6.1.2.1.2.2.1.3.1": {Type: gosnmp.Integer, Value: 6},
			".1.3.6.1.2.1.2.2.1.2.2": {Type: gosnmp.OctetString, Value: "Port 1"},
			".1.3.6.1.2.1.2.2.1.3.2": {Type: gosnmp.Integer, Value: 6},
			// Two chassis, each holding one port.
			".1.3.6.1.2.1.47.1.1.1.1.4.1":      {Type: gosnmp.Integer, Value: 0},
			".1.3.6.1.2.1.47.1.1.1.1.5.1":      {Type: gosnmp.Integer, Value: 3},
			".1.3.6.1.2.1.47.1.1.1.1.6.1":      {Type: gosnmp.Integer, Value: 1},
			".1.3.6.1.2.1.47.1.1.1.1.11.1":     {Type: gosnmp.OctetString, Value: "SN0001"},
			".1.3.6.1.2.1.47.1.1.1.1.4.1000":   {Type: gosnmp.Integer, Value: 0},
			".1.3.6.1.2.1.47.1.1.1.1.5.1000":   {Type: gosnmp.Integer, Value: 3},
			".1.3.6.1.2.1.47.1.1.1.1.6.1000":   {Type: gosnmp.Integer, Value: 2},
			".1.3.6.1.2.1.47.1.1.1.1.11.1000":  {Type: gosnmp.OctetString, Value: "SN0002"},
			".1.3.6.1.2.1.47.1.1.1.1.4.11":     {Type: gosnmp.Integer, Value: 1},
			".1.3.6.1.2.1.47.1.1.1.1.5.11":     {Type: gosnmp.Integer, Value: 10},
			".1.3.6.1.2.1.47.1.1.1.1.4.1011":   {Type: gosnmp.Integer, Value: 1000},
			".1.3.6.1.2.1.47.1.1.1.1.5.1011":   {Type: gosnmp.Integer, Value: 10},
			".1.3.6.1.2.1.47.1.3.2.1.2.11.0":   {Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.2.1.2.2.1.1.1"},
			".1.3.6.1.2.1.47.1.3.2.1.2.1011.0": {Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.2.1.2.2.1.1.2"},
		}}, nil
	}
	var logs lockedBuffer
	r, _ := newPolicyRunner(t, `
policies:
  p1:
    config:
      defaults:
        site: DC1
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: public
      targets:
        - host: 192.0.2.7
`, agent, &recordingClient{}, slogText(&logs))

	entities, _, _, err := r.queryTarget(context.Background(), 0, config.Target{Host: "192.0.2.7", Port: 161})
	require.NoError(t, err)
	devices := map[string]bool{}
	for _, e := range entities {
		if i, ok := e.(*diode.Interface); ok && i.GetName() == "Port 1" {
			devices[i.GetDevice().GetName()] = true
		}
	}
	require.Len(t, devices, 2, "each member sends its own Port 1")
	assert.NotContains(t, logs.String(), "NetBox merges them into one")
}
