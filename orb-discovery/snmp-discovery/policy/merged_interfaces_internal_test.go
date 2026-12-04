package policy

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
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

	_, _, err := r.queryTarget(context.Background(), 0, config.Target{Host: "192.0.2.7", Port: 161})
	require.NoError(t, err)
	assert.Contains(t, logs.String(), "NetBox merges them into one")
	assert.Contains(t, logs.String(), "device=sw1")
	assert.Contains(t, logs.String(), "name=eth0")
}
