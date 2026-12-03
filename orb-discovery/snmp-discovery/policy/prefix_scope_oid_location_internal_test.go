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

// locatedAgent answers like fakeAgents, with an address on its interface and,
// when sysLocation is not empty, that location in its system group.
func locatedAgent(sysLocation string) snmp.ClientFactory {
	return func(host string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
		rows := agentRows(host)
		rows[".1.3.6.1.2.1.4.20.1.1."+host] = snmp.PDU{Type: gosnmp.IPAddress, Value: host}
		rows[".1.3.6.1.2.1.4.20.1.2."+host] = snmp.PDU{Type: gosnmp.Integer, Value: 1}
		rows[".1.3.6.1.2.1.4.20.1.3."+host] = snmp.PDU{Type: gosnmp.IPAddress, Value: "255.255.255.0"}
		if sysLocation != "" {
			rows[".1.3.6.1.2.1.1.6.0"] = snmp.PDU{Type: gosnmp.OctetString, Value: sysLocation}
		}
		return &rowWalker{rows: rows}, nil
	}
}

// crawlOnce runs the policy against one target and returns its device and the
// prefixes it sent.
func crawlOnce(t *testing.T, agent snmp.ClientFactory) (*diode.Device, []*diode.Prefix) {
	t.Helper()
	client := &recordingClient{}
	r, _ := newPolicyRunner(t, `
policies:
  p1:
    config:
      timeout: 10
      options:
        propagate_defaults_to_prefix_scope: true
      defaults:
        site: DC1
        location: ".1.3.6.1.2.1.1.6.0"
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: public
      targets:
        - host: 192.0.2.7
`, agent, client, discardLogger())
	r.Start()
	require.Eventually(t, func() bool { return len(client.devicesOf("192.0.2.7")) > 0 },
		10*time.Second, 10*time.Millisecond, "the target must be ingested")
	require.NoError(t, r.Stop())

	client.mu.Lock()
	defer client.mu.Unlock()
	var device *diode.Device
	var prefixes []*diode.Prefix
	for _, batch := range client.batches {
		for _, e := range batch {
			switch v := e.(type) {
			case *diode.Device:
				if device == nil {
					device = v
				}
			case *diode.Prefix:
				prefixes = append(prefixes, v)
			}
		}
	}
	require.NotNil(t, device)
	require.NotEmpty(t, prefixes, "a prefix is derived from the interface address")
	return device, prefixes
}

// A location read from an OID is the device's own, while a prefix can be shared
// by devices in different locations, so the cascade scopes the prefixes to the
// site: never to a location named after the OID, nor to one device's room.
func TestPrefixScopeCascadeLeavesOutALocationReadFromAnOID(t *testing.T) {
	for name, sysLocation := range map[string]string{"walked": "Room 101", "not walked": ""} {
		t.Run(name, func(t *testing.T) {
			device, prefixes := crawlOnce(t, locatedAgent(sysLocation))
			if sysLocation != "" {
				require.NotNil(t, device.Location)
				assert.Equal(t, sysLocation, *device.Location.Name, "the device still gets its location")
			} else {
				assert.Nil(t, device.Location)
			}
			for _, p := range prefixes {
				site, ok := p.Scope.(*diode.Site)
				require.True(t, ok, "the site scopes the prefix")
				assert.Equal(t, "DC1", *site.Name)
			}
		})
	}
}
