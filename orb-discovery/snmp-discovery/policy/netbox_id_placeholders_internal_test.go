package policy

import (
	"log/slog"
	"reflect"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/snmp"
)

// batchFor returns the first batch ingested for the agent at host, waiting
// for the crawl to finish.
func batchFor(t *testing.T, client *recordingClient, host string) []diode.Entity {
	t.Helper()
	require.Eventually(t, func() bool { return len(client.devicesOf(host)) > 0 },
		10*time.Second, 10*time.Millisecond, "the target must be ingested")
	client.mu.Lock()
	defer client.mu.Unlock()
	for _, batch := range client.batches {
		for _, entity := range batch {
			if d, ok := entity.(*diode.Device); ok {
				if desc := d.GetDescription(); desc != nil && *desc == agentName(host)+" test device" {
					return batch
				}
			}
		}
	}
	return nil
}

func siteAndRole(d *diode.Device) (site, role string) {
	if d.Site != nil && d.Site.Name != nil {
		site = *d.Site.Name
	}
	if d.Role != nil && d.Role.Name != nil {
		role = *d.Role.Name
	}
	return site, role
}

// addressedAgent answers like fakeAgents, with the target's own address on
// its interface, so the device gets a primary IP and nested address refs.
func addressedAgent(host string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
	rows := agentRows(host)
	rows[".1.3.6.1.2.1.4.20.1.1."+host] = snmp.PDU{Type: gosnmp.IPAddress, Value: host}
	rows[".1.3.6.1.2.1.4.20.1.2."+host] = snmp.PDU{Type: gosnmp.Integer, Value: 1}
	rows[".1.3.6.1.2.1.4.20.1.3."+host] = snmp.PDU{Type: gosnmp.IPAddress, Value: "255.255.255.0"}
	return &rowWalker{rows: rows}, nil
}

// reachable returns every *T the payload carries, however deeply nested.
func reachable[T any](entities []diode.Entity) []*T {
	var out []*T
	seen := map[uintptr]bool{}
	want := reflect.TypeOf((*T)(nil))
	var walk func(v reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Interface:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Pointer:
			if v.IsNil() || seen[v.Pointer()] {
				return
			}
			seen[v.Pointer()] = true
			if v.Type() == want {
				out = append(out, v.Interface().(*T))
			}
			walk(v.Elem())
		case reflect.Struct:
			for i := range v.NumField() {
				if v.Type().Field(i).IsExported() {
					walk(v.Field(i))
				}
			}
		case reflect.Slice:
			for i := range v.Len() {
				walk(v.Index(i))
			}
		}
	}
	for _, e := range entities {
		walk(reflect.ValueOf(e))
	}
	return out
}

func runSingleTarget(t *testing.T, policyYAML string) []diode.Entity {
	t.Helper()
	client := &recordingClient{}
	r, _ := newPolicyRunner(t, policyYAML, addressedAgent, client, discardLogger())
	r.Start()
	batch := batchFor(t, client, "192.0.2.7")
	require.NoError(t, r.Stop())
	return batch
}

// A target with netbox_id updates the device with that primary key, so a site
// and role the policy never set are not sent: the device keeps its own rather
// than moving to the placeholders.
func TestNetboxIDTargetKeepsTheDeviceSiteAndRole(t *testing.T) {
	batch := runSingleTarget(t, `
policies:
  p1:
    config:
      timeout: 10
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: public
      targets:
        - host: 192.0.2.7
          netbox_id: 42
`)
	devices := reachable[diode.Device](batch)
	require.GreaterOrEqual(t, len(devices), 3, "the device and the stubs pruning builds for its primary IP and address")
	var dev *diode.Device
	for _, e := range batch {
		if d, ok := e.(*diode.Device); ok {
			dev = d
			break
		}
	}
	require.NotNil(t, dev)
	require.NotNil(t, dev.PrimaryIp4, "the target's own address is the primary IP")
	for _, site := range reachable[diode.Site](batch) {
		assert.NotEqual(t, config.UndefinedPlaceholder, *site.Name, "nothing in the payload rests on the placeholder site")
	}
	for _, d := range devices {
		_, bound := d.Metadata["source_match"]
		assert.True(t, bound, "every ref to the device carries its netbox_id")
		assert.Nil(t, d.Site, "no placeholder site")
		assert.Nil(t, d.Role, "no placeholder role")
	}
}

// A site and role the policy sets are sent with netbox_id as before.
func TestNetboxIDTargetSendsAConfiguredSiteAndRole(t *testing.T) {
	batch := runSingleTarget(t, `
policies:
  p1:
    config:
      timeout: 10
      defaults:
        site: DC1
        role: Core Switch
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: public
      targets:
        - host: 192.0.2.7
          netbox_id: 42
`)
	devices := reachable[diode.Device](batch)
	require.GreaterOrEqual(t, len(devices), 3)
	for _, d := range devices {
		site, role := siteAndRole(d)
		assert.Equal(t, "DC1", site)
		assert.Equal(t, "Core Switch", role)
	}
}

// Without netbox_id the device may be new, and NetBox needs a site and a role
// to create it, so the placeholders are still sent.
func TestTargetWithoutNetboxIDSendsThePlaceholders(t *testing.T) {
	batch := runSingleTarget(t, `
policies:
  p1:
    config:
      timeout: 10
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: public
      targets:
        - host: 192.0.2.7
`)
	devices := reachable[diode.Device](batch)
	require.GreaterOrEqual(t, len(devices), 3)
	for _, d := range devices {
		site, role := siteAndRole(d)
		assert.Equal(t, "undefined", site)
		assert.Equal(t, "undefined", role)
	}
}
