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

// vlanAgent answers like addressedAgent, and reports eth1 as an access port in
// VLAN 10, so the VLAN is sent as an entity and on the interface.
func vlanAgent(host string, port uint16, retries int, timeout time.Duration, auth *config.Authentication, logger *slog.Logger) (snmp.Walker, error) {
	w, err := addressedAgent(host, port, retries, timeout, auth, logger)
	if err != nil {
		return nil, err
	}
	rows := w.(*rowWalker).rows
	rows[".1.3.6.1.2.1.17.7.1.4.3.1.1.10"] = snmp.PDU{Type: gosnmp.OctetString, Value: "users"}
	rows[".1.3.6.1.2.1.2.2.1.2.2"] = snmp.PDU{Type: gosnmp.OctetString, Value: "eth1"}
	rows[".1.3.6.1.2.1.2.2.1.3.2"] = snmp.PDU{Type: gosnmp.Integer, Value: 6}
	rows[".1.3.6.1.2.1.17.1.4.1.2.1"] = snmp.PDU{Type: gosnmp.Integer, Value: 2}
	rows[".1.3.6.1.2.1.17.7.1.4.5.1.1.1"] = snmp.PDU{Type: gosnmp.Integer, Value: 10}
	rows[".1.3.6.1.2.1.17.7.1.4.3.1.5.10"] = snmp.PDU{Type: gosnmp.Integer, Value: 1}
	rows[".1.3.6.1.2.1.17.7.1.4.3.1.2.10"] = snmp.PDU{Type: gosnmp.OctetString, Value: "\x80"}
	rows[".1.3.6.1.2.1.17.7.1.4.3.1.4.10"] = snmp.PDU{Type: gosnmp.OctetString, Value: "\x80"}
	rows[".1.3.6.1.2.1.2.2.1.7.2"] = snmp.PDU{Type: gosnmp.Integer, Value: 1}
	return w, nil
}

func runSingleTarget(t *testing.T, policyYAML string) []diode.Entity {
	t.Helper()
	return runSingleTargetOn(t, policyYAML, addressedAgent)
}

func runSingleTargetOn(t *testing.T, policyYAML string, agent func(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error)) []diode.Entity {
	t.Helper()
	client := &recordingClient{}
	r, _ := newPolicyRunner(t, policyYAML, agent, client, discardLogger())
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

func vlanGroupPolicy(defaults, target string) string {
	return `
policies:
  p1:
    config:
      timeout: 10
      defaults:
` + defaults + `
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: public
      targets:
        - host: 192.0.2.7
` + target + "\n"
}

// vlanGroups returns every VLAN group the payload carries, checking that the
// VLAN reaches the interface.
func vlanGroups(t *testing.T, batch []diode.Entity) []*diode.VLANGroup {
	t.Helper()
	onInterface := false
	for _, iface := range reachable[diode.Interface](batch) {
		if iface.UntaggedVlan != nil {
			onInterface = true
		}
	}
	require.True(t, onInterface, "the PVID puts the VLAN on the interface")
	groups := reachable[diode.VLANGroup](batch)
	require.NotEmpty(t, groups, "the VLAN is sent in the policy's group")
	return groups
}

// A VLAN group the policy names without a site is scoped to the placeholder
// site, and a group scoped to a location places it in that site. With
// netbox_id the device keeps its own site, so the group goes without that
// scope: within it the plugin would match the VLANs to the ones targets
// without netbox_id send there. A location sent without its site is looked up
// by its name in any site and cannot be created.
func TestNetboxIDVLANGroupGoesWithoutAPlaceholderScope(t *testing.T) {
	const netboxID = "          netbox_id: 42"
	for name, group := range map[string]string{
		"no scope":       "        vlan:\n          group: G1",
		"scope_location": "        vlan:\n          group:\n            name: G1\n            scope_location: Row 1",
	} {
		t.Run(name, func(t *testing.T) {
			for _, g := range vlanGroups(t, runSingleTargetOn(t, vlanGroupPolicy(group, netboxID), vlanAgent)) {
				assert.Nil(t, g.Scope, "no scope in the placeholder site")
			}

			for _, g := range vlanGroups(t, runSingleTargetOn(t, vlanGroupPolicy(group, ""), vlanAgent)) {
				require.NotNil(t, g.Scope, "without netbox_id the group stays in the device's site")
				assert.Contains(t, []string{"*diode.Site", "*diode.Location"}, reflect.TypeOf(g.Scope).String())
			}

			for _, g := range vlanGroups(t, runSingleTargetOn(t, vlanGroupPolicy(group+"\n        site: DC1", netboxID), vlanAgent)) {
				require.NotNil(t, g.Scope, "a configured site still scopes the group")
			}
		})
	}
}

// A scope that never rests on the placeholder is sent as configured.
func TestNetboxIDVLANGroupKeepsARealScope(t *testing.T) {
	group := "        vlan:\n          group:\n            name: G1\n            scope_region: Europe"
	for _, g := range vlanGroups(t, runSingleTargetOn(t, vlanGroupPolicy(group, "          netbox_id: 42"), vlanAgent)) {
		region, ok := g.Scope.(*diode.Region)
		require.True(t, ok)
		assert.Equal(t, "Europe", *region.Name)
	}
}

// prefixPolicy is a policy whose prefixes take defaults.site and
// defaults.location as their scope.
func prefixPolicy(defaults, target string) string {
	return `
policies:
  p1:
    config:
      timeout: 10
      options:
        propagate_defaults_to_prefix_scope: true
      defaults:
        tags: [lab]
` + defaults + `
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: public
      targets:
        - host: 192.0.2.7
` + target + "\n"
}

// prefixes returns every prefix the payload carries.
func prefixes(t *testing.T, batch []diode.Entity) []*diode.Prefix {
	t.Helper()
	out := reachable[diode.Prefix](batch)
	require.NotEmpty(t, out, "a prefix is derived from the interface address")
	return out
}

// The plugin matches a prefix on its network and VRF alone, so the scope it is
// sent with moves a prefix NetBox already has. With the cascade on, a policy
// that sets no site scopes its prefixes to the placeholder site, or to a
// location in it. With netbox_id the device keeps its own site, so its
// prefixes go without that scope and keep theirs.
func TestNetboxIDPrefixGoesWithoutAPlaceholderScope(t *testing.T) {
	const netboxID = "          netbox_id: 42"
	for name, defaults := range map[string]string{
		"site":     "",
		"location": "        location: Row 1",
	} {
		t.Run(name, func(t *testing.T) {
			batch := runSingleTarget(t, prefixPolicy(defaults, netboxID))
			for _, p := range prefixes(t, batch) {
				assert.Nil(t, p.Scope, "no scope in the placeholder site")
			}
			for _, site := range reachable[diode.Site](batch) {
				assert.NotEqual(t, config.UndefinedPlaceholder, *site.Name, "nothing in the payload rests on the placeholder site")
			}

			// scopeSite returns the site the prefix is scoped to, directly or
			// through the location the cascade gives it.
			scopeSite := func(p *diode.Prefix) string {
				if defaults == "" {
					site, ok := p.Scope.(*diode.Site)
					require.True(t, ok, "the cascade scopes the prefix to the site")
					return *site.Name
				}
				loc, ok := p.Scope.(*diode.Location)
				require.True(t, ok, "the cascade scopes the prefix to the location")
				assert.Equal(t, "Row 1", *loc.Name)
				require.NotNil(t, loc.Site, "the location carries its site")
				return *loc.Site.Name
			}
			for _, p := range prefixes(t, runSingleTarget(t, prefixPolicy(defaults, ""))) {
				assert.Equal(t, config.UndefinedPlaceholder, scopeSite(p), "without netbox_id the prefix stays in the device's site")
			}
			for _, p := range prefixes(t, runSingleTarget(t, prefixPolicy(defaults+"\n        site: DC1", netboxID))) {
				assert.Equal(t, "DC1", scopeSite(p), "a configured site still scopes the prefix")
			}
		})
	}
}

// A scope that never rests on the placeholder is sent as configured: a
// location named without a site is looked up by its name.
func TestNetboxIDPrefixKeepsARealScope(t *testing.T) {
	defaults := "        prefix:\n          scope_location: Row 1"
	for _, p := range prefixes(t, runSingleTarget(t, prefixPolicy(defaults, "          netbox_id: 42"))) {
		loc, ok := p.Scope.(*diode.Location)
		require.True(t, ok)
		assert.Equal(t, "Row 1", *loc.Name)
		assert.Nil(t, loc.Site)
	}
}
