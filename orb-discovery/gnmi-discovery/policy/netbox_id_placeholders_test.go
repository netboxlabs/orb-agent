package policy

import (
	"context"
	"log/slog"
	"reflect"
	"testing"
	"time"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/gnmi"
	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/mapping"
)

// placeholderRunner polls one GET target with the given defaults, filled in
// as the manager fills them, and returns the first payload it ingests.
func placeholderRunner(t *testing.T, defaults config.Defaults, netboxID *int) []diode.Entity {
	t.Helper()
	if defaults.Site == "" {
		defaults.Site = config.UndefinedPlaceholder
	}
	if defaults.Role == "" {
		defaults.Role = config.UndefinedPlaceholder
	}
	store, err := mapping.LoadProfiles("")
	require.NoError(t, err)
	fake := &gnmi.FakeSession{GetResult: gnmi.Notification{Updates: []gnmi.Update{
		{Path: "/system/state/hostname", Value: "sw1"},
		{Path: "/interfaces/interface[name=Ethernet1]/state/type", Value: "iana-if-type:ethernetCsmacd"},
		{Path: "/interfaces/interface[name=Ethernet1]/subinterfaces/subinterface[index=0]/ipv4/addresses/address[ip=192.0.2.20]/state/prefix-length", Value: float64(24)},
		{Path: "/interfaces/interface[name=Ethernet2]/state/type", Value: "iana-if-type:ethernetCsmacd"},
		{Path: "/interfaces/interface[name=Ethernet2]/ethernet/switched-vlan/state/interface-mode", Value: "ACCESS"},
		{Path: "/interfaces/interface[name=Ethernet2]/ethernet/switched-vlan/state/access-vlan", Value: float64(10)},
		{Path: "/network-instances/network-instance[name=default]/vlans/vlan[vlan-id=10]/state/name", Value: "users"},
	}}}
	client := &recordingClient{}
	pol := config.Policy{
		Config: config.PolicyConfig{Mode: config.ModeGet, GetIntervalMs: 20, DebounceMs: 10, Defaults: defaults},
		Scope:  config.Scope{Targets: []config.Target{{Host: guardHost, NetboxID: netboxID}}},
	}
	r, err := NewRunner(context.Background(), slog.New(slog.DiscardHandler), "p1", pol, client, &gnmi.FakeDialer{Session: fake}, store)
	require.NoError(t, err)
	r.Start()
	t.Cleanup(func() { require.NoError(t, r.Stop()) })
	require.Eventually(t, func() bool { return client.count() >= 1 }, 2*time.Second, 10*time.Millisecond)
	return client.lastIngested()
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

// vlanSites returns the site each VLAN the payload carries is sent with.
func vlanSites(t *testing.T, entities []diode.Entity) []string {
	t.Helper()
	vlans := reachable[diode.VLAN](entities)
	require.NotEmpty(t, vlans, "the access VLAN is sent")
	sites := make([]string, 0, len(vlans))
	for _, v := range vlans {
		site := ""
		if v.Site != nil && v.Site.Name != nil {
			site = *v.Site.Name
		}
		sites = append(sites, site)
	}
	return sites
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

// A target with netbox_id updates the device with that primary key, so a site
// and role the policy never set are not sent: the device keeps its own rather
// than moving to the placeholders. Its location goes without the placeholder
// site too, so it is looked up by its name.
func TestNetboxIDTargetKeepsTheDeviceSiteAndRole(t *testing.T) {
	id := 7
	ents := placeholderRunner(t, config.Defaults{Location: "Row 1", Rack: "R12"}, &id)
	devices := reachable[diode.Device](ents)
	require.GreaterOrEqual(t, len(devices), 3, "the device, its interface's ref and its primary IP's")
	for _, d := range devices {
		_, bound := d.Metadata["source_match"]
		assert.True(t, bound, "every ref to the device carries its netbox_id")
		assert.Nil(t, d.Site, "no placeholder site")
		assert.Nil(t, d.Role, "no placeholder role")
	}
	dev, ok := ents[0].(*diode.Device)
	require.True(t, ok)
	require.NotNil(t, dev.Location)
	assert.Equal(t, "Row 1", *dev.Location.Name)
	assert.Nil(t, dev.Location.Site, "no placeholder site on the location")
	require.NotNil(t, dev.Rack)
	assert.Nil(t, dev.Rack.Site, "no placeholder site on the rack: the plugin refuses it for want of one, as in device-discovery")
	require.NotNil(t, dev.Rack.Location)
	assert.Nil(t, dev.Rack.Location.Site)
	for _, site := range vlanSites(t, ents) {
		assert.Empty(t, site, "a VLAN in the placeholder site cannot go on an interface of a device in another")
	}
}

// A site and role the policy sets are sent with netbox_id as before.
func TestNetboxIDTargetSendsAConfiguredSiteAndRole(t *testing.T) {
	id := 7
	ents := placeholderRunner(t, config.Defaults{Site: "DC1", Role: "Core Switch", Location: "Row 1"}, &id)
	devices := reachable[diode.Device](ents)
	require.GreaterOrEqual(t, len(devices), 3)
	for _, d := range devices {
		site, role := siteAndRole(d)
		assert.Equal(t, "DC1", site)
		assert.Equal(t, "Core Switch", role)
	}
	dev := ents[0].(*diode.Device)
	assert.Equal(t, "DC1", *dev.Location.Site.Name)
	for _, site := range vlanSites(t, ents) {
		assert.Equal(t, "DC1", site)
	}
}

// Without netbox_id the device may be new, and NetBox needs a site and a role
// to create it, so the placeholders are still sent.
func TestTargetWithoutNetboxIDSendsThePlaceholders(t *testing.T) {
	ents := placeholderRunner(t, config.Defaults{}, nil)
	devices := reachable[diode.Device](ents)
	require.GreaterOrEqual(t, len(devices), 3)
	for _, d := range devices {
		site, role := siteAndRole(d)
		assert.Equal(t, config.UndefinedPlaceholder, site)
		assert.Equal(t, config.UndefinedPlaceholder, role)
	}
	for _, site := range vlanSites(t, ents) {
		assert.Equal(t, config.UndefinedPlaceholder, site, "the VLANs stay in the device's site")
	}
}

// groupScopes returns the site each VLAN group the payload carries is scoped to,
// "" for a group with no scope.
func groupScopes(t *testing.T, entities []diode.Entity) []string {
	t.Helper()
	groups := reachable[diode.VLANGroup](entities)
	require.NotEmpty(t, groups, "the access VLAN is sent in the policy's group")
	scopes := make([]string, 0, len(groups))
	for _, g := range groups {
		scope := ""
		if site, ok := g.Scope.(*diode.Site); ok && site.Name != nil {
			scope = *site.Name
		}
		scopes = append(scopes, scope)
	}
	return scopes
}

// A VLAN group the policy names without a site would be scoped to the
// placeholder site. Its VLANs go without a site under netbox_id, so the
// plugin matches them by VID within the group; scoped to the placeholder, that
// group holds VLANs sent in the placeholder site by targets without netbox_id,
// and NetBox refuses those on an interface of a device in another site. The
// group goes without the placeholder scope, so it is a group of its own.
func TestNetboxIDVLANGroupGoesWithoutThePlaceholderScope(t *testing.T) {
	id := 7
	group := config.VlanDefaults{Group: config.VlanGroupParameters{Name: "G1"}}
	ents := placeholderRunner(t, config.Defaults{Vlan: group}, &id)
	for _, scope := range groupScopes(t, ents) {
		assert.Empty(t, scope, "no placeholder scope on the VLAN group")
	}
	var vlans []diode.Entity
	for _, v := range reachable[diode.VLAN](ents) {
		vlans = append(vlans, v)
	}
	for _, site := range reachable[diode.Site](vlans) {
		assert.NotEqual(t, config.UndefinedPlaceholder, *site.Name, "nothing a VLAN carries rests on the placeholder site")
	}

	ents = placeholderRunner(t, config.Defaults{Vlan: group}, nil)
	for _, scope := range groupScopes(t, ents) {
		assert.Equal(t, config.UndefinedPlaceholder, scope, "without netbox_id the group stays in the device's site")
	}

	ents = placeholderRunner(t, config.Defaults{Site: "DC1", Vlan: group}, &id)
	for _, scope := range groupScopes(t, ents) {
		assert.Equal(t, "DC1", scope, "a configured site still scopes the group")
	}
}

// A location is unique only within its site, so a group scoped to a location
// takes the device's site, the placeholder when the policy sets none. Sent
// without that site, the location is looked up by its name in any site and
// cannot be created; sent with it, the group holds the VLANs targets without
// netbox_id send there. The group goes
// without a scope, as with no scope_* at all.
func TestNetboxIDVLANGroupGoesWithoutAPlaceholderLocationScope(t *testing.T) {
	id := 7
	group := config.VlanDefaults{Group: config.VlanGroupParameters{Name: "G1", ScopeLocation: "Row 1"}}
	ents := placeholderRunner(t, config.Defaults{Vlan: group}, &id)
	groups := reachable[diode.VLANGroup](ents)
	require.NotEmpty(t, groups)
	for _, g := range groups {
		assert.Nil(t, g.Scope, "no location in the placeholder site")
	}

	scopedTo := func(ents []diode.Entity) []string {
		var sites []string
		for _, g := range reachable[diode.VLANGroup](ents) {
			loc, ok := g.Scope.(*diode.Location)
			require.True(t, ok, "the group stays scoped to its location")
			require.NotNil(t, loc.Site)
			sites = append(sites, *loc.Site.Name)
		}
		return sites
	}
	for _, site := range scopedTo(placeholderRunner(t, config.Defaults{Vlan: group}, nil)) {
		assert.Equal(t, config.UndefinedPlaceholder, site, "without netbox_id the location stays in the device's site")
	}
	for _, site := range scopedTo(placeholderRunner(t, config.Defaults{Site: "DC1", Vlan: group}, &id)) {
		assert.Equal(t, "DC1", site, "a configured site still places the location")
	}
}

// prefixScopes returns the site each prefix the payload carries is scoped to,
// "" for a prefix with no scope.
func prefixScopes(t *testing.T, entities []diode.Entity) []string {
	t.Helper()
	prefixes := reachable[diode.Prefix](entities)
	require.NotEmpty(t, prefixes, "a prefix is derived from the interface address")
	scopes := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		scope := ""
		if p.Scope != nil {
			site, ok := p.Scope.(*diode.Site)
			require.True(t, ok, "a derived prefix is scoped to the device's site")
			scope = *site.Name
		}
		scopes = append(scopes, scope)
	}
	return scopes
}

// The plugin matches a prefix on its network and VRF alone, so the scope it is
// sent with moves a prefix NetBox already has. Prefixes take the device's site,
// the placeholder when the policy sets none; with netbox_id the device keeps
// its own site, so its prefixes go without the placeholder and keep theirs.
func TestNetboxIDPrefixGoesWithoutThePlaceholderScope(t *testing.T) {
	id := 7
	ents := placeholderRunner(t, config.Defaults{}, &id)
	for _, scope := range prefixScopes(t, ents) {
		assert.Empty(t, scope, "no placeholder scope on the prefix")
	}
	for _, site := range reachable[diode.Site](ents) {
		assert.NotEqual(t, config.UndefinedPlaceholder, *site.Name, "nothing in the payload rests on the placeholder site")
	}

	for _, scope := range prefixScopes(t, placeholderRunner(t, config.Defaults{}, nil)) {
		assert.Equal(t, config.UndefinedPlaceholder, scope, "without netbox_id the prefix stays in the device's site")
	}
	for _, scope := range prefixScopes(t, placeholderRunner(t, config.Defaults{Site: "DC1"}, &id)) {
		assert.Equal(t, "DC1", scope, "a configured site still scopes the prefix")
	}
}

// A target with netbox_id sends no site the policy did not set, so the device
// keeps its own. The rack it is placed in is looked up in the site sent with
// it, so a position and face need a site, as in device-discovery.
func TestNetboxIDPlacementNeedsASite(t *testing.T) {
	needsSite := "target 192.0.2.10: position and face need a site when netbox_id is set; the rack is looked up in it"
	target := func(host, extra string) string {
		out := "        - host: " + host + "\n          netbox_id: 42"
		if extra != "" {
			out += "\n          override_defaults:\n" + extra
		}
		return out
	}
	placed := "            position: 40\n            face: front"
	for name, tc := range map[string]struct {
		defaults, target, wantErr string
	}{
		"a position":             {"        rack: R12", target("192.0.2.10", placed), needsSite},
		"a policy site":          {"        rack: R12\n        site: DC1", target("192.0.2.10", placed), ""},
		"a target site":          {"        rack: R12", target("192.0.2.10", placed+"\n            site: DC2"), ""},
		"no netbox_id":           {"        rack: R12", "        - host: 192.0.2.10\n          override_defaults:\n" + placed, ""},
		"a rack without a U":     {"        rack: R12", target("192.0.2.10", ""), ""},
		"a location without a U": {"        location: Row 1", target("192.0.2.10", ""), ""},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newTestManager(t).ParsePolicies(rackPolicy(tc.defaults, tc.target))
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

// A target with netbox_id and no site sends none, so it cannot move a racked
// device to another site; only its location is compared.
func TestUnrackedNetboxIDTargetWithoutASiteSendsNone(t *testing.T) {
	racked := "        - host: 192.0.2.10\n          netbox_id: 42\n          override_defaults:\n            site: DC1\n" +
		"            rack: R12\n            location: Row 1"
	unracked := "        - host: 192.0.2.11\n          netbox_id: 42"
	_, err := newTestManager(t).ParsePolicies(rackPolicy("        tags: [a]", racked+"\n"+unracked))
	require.NoError(t, err, "no site is sent, so the device stays in the rack's")

	_, err = newTestManager(t).ParsePolicies(rackPolicy("        tags: [a]",
		racked+"\n"+unracked+"\n          override_defaults:\n            location: Row 2"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "send netbox_id 42 to different sites or locations")
}
