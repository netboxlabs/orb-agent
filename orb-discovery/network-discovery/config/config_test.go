package config

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
)

func TestTenantParameters_UnmarshalScalar(t *testing.T) {
	var d Defaults
	err := yaml.Unmarshal([]byte("tenant: acme\n"), &d)
	require.NoError(t, err)
	assert.Equal(t, "acme", d.Tenant.Name)
	assert.Empty(t, d.Tenant.Group)
}

func TestTenantParameters_UnmarshalMapping(t *testing.T) {
	var d Defaults
	err := yaml.Unmarshal([]byte(
		"tenant:\n  name: acme\n  group: customers\n  description: main tenant\n  comments: managed\n  tags: [a, b]\n"), &d)
	require.NoError(t, err)
	assert.Equal(t, "acme", d.Tenant.Name)
	assert.Equal(t, "customers", d.Tenant.Group)
	assert.Equal(t, "main tenant", d.Tenant.Description)
	assert.Equal(t, "managed", d.Tenant.Comments)
	assert.Equal(t, []string{"a", "b"}, d.Tenant.Tags)
}

func TestTenantParameters_UnmarshalNullAndReceiverReset(t *testing.T) {
	var tp TenantParameters
	require.NoError(t, yaml.Unmarshal([]byte("name: acme\ngroup: customers\n"), &tp))
	require.NoError(t, yaml.Unmarshal([]byte("plainname"), &tp))
	assert.Equal(t, "plainname", tp.Name)
	assert.Empty(t, tp.Group, "scalar re-decode must reset Group")

	var d Defaults
	require.NoError(t, yaml.Unmarshal([]byte("tenant: null\n"), &d))
	assert.Empty(t, d.Tenant.Name)
}

func TestTenantParameters_UnmarshalBadKind(t *testing.T) {
	var d Defaults
	err := yaml.Unmarshal([]byte("tenant:\n  - a\n  - b\n"), &d)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "tenant: expected string or mapping")
}

func TestTenantParameters_UnmarshalMappingMissingName(t *testing.T) {
	var d Defaults
	err := yaml.Unmarshal([]byte("tenant:\n  group: customers\n  tags: [a]\n"), &d)
	require.Error(t, err)
	assert.EqualError(t, err, "yaml: construct errors: line 2: tenant: mapping requires name")
}

func TestVrfParameters_UnmarshalScalar(t *testing.T) {
	var d Defaults
	require.NoError(t, yaml.Unmarshal([]byte("vrf: production\n"), &d))
	assert.Equal(t, VrfParameters{Name: "production"}, d.Vrf)
}

func TestVrfParameters_UnmarshalMapping(t *testing.T) {
	var d Defaults
	require.NoError(t, yaml.Unmarshal([]byte(
		"vrf:\n  name: production\n  rd: \"65000:100\"\n  description: d\n  comments: c\n  tags: [a, b]\n"+
			"  tenant:\n    name: acme\n    group: customers\n"), &d))
	assert.Equal(t, VrfParameters{
		Name:        "production",
		Rd:          "65000:100",
		Tenant:      TenantParameters{Name: "acme", Group: "customers"},
		Description: "d",
		Comments:    "c",
		Tags:        []string{"a", "b"},
	}, d.Vrf)
}

func TestVrfParameters_UnmarshalTenantScalar(t *testing.T) {
	var d Defaults
	require.NoError(t, yaml.Unmarshal([]byte("vrf:\n  name: production\n  tenant: acme\n"), &d))
	assert.Equal(t, TenantParameters{Name: "acme"}, d.Vrf.Tenant)
}

func TestVrfParameters_UnmarshalAnchoredTenant(t *testing.T) {
	var d Defaults
	require.NoError(t, yaml.Unmarshal([]byte(
		"tenant: &owner\n  name: acme\n  group: customers\nvrf:\n  name: production\n  tenant: *owner\n"), &d))
	assert.Equal(t, TenantParameters{Name: "acme", Group: "customers"}, d.Tenant)
	assert.Equal(t, d.Tenant, d.Vrf.Tenant)
}

func TestVrfParameters_UnmarshalNullAndReceiverReset(t *testing.T) {
	var v VrfParameters
	require.NoError(t, yaml.Unmarshal([]byte("name: production\nrd: \"65000:100\"\ntenant: acme\n"), &v))
	require.NoError(t, yaml.Unmarshal([]byte("plainname"), &v))
	assert.Equal(t, VrfParameters{Name: "plainname"}, v, "scalar re-decode must reset the other fields")

	// go-yaml never calls UnmarshalYAML for a null node; this pins that.
	var d Defaults
	require.NoError(t, yaml.Unmarshal([]byte("vrf: null\n"), &d))
	assert.Equal(t, VrfParameters{}, d.Vrf)
}

func TestVrfParameters_UnmarshalBadKind(t *testing.T) {
	var d Defaults
	err := yaml.Unmarshal([]byte("vrf:\n  - a\n  - b\n"), &d)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "vrf: expected string or mapping")
}

func TestVrfParameters_UnmarshalMappingMissingName(t *testing.T) {
	var d Defaults
	err := yaml.Unmarshal([]byte("vrf:\n  rd: \"65000:100\"\n  tenant: acme\n"), &d)
	require.Error(t, err)
	assert.EqualError(t, err, "yaml: construct errors: line 2: vrf: mapping requires name")

	err = yaml.Unmarshal([]byte("vrf:\n  name: \"\\x1c \"\n"), &d)
	assert.EqualError(t, err, "yaml: construct errors: line 2: vrf: mapping requires name", "a name Diode trims to nothing is none")
}

func TestVrfParameters_UnmarshalUnknownKey(t *testing.T) {
	var d Defaults
	err := yaml.Unmarshal([]byte("vrf:\n  name: production\n  tennant: acme\n"), &d)
	require.Error(t, err)
	assert.EqualError(t, err, `yaml: construct errors: line 2: vrf has no "tennant" key`)
}

func TestVrfParameters_UnmarshalUnknownKeyThroughMergeOrAlias(t *testing.T) {
	for _, tc := range []struct{ name, doc, err string }{
		{name: "merged", doc: "base: &b\n  name: v\n  tennant: acme\nvrf:\n  <<: *b\n", err: `line 5: vrf has no "tennant" key`},
		{name: "merged list", doc: "a: &a {name: v}\nb: &b {tennant: acme}\nvrf:\n  <<: [*a, *b]\n", err: `line 4: vrf has no "tennant" key`},
		{name: "merged into tenant", doc: "t: &t {name: acme, grup: g}\nvrf:\n  name: v\n  tenant:\n    <<: *t\n", err: `line 3: vrf.tenant has no "grup" key`},
		{name: "aliased tenant", doc: "t: &t {name: acme, grup: g}\nvrf:\n  name: v\n  tenant: *t\n", err: `line 3: vrf.tenant has no "grup" key`},
		{name: "aliased key", doc: "k: &k tenant\nvrf:\n  name: v\n  *k : acme\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d Defaults
			err := yaml.Unmarshal([]byte(tc.doc), &d)
			if tc.err == "" {
				require.NoError(t, err)
				assert.Equal(t, TenantParameters{Name: "acme"}, d.Vrf.Tenant)
				return
			}
			assert.EqualError(t, err, "yaml: construct errors: "+tc.err)
		})
	}
}

func TestVrfParameters_UnmarshalTenantUnknownKey(t *testing.T) {
	var d Defaults
	err := yaml.Unmarshal([]byte("vrf:\n  name: production\n  tenant:\n    name: acme\n    grup: customers\n"), &d)
	assert.EqualError(t, err, `yaml: construct errors: line 2: vrf.tenant has no "grup" key`)
}

func TestVrfParameters_UnmarshalMergeKey(t *testing.T) {
	var d Defaults
	require.NoError(t, yaml.Unmarshal([]byte(
		"base: &base\n  name: production\n  rd: \"65000:100\"\nvrf:\n  <<: *base\n  tenant: acme\n"), &d))
	assert.Equal(t, VrfParameters{Name: "production", Rd: "65000:100", Tenant: TenantParameters{Name: "acme"}}, d.Vrf)
}

func TestVrfParameters_UnmarshalTenantMissingName(t *testing.T) {
	var d Defaults
	err := yaml.Unmarshal([]byte("vrf:\n  name: production\n  tenant:\n    group: customers\n"), &d)
	require.Error(t, err)
	assert.EqualError(t, err, "yaml: construct errors: line 2: vrf.tenant: mapping requires name")

	for _, name := range []string{`""`, "~", `" "`, `"\x1c"`} {
		err = yaml.Unmarshal([]byte("vrf:\n  name: production\n  tenant:\n    name: "+name+"\n"), &d)
		assert.EqualError(t, err, "yaml: construct errors: line 2: vrf.tenant: mapping requires name", name)
	}
}

func TestDefaults_Validate(t *testing.T) {
	for _, tc := range []struct {
		name             string
		vrfRd, defaultRd string
		err              string
	}{
		{name: "neither"},
		{name: "vrf rd only", vrfRd: "65000:1"},
		{name: "defaults rd only", defaultRd: "65000:1"},
		{name: "equal", vrfRd: "65000:1", defaultRd: "65000:1"},
		{name: "equal once trimmed", vrfRd: "65000:1 ", defaultRd: " 65000:1"},
		{name: "equal once a separator control is trimmed", vrfRd: "65000:1\x1e", defaultRd: "65000:1"},
		{name: "blank vrf rd", vrfRd: " ", defaultRd: "65000:1"},
		{
			name: "conflict", vrfRd: "65000:1", defaultRd: "65000:2",
			err: `defaults.rd "65000:2" conflicts with defaults.vrf.rd "65000:1"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Defaults{Vrf: VrfParameters{Name: "MyVRF", Rd: tc.vrfRd}, Rd: tc.defaultRd}.Validate()
			if tc.err == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tc.err)
		})
	}
}

func TestDefaults_ValidateTenantWrittenTwice(t *testing.T) {
	acme := TenantParameters{Name: "acme", Group: "customers", Description: "d", Comments: "c", Tags: []string{"a"}}
	with := func(f func(*TenantParameters)) TenantParameters {
		tp := acme
		tp.Tags = append([]string(nil), acme.Tags...)
		f(&tp)
		return tp
	}
	const (
		tenantErr = `defaults.tenant and defaults.vrf.tenant name the same NetBox tenant but write it differently`
		groupErr  = `defaults.tenant and defaults.vrf.tenant name the same NetBox tenant group in two ways`
	)
	for _, tc := range []struct {
		name    string
		ip, vrf TenantParameters
		err     string
	}{
		{name: "identical", ip: acme, vrf: acme},
		{name: "fields on one side", ip: acme, vrf: TenantParameters{Name: "acme", Group: "customers"}},
		{name: "fields on the vrf side", ip: TenantParameters{Name: "acme", Group: "customers"}, vrf: acme},
		{name: "description padded", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Description = "d " })},
		{name: "tag padded", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Tags = []string{" a"} })},
		{name: "name padded", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Name = "acme " })},
		{name: "group padded", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Group = " customers" })},
		{name: "name padded with a separator control", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Name = "acme\x1c" })},
		{name: "description padded with a separator control", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Description = "d\x1f" })},
		{name: "other tenant", ip: acme, vrf: TenantParameters{Name: "globex", Group: "partners", Description: "x"}},
		{name: "names without a slug", ip: TenantParameters{Name: "日本", Description: "x"}, vrf: TenantParameters{Name: "中国", Description: "y"}},
		{name: "no vrf tenant", ip: acme},
		{name: "no ip tenant", vrf: acme},
		{name: "blank ip tenant name", ip: TenantParameters{Name: " ", Group: "customers"}},
		{name: "blank vrf tenant name", vrf: TenantParameters{Name: " ", Group: "customers"}, err: "defaults.vrf.tenant has no name"},
		{name: "description", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Description = "x" }), err: tenantErr},
		{name: "comments", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Comments = "x" }), err: tenantErr},
		{name: "tags", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Tags = []string{"b"} }), err: tenantErr},
		{
			name: "tags reordered",
			ip:   with(func(tp *TenantParameters) { tp.Tags = []string{"a", "b"} }),
			vrf:  with(func(tp *TenantParameters) { tp.Tags = []string{"b", "a"} }),
			err:  tenantErr,
		},
		{name: "blank description", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Description = "  " }), err: tenantErr},
		{name: "case", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Name = "Acme" }), err: tenantErr},
		{name: "slug alike", ip: TenantParameters{Name: "Acme Corp"}, vrf: TenantParameters{Name: "Acme-Corp"}, err: tenantErr},
		{name: "accent", ip: TenantParameters{Name: "Café"}, vrf: TenantParameters{Name: "Cafe"}, err: tenantErr},
		{name: "other group", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Group = "partners" }), err: tenantErr},
		{name: "ungrouped", ip: acme, vrf: with(func(tp *TenantParameters) { tp.Group = "" }), err: tenantErr},
		{name: "group case", ip: acme, vrf: TenantParameters{Name: "globex", Group: "Customers"}, err: groupErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Defaults{Tenant: tc.ip, Vrf: VrfParameters{Name: "MyVRF", Tenant: tc.vrf}}.Validate()
			if tc.err == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tc.err)
		})
	}
}

func TestDefaults_ValidateBlankVrfName(t *testing.T) {
	assert.EqualError(t, Defaults{Vrf: VrfParameters{Name: " "}}.Validate(),
		"defaults.vrf has a blank name; Diode trims it to nothing and refuses the address")
	assert.NoError(t, Defaults{Vrf: VrfParameters{}}.Validate(), "no VRF at all is fine")
}

func TestScanMetadataEmissionEnabled(t *testing.T) {
	off, on := false, true
	assert.True(t, (*Options)(nil).ScanMetadataEmissionEnabled())
	assert.True(t, (&Options{}).ScanMetadataEmissionEnabled())
	assert.True(t, (&Options{EmitScanMetadata: &on}).ScanMetadataEmissionEnabled())
	assert.False(t, (&Options{EmitScanMetadata: &off}).ScanMetadataEmissionEnabled())
}

func TestPolicyConfigDecodesOptions(t *testing.T) {
	var p PolicyConfig
	require.NoError(t, yaml.Unmarshal([]byte("options:\n  emit_scan_metadata: false\n"), &p))
	assert.False(t, p.Options.ScanMetadataEmissionEnabled())

	p = PolicyConfig{}
	require.NoError(t, yaml.Unmarshal([]byte("timeout: 5\n"), &p))
	assert.True(t, p.Options.ScanMetadataEmissionEnabled())
}

func TestScopeValidateRefusesAnIPv6Range(t *testing.T) {
	err := Scope{Targets: []string{"192.0.2.0/24", "2001:db8::1-20"}}.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"2001:db8::1-20"`)
	assert.Contains(t, err.Error(), "not ranges")
}

func TestScopeValidateAcceptsIPv6AddressesAndSubnets(t *testing.T) {
	assert.NoError(t, Scope{Targets: []string{
		"2001:db8::1", "2001:db8::/120", "2001:db8::/112", "fe80::1%eth0",
		"192.0.2.1", "192.0.2.1-20", "192.0.2.0/24", "example.com",
	}}.Validate())
}

// nmap probes every address of a subnet: a /64 never finishes.
func TestScopeValidateRefusesAnIPv6SubnetWiderThan112(t *testing.T) {
	for _, target := range []string{"2001:db8::/64", "2001:db8::/111", "::/0", "::ffff:0:0/90", "::ffff:192.0.2.0/96"} {
		err := Scope{Targets: []string{target}}.Validate()
		require.Error(t, err, target)
		assert.Contains(t, err.Error(), fmt.Sprintf("%q", target))
		assert.Contains(t, err.Error(), "/112")
		assert.NotContains(t, err.Error(), "range")
	}
}

func TestScopeValidateRefusesOtherColonTargetsWithoutCallingThemRanges(t *testing.T) {
	for _, target := range []string{"192.0.2.1:22", "[2001:db8::1]", "fe80::%eth0/64", "192.0.2.1-20:22"} {
		err := Scope{Targets: []string{target}}.Validate()
		require.Error(t, err, target)
		assert.Contains(t, err.Error(), fmt.Sprintf("%q", target))
		assert.NotContains(t, err.Error(), "range")
	}
	for _, target := range []string{"example.com:443", "core-sw1.example.net:22"} {
		err := Scope{Targets: []string{target}}.Validate()
		require.Error(t, err, target)
		assert.Contains(t, err.Error(), "scope.ports", "a port goes in scope.ports")
		assert.NotContains(t, err.Error(), "range")
	}
}

// nmap -6 scans an IPv4-mapped address as IPv6, so NetBox would get an IPv6
// copy of an IPv4 address.
func TestScopeValidateRefusesIPv4MappedTargets(t *testing.T) {
	for target, want := range map[string]string{
		"::ffff:192.0.2.1":     "192.0.2.1",
		"::ffff:192.0.2.0/120": "192.0.2.0/24",
	} {
		err := Scope{Targets: []string{target}}.Validate()
		require.Error(t, err, target)
		assert.Contains(t, err.Error(), fmt.Sprintf("%q", target))
		assert.Contains(t, err.Error(), want)
	}
}

func TestDefaultsValidateIPv6NetworkMask(t *testing.T) {
	for _, bits := range []int{0, 129, -1} {
		err := Defaults{IPv6NetworkMask: &bits}.Validate()
		require.Error(t, err, "ipv6_network_mask %d", bits)
		assert.Contains(t, err.Error(), "ipv6_network_mask")
	}
	for _, bits := range []int{1, 64, 128} {
		assert.NoError(t, Defaults{IPv6NetworkMask: &bits}.Validate(), "ipv6_network_mask %d", bits)
	}
	assert.NoError(t, Defaults{}.Validate())
}

func TestIPv6LinkLocalEmissionDefaultsOff(t *testing.T) {
	var unset *Options
	assert.False(t, unset.IPv6LinkLocalEmissionEnabled())
	assert.False(t, (&Options{}).IPv6LinkLocalEmissionEnabled())
	on := true
	assert.True(t, (&Options{EmitIPv6LinkLocalAddresses: &on}).IPv6LinkLocalEmissionEnabled())

	var p PolicyConfig
	require.NoError(t, yaml.Unmarshal([]byte("options:\n  emit_ipv6_link_local_addresses: true\ndefaults:\n  ipv6_network_mask: 64\n"), &p))
	assert.True(t, p.Options.IPv6LinkLocalEmissionEnabled())
	require.NotNil(t, p.Defaults.IPv6NetworkMask)
	assert.Equal(t, 64, *p.Defaults.IPv6NetworkMask)
}
