package policy

import (
	"context"
	"log/slog"
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/gnmi"
)

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	var client diode.Client
	m, err := NewManager(context.Background(), slog.Default(), client,
		&gnmi.FakeDialer{Session: &gnmi.FakeSession{}}, "")
	require.NoError(t, err)
	return m
}

func TestParseAppliesDefaults(t *testing.T) {
	m := newTestManager(t)
	data := []byte(`
policies:
  p1:
    config:
      defaults: {}
    scope:
      targets:
        - host: 10.0.0.1
`)
	policies, err := m.ParsePolicies(data)
	require.NoError(t, err)
	p := policies["p1"]
	require.Equal(t, "auto", p.Config.Mode)
	require.Equal(t, 2000, p.Config.DebounceMs)
	require.Equal(t, "10.0.0.1:9339", p.Scope.Targets[0].Host) // default port appended
	require.Equal(t, "undefined", p.Config.Defaults.Site)
	require.Equal(t, "undefined", p.Config.Defaults.Role)
}

func TestApplyDefaultsIPv6PortAppend(t *testing.T) {
	m := newTestManager(t)
	data := []byte(`
policies:
  p1:
    config: {}
    scope:
      targets:
        - host: "2001:db8::1"
        - host: "[2001:db8::2]:57400"
        - host: "10.0.0.5:6030"
        - host: "fe80::1%eth0"
`)
	policies, err := m.ParsePolicies(data)
	require.NoError(t, err)
	hosts := []string{
		policies["p1"].Scope.Targets[0].Host,
		policies["p1"].Scope.Targets[1].Host,
		policies["p1"].Scope.Targets[2].Host,
		policies["p1"].Scope.Targets[3].Host,
	}
	require.Equal(t, "[2001:db8::1]:9339", hosts[0])  // bare IPv6 bracketed + default port
	require.Equal(t, "[2001:db8::2]:57400", hosts[1]) // already has port -> untouched
	require.Equal(t, "10.0.0.5:6030", hosts[2])       // already has port -> untouched
	require.Equal(t, "[fe80::1%eth0]:9339", hosts[3]) // zone-qualified IPv6 bracketed + default port
}

func TestValidateRejectsBadMode(t *testing.T) {
	m := newTestManager(t)
	data := []byte(`
policies:
  p1:
    config:
      mode: streaming
    scope:
      targets:
        - host: 10.0.0.1
`)
	_, err := m.ParsePolicies(data)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid mode")
}

func TestValidateRejectsBadInterfaceRegex(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "bad interface_patterns match (policy defaults)",
			yaml: `
policies:
  p1:
    config:
      defaults:
        interface_patterns:
          - match: "(unclosed"
            type: "10gbase-x-sfpp"
    scope:
      targets:
        - host: 10.0.0.1
`,
		},
		{
			name: "empty interface_patterns type (policy defaults)",
			yaml: `
policies:
  p1:
    config:
      defaults:
        interface_patterns:
          - match: "^Gi"
            type: ""
    scope:
      targets:
        - host: 10.0.0.1
`,
		},
		{
			name: "bad interface_exclude_patterns (policy defaults)",
			yaml: `
policies:
  p1:
    config:
      defaults:
        interface_exclude_patterns:
          - "[bad"
    scope:
      targets:
        - host: 10.0.0.1
`,
		},
		{
			name: "bad interface_patterns match (target override_defaults)",
			yaml: `
policies:
  p1:
    config: {}
    scope:
      targets:
        - host: 10.0.0.1
          override_defaults:
            interface_patterns:
              - match: "(unclosed"
                type: "virtual"
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newTestManager(t)
			_, err := m.ParsePolicies([]byte(tc.yaml))
			require.Error(t, err)
			require.Contains(t, err.Error(), "invalid")
		})
	}
}

func TestValidateRequiresTargets(t *testing.T) {
	m := newTestManager(t)
	data := []byte(`
policies:
  p1:
    config: {}
    scope:
      targets: []
`)
	_, err := m.ParsePolicies(data)
	require.Error(t, err)
}

func TestValidateRejectsNegativeIntervals(t *testing.T) {
	cases := []struct {
		name  string
		field string
		yaml  string
	}{
		{
			name:  "negative get_interval_ms",
			field: "get_interval_ms",
			yaml: `
policies:
  p1:
    config:
      get_interval_ms: -1
    scope:
      targets:
        - host: 10.0.0.1
`,
		},
		{
			name:  "negative sample_interval_ms",
			field: "sample_interval_ms",
			yaml: `
policies:
  p1:
    config:
      sample_interval_ms: -500
    scope:
      targets:
        - host: 10.0.0.1
`,
		},
		{
			name:  "negative debounce_ms",
			field: "debounce_ms",
			yaml: `
policies:
  p1:
    config:
      debounce_ms: -100
    scope:
      targets:
        - host: 10.0.0.1
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newTestManager(t)
			_, err := m.ParsePolicies([]byte(tc.yaml))
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.field)
		})
	}
}

func TestValidateRejectsHugeIntervals(t *testing.T) {
	cases := []struct {
		name  string
		field string
		yaml  string
	}{
		{
			name:  "overflow get_interval_ms",
			field: "get_interval_ms",
			yaml: `
policies:
  p1:
    config:
      get_interval_ms: 9223372036854775807
    scope:
      targets:
        - host: 10.0.0.1
`,
		},
		{
			name:  "overflow sample_interval_ms",
			field: "sample_interval_ms",
			yaml: `
policies:
  p1:
    config:
      sample_interval_ms: 9223372036854775807
    scope:
      targets:
        - host: 10.0.0.1
`,
		},
		{
			name:  "overflow debounce_ms",
			field: "debounce_ms",
			yaml: `
policies:
  p1:
    config:
      debounce_ms: 9223372036854775807
    scope:
      targets:
        - host: 10.0.0.1
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newTestManager(t)
			_, err := m.ParsePolicies([]byte(tc.yaml))
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.field)
		})
	}
}

func TestValidateSaneIntervalPasses(t *testing.T) {
	m := newTestManager(t)
	data := []byte(`
policies:
  p1:
    config:
      get_interval_ms: 300000
      sample_interval_ms: 300000
      debounce_ms: 300000
    scope:
      targets:
        - host: 10.0.0.1
`)
	_, err := m.ParsePolicies(data)
	require.NoError(t, err)
}

func TestResolvesEnvInCredentials(t *testing.T) {
	t.Setenv("GNMI_PW", "s3cret")
	m := newTestManager(t)
	data := []byte(`
policies:
  p1:
    config: {}
    scope:
      targets:
        - host: 10.0.0.1
          username: admin
          password: ${GNMI_PW}
`)
	policies, err := m.ParsePolicies(data)
	require.NoError(t, err)
	require.Equal(t, "s3cret", policies["p1"].Scope.Targets[0].ResolvedPassword())
}

func TestResolvesEnvInHostAndTLS(t *testing.T) {
	t.Setenv("GNMI_HOST", "10.9.9.9")
	t.Setenv("GNMI_CA", "/run/secrets/ca.pem")
	m := newTestManager(t)
	data := []byte(`
policies:
  p1:
    config: {}
    scope:
      targets:
        - host: ${GNMI_HOST}
          username: admin
          password: pw
          tls:
            ca: ${GNMI_CA}
`)
	policies, err := m.ParsePolicies(data)
	require.NoError(t, err)
	tgt := policies["p1"].Scope.Targets[0]
	require.Equal(t, "10.9.9.9:9339", tgt.Host) // resolved, THEN default port appended
	require.Equal(t, "/run/secrets/ca.pem", tgt.TLS.CAFile)
}

// yaml.v3 panicked on a merge key beside a mapping used as a key; the
// maintained fork returns an error, so the request gets an answer.
func TestManager_ParsePolicies_MergeBesideComplexKeyIsAnError(t *testing.T) {
	m := newTestManager(t)
	var err error
	require.NotPanics(t, func() {
		_, err = m.ParsePolicies([]byte("policies:\n  ? {a: 1}\n  : x\n  <<: {k: v}\n"))
	})
	assert.ErrorContains(t, err, "unhashable")
}

func TestParsePolicies_VrfTenantWrittenTwice(t *testing.T) {
	policy := func(defaults, override string) []byte {
		return []byte("policies:\n  p1:\n    config:\n      defaults:\n" + defaults +
			"    scope:\n      targets:\n        - host: 192.0.2.1\n" + override)
	}
	const owner = "            name: acme\n            group: customers\n            description: d\n"
	consistent := "        vrf:\n          tenant: &owner\n" + owner + "        ip_address:\n          tenant: *owner\n"

	m := newTestManager(t)
	parsed, err := m.ParsePolicies(policy(consistent, ""))
	require.NoError(t, err)
	require.Equal(t, "customers", parsed["p1"].Config.Defaults.IPAddress.Tenant.Group, "the anchor reached both tenants")

	_, err = m.ParsePolicies(policy(consistent+"        prefix:\n          tenant: Acme\n", ""))
	require.ErrorContains(t, err, "defaults.vrf.tenant and defaults.prefix.tenant name the same NetBox tenant")

	_, err = m.ParsePolicies(policy(consistent,
		"          override_defaults:\n            ip_address:\n              tenant:\n                name: acme\n                description: x\n"))
	require.ErrorContains(t, err, "target 192.0.2.1, with its override_defaults: defaults.vrf.tenant and defaults.ip_address.tenant")
}

func TestParsePolicies_TenantTemplateCompletedPerTarget(t *testing.T) {
	policy := []byte("policies:\n  p1:\n    config:\n      defaults:\n        vrf:\n          tenant:\n            group: customers\n" +
		"    scope:\n      targets:\n        - host: 192.0.2.1\n          override_defaults:\n            vrf:\n              tenant: acme\n" +
		"        - host: 192.0.2.2\n          override_defaults:\n            vrf:\n              tenant: globex\n")
	m := newTestManager(t)
	_, err := m.ParsePolicies(policy)
	require.NoError(t, err, "a nameless policy tenant every target names is fine")

	_, err = m.ParsePolicies([]byte("policies:\n  p1:\n    config:\n      defaults:\n        vrf:\n          tenant:\n            group: customers\n" +
		"    scope:\n      targets:\n        - host: 192.0.2.1\n"))
	require.ErrorContains(t, err, "invalid policy : defaults.vrf.tenant has no name", "no target prefix without an override")
}

func TestParsePolicies_VlanNames(t *testing.T) {
	policy := func(defaults, override string) []byte {
		return []byte("policies:\n  p1:\n    config:\n      defaults:\n        vlan:\n          names:\n" + defaults +
			"    scope:\n      targets:\n        - host: 192.0.2.1\n" + override)
	}
	m := newTestManager(t)

	parsed, err := m.ParsePolicies(policy("            \"1\": default\n            20: users\n", ""))
	require.NoError(t, err)
	require.Equal(t, config.VlanNames{1: "default", 20: "users"}, parsed["p1"].Config.Defaults.Vlan.Names,
		"string keys, as a policy from Fleet arrives, and integer keys")

	_, err = m.ParsePolicies(policy("            0: none\n", ""))
	require.ErrorContains(t, err, `vlan.names: "0" is not a VLAN ID (1-4094)`)

	_, err = m.ParsePolicies(policy("            1: default\n",
		"          override_defaults:\n            vlan:\n              names:\n                2: \" \"\n"))
	require.ErrorContains(t, err, "vlan.names: VLAN 2 has no name")
}
