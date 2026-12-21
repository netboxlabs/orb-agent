package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
)

func parseVlanNames(t *testing.T, body string) (VlanNames, error) {
	t.Helper()
	var parsed struct {
		Defaults Defaults `yaml:"defaults"`
	}
	err := yaml.Unmarshal([]byte("defaults:\n  vlan:\n    names:"+body), &parsed)
	return parsed.Defaults.Vlan.Names, err
}

func TestVlanNames_Parse(t *testing.T) {
	for _, tt := range []struct {
		name string
		body string
		want VlanNames
	}{
		{name: "integer keys", body: "\n      1: default\n      20: users", want: VlanNames{1: "default", 20: "users"}},
		// The agent re-encodes a policy from Fleet with string keys.
		{name: "string keys", body: "\n      \"1\": default\n      \"4094\": top", want: VlanNames{1: "default", 4094: "top"}},
		{name: "name is trimmed", body: "\n      1: \"  default \"", want: VlanNames{1: "default"}},
		{name: "quoted number as a name", body: "\n      100: \"0100\"", want: VlanNames{100: "0100"}},
		// YAML 1.2, which this decoder follows, reads yes as text.
		{name: "yes is text", body: "\n      1: yes", want: VlanNames{1: "yes"}},
		{name: "64 characters", body: "\n      1: " + strings.Repeat("ä", 64), want: VlanNames{1: strings.Repeat("ä", 64)}},
		{name: "empty map", body: " {}", want: nil},
		{name: "null", body: "", want: nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseVlanNames(t, tt.body)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestVlanNames_Refused(t *testing.T) {
	for _, tt := range []struct {
		name    string
		body    string
		wantErr string
	}{
		{name: "not a mapping", body: " [1, 2]", wantErr: "vlan.names: expected a mapping of VLAN ID to name"},
		{name: "VLAN ID 0", body: "\n      0: none", wantErr: `vlan.names: "0" is not a VLAN ID (1-4094)`},
		{name: "VLAN ID 4095", body: "\n      4095: none", wantErr: `vlan.names: "4095" is not a VLAN ID (1-4094)`},
		{name: "negative", body: "\n      -1: none", wantErr: `vlan.names: "-1" is not a VLAN ID (1-4094)`},
		{name: "text key", body: "\n      default: one", wantErr: `vlan.names: "default" is not a VLAN ID (1-4094)`},
		{name: "string key with a sign", body: "\n      \"+1\": one", wantErr: `vlan.names: "+1" is not a VLAN ID (1-4094)`},
		{name: "string key with spaces", body: "\n      \" 1\": one", wantErr: `vlan.names: " 1" is not a VLAN ID (1-4094)`},
		{name: "float key", body: "\n      1.0: one", wantErr: `vlan.names: "1.0" is not a VLAN ID (1-4094)`},
		{name: "bool key", body: "\n      true: one", wantErr: `vlan.names: "true" is not a VLAN ID (1-4094)`},
		{name: "key written twice", body: "\n      1: default\n      \"1\": Default", wantErr: "vlan.names: VLAN 1 is named twice"},
		{name: "number as a name", body: "\n      100: 0100", wantErr: "vlan.names: VLAN 100: the name must be text; quote it"},
		{name: "true as a name", body: "\n      1: true", wantErr: "vlan.names: VLAN 1: the name must be text; quote it"},
		{name: "no name", body: "\n      1:", wantErr: "vlan.names: VLAN 1 has no name"},
		{name: "blank name", body: "\n      1: \"  \"", wantErr: "vlan.names: VLAN 1 has no name"},
		{name: "a list as a name", body: "\n      1: [a]", wantErr: "vlan.names: VLAN 1: the name must be text; quote it"},
		{name: "65 characters", body: "\n      1: " + strings.Repeat("a", 65), wantErr: "vlan.names: VLAN 1: the name is longer than 64 characters"},
		{name: "leading zero", body: "\n      0100: servers", wantErr: `vlan.names: "0100": YAML reads a number with a leading zero as octal; write it without the zero, or quote it`},
		{name: "hexadecimal", body: "\n      0x10: a", wantErr: `vlan.names: "0x10" is not a VLAN ID (1-4094)`},
		{name: "octal", body: "\n      0o10: a", wantErr: `vlan.names: "0o10" is not a VLAN ID (1-4094)`},
		{name: "integer with a sign", body: "\n      +1: a", wantErr: `vlan.names: "+1" is not a VLAN ID (1-4094)`},
		{name: "merge key", body: "\n      <<: {1: a}", wantErr: "vlan.names: a << merge is not supported here; write the map out in full"},
		{name: "NUL in a name", body: "\n      1: \"a\\0b\"", wantErr: "vlan.names: VLAN 1: the name contains a control character"},
		{name: "tab in a name", body: "\n      1: \"a\\tb\"", wantErr: "vlan.names: VLAN 1: the name contains a control character"},
		{name: "two VLANs one name", body: "\n      30: users\n      20: users", wantErr: `vlan.names: VLAN 20 and VLAN 30 are both named "users"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseVlanNames(t, tt.body)
			require.Error(t, err)
			// go-yaml names the line the names start on.
			line := "4"
			if !strings.HasPrefix(tt.body, "\n") {
				line = "3"
			}
			assert.Equal(t, "yaml: construct errors: line "+line+": "+tt.wantErr, err.Error())
		})
	}
}

func TestMergeDefaults_VlanNames(t *testing.T) {
	policy := &Defaults{Vlan: VlanDefaults{Names: VlanNames{1: "default", 20: "users"}}}

	merged := MergeDefaults(policy, &Defaults{Vlan: VlanDefaults{Names: VlanNames{1: "Default"}}})
	assert.Equal(t, VlanNames{1: "Default"}, merged.Vlan.Names, "a target's map replaces the policy's whole map")

	merged = MergeDefaults(policy, &Defaults{Vlan: VlanDefaults{Description: "d"}})
	assert.Equal(t, VlanNames{1: "default", 20: "users"}, merged.Vlan.Names, "a target without a map keeps the policy's")

	merged = MergeDefaults(policy, &Defaults{Vlan: VlanDefaults{Names: VlanNames{}}})
	assert.Equal(t, VlanNames{1: "default", 20: "users"}, merged.Vlan.Names, "an empty map is no override")
}

// Several policies can share one map through a YAML anchor.
func TestVlanNames_Alias(t *testing.T) {
	var parsed struct {
		Defaults Defaults `yaml:"defaults"`
	}
	require.NoError(t, yaml.Unmarshal([]byte("shared: &names\n  1: default\ndefaults:\n  vlan:\n    names: *names\n"), &parsed))
	assert.Equal(t, VlanNames{1: "default"}, parsed.Defaults.Vlan.Names)
}

// The merged defaults own their map, as they own their slices.
func TestMergeDefaults_VlanNamesNotAliased(t *testing.T) {
	policy := &Defaults{Vlan: VlanDefaults{Names: VlanNames{1: "default"}}}
	override := &Defaults{Vlan: VlanDefaults{Names: VlanNames{1: "Default"}}}
	for name, merged := range map[string]*Defaults{
		"nil override":   MergeDefaults(policy, nil),
		"nil policy":     MergeDefaults(nil, override),
		"no map in it":   MergeDefaults(policy, &Defaults{Site: "s"}),
		"override's map": MergeDefaults(policy, override),
	} {
		merged.Vlan.Names[1] = "changed"
		assert.Equal(t, "default", policy.Vlan.Names[1], name)
		assert.Equal(t, "Default", override.Vlan.Names[1], name)
	}
}

// A name can come from an anchor too.
func TestVlanNames_AliasedName(t *testing.T) {
	var parsed struct {
		Defaults Defaults `yaml:"defaults"`
	}
	require.NoError(t, yaml.Unmarshal([]byte("label: &users users\ndefaults:\n  vlan:\n    names:\n      20: *users\n"), &parsed))
	assert.Equal(t, VlanNames{20: "users"}, parsed.Defaults.Vlan.Names)
}

// A VLAN ID can come from an anchor too.
func TestVlanNames_AliasedKey(t *testing.T) {
	var parsed struct {
		Defaults Defaults `yaml:"defaults"`
	}
	require.NoError(t, yaml.Unmarshal([]byte("vid: &voice 30\ndefaults:\n  vlan:\n    names:\n      *voice : voice\n"), &parsed))
	assert.Equal(t, VlanNames{30: "voice"}, parsed.Defaults.Vlan.Names)
}
