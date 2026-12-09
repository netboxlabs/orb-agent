// Copyright 2024 NetBox Labs Inc
package mapping

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

func TestNewPatternMatcher(t *testing.T) {
	t.Run("Valid patterns compile successfully", func(t *testing.T) {
		patterns := []config.InterfacePattern{
			{Match: `^Gi\d+`, Type: "1000base-t"},
			{Match: `^Te\d+`, Type: "10gbase-x-sfpp"},
		}
		matcher, err := NewPatternMatcher(patterns)
		assert.NoError(t, err)
		assert.NotNil(t, matcher)
		assert.Equal(t, 2, len(matcher.compiledPatterns))
	})

	t.Run("Invalid regex returns error", func(t *testing.T) {
		patterns := []config.InterfacePattern{
			{Match: `^Gi\d+`, Type: "1000base-t"},
			{Match: `[invalid(`, Type: "10gbase-x-sfpp"}, // Invalid regex
		}
		matcher, err := NewPatternMatcher(patterns)
		assert.Error(t, err)
		assert.Nil(t, matcher)
		assert.Contains(t, err.Error(), "failed to compile pattern 1")
	})

	t.Run("Empty patterns creates empty matcher", func(t *testing.T) {
		patterns := []config.InterfacePattern{}
		matcher, err := NewPatternMatcher(patterns)
		assert.NoError(t, err)
		assert.NotNil(t, matcher)
		assert.Equal(t, 0, len(matcher.compiledPatterns))
	})
}

// Name matching as the resolver applies it to a port that reports no speed:
// user patterns first, the longest match within each list, case-sensitive.
func TestResolveInterfaceType_PatternMatching(t *testing.T) {
	resolve := func(t *testing.T, user []config.InterfacePattern, name string) string {
		t.Helper()
		matcher, err := NewPatternMatcher(MergePatterns(user, true))
		assert.NoError(t, err)
		return ResolveInterfaceType(name, name, "6", nil, "other", matcher, len(user))
	}

	t.Run("User pattern overrides built-in pattern", func(t *testing.T) {
		user := []config.InterfacePattern{{Match: `^GigabitEthernet\d+`, Type: "10gbase-t"}}
		assert.Equal(t, "10gbase-t", resolve(t, user, "GigabitEthernet0/1"))
	})

	t.Run("Built-in pattern matches when no user pattern", func(t *testing.T) {
		assert.Equal(t, "1000base-t", resolve(t, nil, "GigabitEthernet0/1"))
	})

	t.Run("Most specific match wins within user patterns", func(t *testing.T) {
		user := []config.InterfacePattern{
			{Match: `^Gi`, Type: "1000base-t"},
			{Match: `^GigabitEthernet\d+/\d+`, Type: "10gbase-t"},
		}
		assert.Equal(t, "10gbase-t", resolve(t, user, "GigabitEthernet0/1"))
	})

	t.Run("Most specific match wins within built-in patterns", func(t *testing.T) {
		assert.Equal(t, "10gbase-x-sfpp", resolve(t, nil, "TenGigabitEthernet0/1"))
	})

	t.Run("No match falls back to the default", func(t *testing.T) {
		user := []config.InterfacePattern{{Match: `^Gi\d+`, Type: "1000base-t"}}
		assert.Equal(t, "other", resolve(t, user, "UnknownInterface"))
		assert.Equal(t, "other", resolve(t, nil, ""))
	})

	t.Run("Case sensitive matching", func(t *testing.T) {
		user := []config.InterfacePattern{{Match: `^Gi\d+`, Type: "10gbase-t"}}
		assert.Equal(t, "other", resolve(t, user, "gi0/1"))
		assert.Equal(t, "10gbase-t", resolve(t, user, "Gi0/1"))
	})
}

func TestPatternMatcher_findBestMatch(t *testing.T) {
	t.Run("Longer match wins", func(t *testing.T) {
		patterns := []config.InterfacePattern{
			{Match: `^Gi`, Type: "type1"},
			{Match: `^GigabitEthernet`, Type: "type2"},
		}
		matcher, err := NewPatternMatcher(patterns)
		assert.NoError(t, err)

		matchedType := matcher.findBestMatch("GigabitEthernet0/1", matcher.compiledPatterns)
		assert.Equal(t, "type2", matchedType, "Longer match should win")
	})

	t.Run("Empty patterns returns empty string", func(t *testing.T) {
		patterns := []config.InterfacePattern{}
		matcher, err := NewPatternMatcher(patterns)
		assert.NoError(t, err)

		matchedType := matcher.findBestMatch("GigabitEthernet0/1", matcher.compiledPatterns)
		assert.Equal(t, "", matchedType)
	})
}

func TestMergePatterns(t *testing.T) {
	t.Run("Merge user patterns with defaults", func(t *testing.T) {
		userPatterns := []config.InterfacePattern{
			{Match: `^custom-`, Type: "custom-type"},
		}
		merged := MergePatterns(userPatterns, true)

		// User patterns should come first
		assert.Greater(t, len(merged), 1, "Should have user + built-in patterns")
		assert.Equal(t, "^custom-", merged[0].Match, "User pattern should be first")

		// Built-in patterns should follow
		hasBuiltin := false
		for i := 1; i < len(merged); i++ {
			if merged[i].Match == `^(HundredGig(E|abitEthernet)|Hu)\s?\d\S*` {
				hasBuiltin = true
				break
			}
		}
		assert.True(t, hasBuiltin, "Built-in patterns should be included")
	})

	t.Run("User patterns only when includeDefaults is false", func(t *testing.T) {
		userPatterns := []config.InterfacePattern{
			{Match: `^custom-`, Type: "custom-type"},
		}
		merged := MergePatterns(userPatterns, false)

		assert.Equal(t, 1, len(merged), "Should only have user patterns")
		assert.Equal(t, "^custom-", merged[0].Match)
	})

	t.Run("Empty user patterns with defaults", func(t *testing.T) {
		merged := MergePatterns(nil, true)

		assert.Greater(t, len(merged), 0, "Should have built-in patterns")
		// First pattern should be a built-in
		assert.Equal(t, `^(HundredGig(E|abitEthernet)|Hu)\s?\d\S*`, merged[0].Match)
	})

	t.Run("Empty user patterns without defaults", func(t *testing.T) {
		merged := MergePatterns(nil, false)

		assert.Equal(t, 0, len(merged), "Should have no patterns")
	})
}

func TestBuiltInPatterns(t *testing.T) {
	// Create matcher with only built-in patterns
	matcher, err := NewPatternMatcher(DefaultInterfacePatterns)
	assert.NoError(t, err)

	tests := []struct {
		name          string
		interfaceName string
		expectedType  string
	}{
		// Cisco IOS/IOS-XE
		{"Cisco HundredGig", "HundredGigE0/1/0", "100gbase-x-qsfp28"},
		{"Cisco FortyGig", "FortyGigabitEthernet0/1", "40gbase-x-qsfpp"},
		{"Cisco TenGig", "TenGigabitEthernet0/1", "10gbase-x-sfpp"},
		{"Cisco GigabitEthernet", "GigabitEthernet0/1", "1000base-t"},
		{"Cisco FastEthernet", "FastEthernet0/1", "100base-tx"},

		// Juniper
		{"Juniper et", "et-0/0/0", "40gbase-x-qsfpp"},
		{"Juniper xe", "xe-0/0/0", "10gbase-x-sfpp"},
		{"Juniper ge", "ge-0/0/0", "1000base-t"},

		// LAG
		{"Cisco Port-channel", "Port-channel1", "lag"},
		{"Juniper ae", "ae0", "lag"},
		{"Cisco IOS-XR Bundle", "Bundle-Ether100", "lag"},

		// Virtual
		{"Loopback", "Loopback0", "virtual"},
		{"VLAN", "Vlan100", "virtual"},
		{"Tunnel", "Tunnel0", "virtual"},

		// Management
		{"Management", "Management0", "1000base-t"},
		{"Juniper fxp", "fxp0", "1000base-t"},

		// Linux
		{"Linux eth", "eth0", "1000base-t"},
		{"Linux ens", "ens33", "1000base-t"},
		{"Cumulus swp", "swp1", "1000base-t"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matchedType := matcher.findBestMatch(tt.interfaceName, matcher.compiledPatterns)
			assert.Equal(t, tt.expectedType, matchedType,
				"Pattern should match %s to %s", tt.interfaceName, tt.expectedType)
		})
	}
}
