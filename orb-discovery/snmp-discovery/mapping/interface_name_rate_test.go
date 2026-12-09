package mapping

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// typeCase is one interface for the resolver. speed is in kbps, as the
// resolver reads it; nil means the walk reported no speed.
type typeCase struct {
	name, ifName, ifType string
	speed                *int64
	want                 string
}

// tc builds a typeCase whose ifName is its name.
func tc(name, ifType string, speed *int64, want string) typeCase {
	return typeCase{name: name, ifName: name, ifType: ifType, speed: speed, want: want}
}

// mbps returns v Mbps as the kbps value the resolver reads.
func mbps(v int64) *int64 {
	kbps := v * 1000
	return &kbps
}

func builtinsOnly(t *testing.T) *PatternMatcher {
	t.Helper()
	pm, err := NewPatternMatcher(MergePatterns(nil, true))
	require.NoError(t, err)
	return pm
}

// withUnrelatedUserPattern returns a matcher holding one user pattern that
// matches none of the names these tests resolve, and the user pattern count.
func withUnrelatedUserPattern(t *testing.T) (*PatternMatcher, int) {
	t.Helper()
	user := []config.InterfacePattern{{Match: `^mgmt-`, Type: "1000base-t"}}
	pm, err := NewPatternMatcher(MergePatterns(user, true))
	require.NoError(t, err)
	return pm, len(user)
}

// unmatchedUserPatternCases are typed the same whether or not the policy
// sets user patterns, as long as none of them matches.
func unmatchedUserPatternCases() []typeCase {
	return []typeCase{
		tc("Te1/1", "6", mbps(10000), "10gbase-t"),
		tc("eth0", "6", mbps(100), "100base-tx"),
		tc("et-0/0/0", "6", mbps(100000), "100gbase-x-qsfp28"),
		tc("FiftyGigE1/0/1", "6", mbps(50000), "50gbase-x-sfp56"),
		tc("Teams", "135", nil, "virtual"),
		tc("Port-channel1", "53", nil, "lag"),
	}
}

func caseName(i int, c typeCase) string {
	speed := "nil"
	if c.speed != nil {
		speed = fmt.Sprintf("%dkbps", *c.speed)
	}
	return fmt.Sprintf("%02d %s type %s %s", i, c.name, c.ifType, speed)
}

func TestResolveInterfaceType_UnmatchedUserPatternChangesNothing(t *testing.T) {
	plain := builtinsOnly(t)
	withUser, userCount := withUnrelatedUserPattern(t)
	for i, c := range unmatchedUserPatternCases() {
		t.Run(caseName(i, c), func(t *testing.T) {
			assert.Equal(t, c.want, ResolveInterfaceType(c.name, c.ifName, c.ifType, c.speed, "", plain, 0),
				"without user patterns")
			assert.Equal(t, c.want, ResolveInterfaceType(c.name, c.ifName, c.ifType, c.speed, "", withUser, userCount),
				"with a user pattern that does not match")
		})
	}
}

// A LAG name on ifType 53 (propVirtual) is a LAG for every policy, so its
// members can be linked to it.
func TestResolveInterfaceType_LagNameOverPropVirtual(t *testing.T) {
	plain := builtinsOnly(t)
	withUser, userCount := withUnrelatedUserPattern(t)
	cases := []typeCase{
		tc("Port-channel1", "53", nil, "lag"),
		tc("port-channel2", "53", nil, "lag"),
		tc("Po3", "53", nil, "lag"),
		tc("ae0", "53", nil, "lag"),
		tc("Bundle-Ether1", "53", nil, "lag"),
		tc("Vlan10", "53", nil, "virtual"),
		tc("Port-channel1.100", "53", nil, "virtual"),
		tc("Loopback0", "24", nil, "virtual"),
	}
	for i, c := range cases {
		t.Run(caseName(i, c), func(t *testing.T) {
			assert.Equal(t, c.want, ResolveInterfaceType(c.name, c.ifName, c.ifType, c.speed, "", plain, 0),
				"without user patterns")
			assert.Equal(t, c.want, ResolveInterfaceType(c.name, c.ifName, c.ifType, c.speed, "", withUser, userCount),
				"with a user pattern that does not match")
		})
	}
}
