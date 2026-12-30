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
	return append([]typeCase{
		tc("Te1/1", "6", mbps(10000), "10gbase-t"),
		tc("eth0", "6", mbps(100), "100base-tx"),
		tc("et-0/0/0", "6", mbps(100000), "100gbase-x-qsfp28"),
		tc("FiftyGigE1/0/1", "6", mbps(50000), "50gbase-x-sfp56"),
		tc("Teams", "135", nil, "virtual"),
		tc("Port-channel1", "53", nil, "lag"),
	}, nameSetsMinimumRateCases()...)
}

// nameSetsMinimumRateCases type a port at least at the rate its name states,
// and leave names that state no rate to the reported speed.
func nameSetsMinimumRateCases() []typeCase {
	return []typeCase{
		tc("GigabitEthernet1/0/18", "6", mbps(100), "1000base-t"),
		tc("GigabitEthernet 0/9", "6", mbps(100), "1000base-t"),
		tc("Gi1/0/1", "6", mbps(10000), "10gbase-t"),
		tc("TenGigabitEthernet1/49", "6", mbps(1000), "10gbase-t"),
		tc("Te1/0/1", "6", mbps(5000), "10gbase-t"),
		tc("TenGigabitEthernet1/50", "6", mbps(10000), "10gbase-t"),
		tc("Te1/1", "6", mbps(25000), "25gbase-x-sfp28"),
		tc("xe-0/0/1", "6", mbps(1000), "10gbase-t"),
		tc("ge-0/0/1", "6", mbps(100), "1000base-t"),
		tc("TwentyFiveGigE1/0/1", "6", mbps(10000), "25gbase-x-sfp28"),
		tc("FortyGigabitEthernet1/1/1", "6", mbps(4294), "40gbase-x-qsfpp"),
		tc("HundredGigE1/0/1", "6", mbps(40000), "100gbase-x-qsfp28"),
		tc("FiftyGigE1/0/1", "6", mbps(25000), "50gbase-x-sfp56"),
		tc("FiftyGigE1/0/1", "6", mbps(10000), "50gbase-x-sfp56"),
		tc("TwoHundredGigE1/0/1", "6", mbps(40000), "200gbase-x-qsfp56"),
		tc("FourHundredGigE1/0/1", "6", mbps(40000), "400gbase-x-qsfpdd"),
		// Speeds no lane runs at are raised as usual.
		tc("HundredGigE1/0/1", "6", mbps(100), "100gbase-x-qsfp28"),
		tc("HundredGigE1/0/1", "6", mbps(2500), "100gbase-x-qsfp28"),
		tc("HundredGigE1/0/1", "6", mbps(5000), "100gbase-x-qsfp28"),
		// A 40G, 100G, 200G or 400G port can be split into lanes that keep its
		// name; at a speed a lane runs at, the name sets no minimum, whether or
		// not the port it was split from is in the walk.
		tc("HundredGigE1/0/2/1", "6", mbps(25000), "25gbase-x-sfp28"),
		tc("HundredGigE1/0/1:1", "6", mbps(25000), "25gbase-x-sfp28"),
		tc("HundredGigE1/0/1", "6", mbps(50000), "50gbase-x-sfp56"),
		tc("HundredGigE1/0/1", "6", mbps(10000), "10gbase-t"),
		tc("HundredGigE1/0/1", "6", mbps(1000), "1000base-t"),
		tc("FortyGigabitEthernet1/1/1/1", "6", mbps(10000), "10gbase-t"),
		tc("TwoHundredGigE1/0/1/1", "6", mbps(100000), "100gbase-x-qsfp28"),
		tc("FourHundredGigE1/0/1/1", "6", mbps(200000), "200gbase-x-qsfp56"),
		tc("FourHundredGigE1/0/1/1", "6", mbps(100000), "100gbase-x-qsfp28"),
		tc("FourHundredGigE1/0/1/1", "6", mbps(50000), "50gbase-x-sfp56"),
		tc("HundredGigE2/6/0/9/3", "6", mbps(0), "100gbase-x-qsfp28"),
		tc("HundredGigE2/6/0/9/3", "6", nil, "100gbase-x-qsfp28"),
		// The rate is read from the name the interface is sent under, not ifName.
		{name: "GigabitEthernet1/0/1", ifName: "1", ifType: "6", speed: mbps(100), want: "1000base-t"},
		{name: "1", ifName: "GigabitEthernet1/0/1", ifType: "6", speed: mbps(100), want: "100base-tx"},
		tc("FiveGigabitEthernet1/0/1", "6", mbps(1000), "5gbase-t"),
		tc("Tw1/0/1", "6", mbps(1000), "2.5gbase-t"),
		tc("FastEthernet0/1", "6", mbps(100), "100base-tx"),
		tc("eth0", "6", mbps(100), "100base-tx"),
		tc("swp1", "6", mbps(100), "100base-tx"),
		tc("mgmt0", "6", mbps(100), "100base-tx"),
		tc("ethernet-1/1", "6", mbps(100), "100base-tx"),
		tc("et-0/0/0", "6", mbps(40000), "40gbase-x-qsfpp"),
		// At 10 Mbps or below the speed says nothing; the name decides.
		tc("Gi1/0/1", "6", mbps(10), "1000base-t"),
		tc("Te1/1", "6", mbps(10), "10gbase-x-sfpp"),
		tc("Te1/1", "6", mbps(0), "10gbase-x-sfpp"),
		tc("Te1/1", "6", nil, "10gbase-x-sfpp"),
		tc("TwentyFiveGigE1/0/1", "6", mbps(0), "25gbase-x-sfp28"),
		// A saturated ifSpeed (4294 Mbps) with no ifHighSpeed.
		tc("TenGigabitEthernet1/0/1", "6", mbps(4294), "10gbase-t"),
		tc("eth1", "6", mbps(4294), "5gbase-t"),
		{
			name: "TenGigabitEthernet1/0/1.100", ifName: "Te1/0/1", ifType: "6",
			speed: mbps(1000), want: "10gbase-t",
		},
		tc("Team_1G", "6", mbps(0), "other"),
		tc("Forward VLAN", "135", nil, "virtual"),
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

func TestResolveInterfaceType_NameSetsMinimumRate(t *testing.T) {
	pm := builtinsOnly(t)
	for i, c := range nameSetsMinimumRateCases() {
		t.Run(caseName(i, c), func(t *testing.T) {
			assert.Equal(t, c.want, ResolveInterfaceType(c.name, c.ifName, c.ifType, c.speed, "", pm, 0))
		})
	}
}

func TestBuiltinPatterns_RealNames(t *testing.T) {
	pm := builtinsOnly(t)
	want := map[string]string{
		"Ten-GigabitEthernet8/0/6":    "10gbase-x-sfpp",
		"TenGigabitEthernet 0/51":     "10gbase-x-sfpp",
		"TenGi7/8":                    "10gbase-x-sfpp",
		"TenGigE0/0/0/1":              "10gbase-x-sfpp",
		"Te1/0/1":                     "10gbase-x-sfpp",
		"HundredGigabitEthernet 0/51": "100gbase-x-qsfp28",
		"HundredGigE2/6/0/9":          "100gbase-x-qsfp28",
		"Hu1/0/1":                     "100gbase-x-qsfp28",
		"FortyGigabitEthernet 0/65":   "40gbase-x-qsfpp",
		"Fo1/0/1":                     "40gbase-x-qsfpp",
		"TwentyFiveGigE1/0/1":         "25gbase-x-sfp28",
		"Twenty-FiveGigE1/0/1":        "25gbase-x-sfp28",
		"Twe1/0/1":                    "25gbase-x-sfp28",
		"FiftyGigE1/0/1":              "50gbase-x-sfp56",
		"Fif1/0/1":                    "50gbase-x-sfp56",
		"TwoHundredGigE1/1/0/41":      "200gbase-x-qsfp56",
		"TwoH1/0/1":                   "200gbase-x-qsfp56",
		"FourHundredGigE1/0/33":       "400gbase-x-qsfpdd",
		"Fou1/0/1":                    "400gbase-x-qsfpdd",
		"FiveGigabitEthernet1/0/1":    "5gbase-t",
		"Fi1/0/1":                     "5gbase-t",
		"Tw1/0/1":                     "2.5gbase-t",
		"GigabitEthernet 0/9":         "1000base-t",
		"Gi 1/5":                      "1000base-t",
		"Gi1/0/1":                     "1000base-t",
		"Fa 0/1":                      "100base-tx",
	}
	for name, typ := range want {
		got, _ := pm.matchBuiltin(name, 0)
		assert.Equal(t, typ, got, name)
	}

	speedTypes := map[string]bool{}
	for _, typ := range want {
		speedTypes[typ] = true
	}
	for _, name := range []string{"Team_1G", "Team_10G", "Hub-A5600", "Forward VLAN", "Teams"} {
		got, rate := pm.matchBuiltin(name, 0)
		assert.False(t, speedTypes[got], "%s matched %q", name, got)
		assert.Zero(t, rate, name)
	}
}

func TestBuiltinMinRate_TableMatchesPatterns(t *testing.T) {
	builtin := map[string]bool{}
	for _, p := range DefaultInterfacePatterns {
		builtin[p.Match] = true
	}
	for match := range builtinMinRateMbps {
		assert.True(t, builtin[match], "%s is not a built-in pattern", match)
	}
	assert.Len(t, builtinMinRateMbps, 13)
	// Every built-in pattern is either in the rate table or listed here as
	// one whose name states no rate, so a new pattern needs a decision.
	statesNoRate := map[string]bool{
		`^et-\d+/\d+/\d+`: true, `^ethernet-\d+/\d+`: true,
		`^(Port-channel|port-channel|Po)\d+`: true, `^ae\d+`: true, `^Bundle-Ether\d+`: true,
		`^(?i:port-?channel|lagg?|trk|bond|eth-trunk|aggregateport|link[ -]aggregat(e|ion))[ -]?\d+(/\d+)?$`: true,
		`^((po|ch|sa|Ag|BUNDLE-)\d+|peerlink)$`: true,
		`^Loopback\d+`:                          true, `^lo\d*$`: true, `^Vlan\d+`: true, `^vlan\.\d+`: true, `^irb$`: true,
		`^Tunnel\d+`: true, `^(Management|mgmt)\d+`: true, `^(fxp|em)\d+`: true, `^swp\d+`: true,
		`^(eth|ens|enp)\d+`: true,
	}
	for _, p := range DefaultInterfacePatterns {
		_, rated := builtinMinRateMbps[p.Match]
		assert.True(t, rated != statesNoRate[p.Match], "%s must be in exactly one of the rate table and statesNoRate", p.Match)
	}

	pm := builtinsOnly(t)
	rates := map[string]int64{
		"Gi1/0/1":   1000,
		"Fa0/1":     100,
		"Tw1/0/1":   2500,
		"Fi1/0/1":   5000,
		"Te1/0/1":   10000,
		"xe-0/0/1":  10000,
		"Twe1/0/1":  25000,
		"Fo1/0/1":   40000,
		"Fif1/0/1":  50000,
		"Hu1/0/1":   100000,
		"TwoH1/0/1": 200000,
		"Fou1/0/1":  400000,
		"ge-0/0/1":  1000,
	}
	for name, rate := range rates {
		_, got := pm.matchBuiltin(name, 0)
		assert.Equal(t, rate, got, name)
	}
	for _, name := range []string{"eth0", "swp1", "mgmt0", "em0", "ethernet-1/1", "et-0/0/0", "Port-channel1"} {
		_, got := pm.matchBuiltin(name, 0)
		assert.Zero(t, got, name)
	}
}

// A user pattern that matches wins over the name's rate.
func TestResolveInterfaceType_MatchingUserPatternWins(t *testing.T) {
	user := []config.InterfacePattern{{Match: `^Te1/1/`, Type: "10gbase-x-sfpp"}}
	pm, err := NewPatternMatcher(MergePatterns(user, true))
	require.NoError(t, err)
	assert.Equal(t, "10gbase-x-sfpp", ResolveInterfaceType("Te1/1/1", "Te1/1/1", "6", mbps(1000), "", pm, len(user)))
}
