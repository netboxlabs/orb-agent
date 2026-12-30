package mapping

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// rateCase is one interface for the resolver, with the type it gets and
// whether that type is the Ethernet type of a rate, which a transceiver in
// the port may turn into the cage of that rate.
type rateCase struct {
	name, ifType string
	speed        *int64
	want         string
	byRate       bool
}

func TestResolveInterfaceType_ReportsRateTypes(t *testing.T) {
	pm := builtinsOnly(t)
	cases := []rateCase{
		// The reported speed, raised to the rate the name states.
		{"TenGigabitEthernet1/49", "6", mbps(10000), "10gbase-t", true},
		{"TenGigabitEthernet1/49", "6", mbps(1000), "10gbase-t", true},
		{"GigabitEthernet1/0/18", "6", mbps(100), "1000base-t", true},
		{"eth0", "6", mbps(100), "100base-tx", true},
		{"swp49", "6", mbps(1000), "1000base-t", true},
		{"TwentyFiveGigE1/0/1", "6", mbps(25000), "25gbase-x-sfp28", true},
		// With no usable speed, a built-in pattern that states a rate.
		{"GigabitEthernet1/0/1", "6", mbps(0), "1000base-t", true},
		{"GigabitEthernet1/0/1", "6", nil, "1000base-t", true},
		{"Te1/1", "6", nil, "10gbase-x-sfpp", true},
		// A built-in pattern that states no rate only names a type.
		{"swp49", "6", nil, "1000base-t", false},
		{"ethernet-1/1", "6", mbps(0), "1000base-t", false},
		{"Management1", "6", nil, "1000base-t", false},
		// A lane of a split port, or a port running below what its name
		// states at a lane's speed, is typed by a speed its cage does not
		// share.
		{"HundredGigE1/0/1", "6", mbps(10000), "10gbase-t", false},
		{"FortyGigabitEthernet1/1/1/1", "6", mbps(10000), "10gbase-t", false},
		// Not an Ethernet port typed by rate.
		{"TenGigabitEthernet1/49.10", "6", mbps(10000), "virtual", false},
		{"Port-channel1", "53", nil, "lag", false},
		{"fc1/1", "56", mbps(1000), "1gfc-sfp", false},
		{"GigabitEthernet1/0/1", "1", nil, "1000base-t", false},
		{"Team_1G", "6", mbps(0), "other", false},
	}
	for _, c := range cases {
		t.Run(c.name+" "+c.ifType, func(t *testing.T) {
			typ, byRate := resolveInterfaceType(c.name, deviceNames{c.name, c.name}, c.ifType, c.speed, "", pm, 0)
			assert.Equal(t, c.want, typ)
			assert.Equal(t, c.byRate, byRate)
		})
	}
}

// A type the user's patterns or defaults chose is theirs: a transceiver
// does not change it.
func TestResolveInterfaceType_ConfiguredTypesAreNotRateTypes(t *testing.T) {
	user := []config.InterfacePattern{{Match: `^[0-9]+$`, Type: "1000base-t"}}
	pm, err := NewPatternMatcher(MergePatterns(user, true))
	assert.NoError(t, err)

	typ, byRate := resolveInterfaceType("25", deviceNames{"25", "25"}, "6", mbps(1000), "", pm, len(user))
	assert.Equal(t, "1000base-t", typ)
	assert.False(t, byRate, "a type from the user's patterns")

	typ, byRate = resolveInterfaceType("port9", deviceNames{"port9", "port9"}, "6", nil, "1000base-t", builtinsOnly(t), 0)
	assert.Equal(t, "1000base-t", typ)
	assert.False(t, byRate, "a type from defaults.interface.type")
}
