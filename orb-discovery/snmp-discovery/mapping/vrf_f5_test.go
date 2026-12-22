package mapping

import (
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// The self IP columns are walked on F5 devices only, and only when VRF
// discovery is on: route domain addresses are useless without their VRF.
func TestF5SelfIPColumns_WalkedOnlyForF5WithVrfDiscovery(t *testing.T) {
	data, err := os.ReadFile("../policy/mapping.yaml")
	require.NoError(t, err)
	var mc config.Mapping
	require.NoError(t, yaml.Unmarshal(data, &mc))
	build := func(opts config.Options) *Config {
		cfg, err := NewConfig(mc.Entries, slog.Default(), stubManufacturers{}, stubDeviceLookup{}, &config.Defaults{}, opts)
		require.NoError(t, err)
		return cfg
	}
	on := true
	enabled := build(config.Options{DiscoverVrfs: &on})
	disabled := build(config.Options{})

	for _, col := range []string{
		".1.3.6.1.4.1.3375.2.1.2.8.1.2.1.1",
		".1.3.6.1.4.1.3375.2.1.2.8.1.2.1.2",
		".1.3.6.1.4.1.3375.2.1.2.8.1.2.1.4",
		".1.3.6.1.4.1.3375.2.1.2.8.1.2.1.6",
		".1.3.6.1.4.1.3375.2.1.2.8.1.2.1.7",
	} {
		_, inOn := enabled.VendorObjectIDs("f5")[col]
		assert.True(t, inOn, "%s must be walked on F5 with discover_vrfs", col)
		_, inOff := disabled.VendorObjectIDs("f5")[col]
		assert.False(t, inOff, "%s must not be walked without discover_vrfs", col)
		_, inGeneric := enabled.GenericObjectIDs()[col]
		assert.False(t, inGeneric, "%s must not be walked on every device", col)
		_, inCisco := enabled.VendorObjectIDs("cisco")[col]
		assert.False(t, inCisco, "%s must not be walked on Cisco devices", col)
	}
}
