package mapping

import (
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/config"
)

func TestVlanBuilderNames(t *testing.T) {
	dev := &diode.Device{Name: strptr("r1"), Site: &diode.Site{Name: strptr("lab")}}
	defs := map[int64]vlanDef{1: {name: "Default"}, 10: {name: "users"}}
	defaults := &config.Defaults{Vlan: config.VlanDefaults{Names: config.VlanNames{1: "default", 30: "voice"}}}
	b := newVlanBuilder(dev, defaults, defs)

	require.Equal(t, "default", *b.get(1).Name, "the configured name replaces the device's")
	require.Equal(t, "voice", *b.get(30).Name, "and the VLAN<vid> placeholder")
	require.Equal(t, "users", *b.get(10).Name, "a VLAN ID outside the map keeps the device's name")
	require.Equal(t, "VLAN31", *b.get(31).Name)
}

// Interfaces reference the builder's VLANs, so they carry the configured name.
func TestSwitchportsCarryVlanNames(t *testing.T) {
	store, _ := LoadProfiles("")
	base, _ := store.Get("_base")
	dev := &diode.Device{Name: strptr("r1"), Site: &diode.Site{Name: strptr("lab")}}
	eth1 := &diode.Interface{Device: dev, Name: strptr("Ethernet1")}
	snap := map[string]any{
		"/interfaces/interface[name=Ethernet1]/ethernet/switched-vlan/state/interface-mode": "TRUNK",
		"/interfaces/interface[name=Ethernet1]/ethernet/switched-vlan/state/native-vlan":    float64(1),
		"/interfaces/interface[name=Ethernet1]/ethernet/switched-vlan/state/trunk-vlans":    []any{float64(20), float64(30)},
	}
	defs := map[int64]vlanDef{1: {name: "Default"}, 20: {name: "users"}}
	defaults := &config.Defaults{Vlan: config.VlanDefaults{Names: config.VlanNames{1: "default", 30: "voice"}}}
	b := newVlanBuilder(dev, defaults, defs)
	translateSwitchports(base, snap, b, map[string]*diode.Interface{"Ethernet1": eth1})

	require.Equal(t, "default", *eth1.UntaggedVlan.Name)
	names := map[int64]string{}
	for _, v := range eth1.TaggedVlans {
		names[*v.Vid] = *v.Name
	}
	require.Equal(t, map[int64]string{20: "users", 30: "voice"}, names)
}
