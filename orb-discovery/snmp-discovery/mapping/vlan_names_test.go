package mapping

import (
	"io"
	"log/slog"
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// accessPortRows puts bridge port 1 (ifIndex 101) in VLAN vid as an access
// port, with the VLAN in the static table under name, or without a name row
// when name is empty.
func accessPortRows(vid, name string) ObjectIDValueMap {
	rows := ObjectIDValueMap{
		".1.3.6.1.2.1.17.1.4.1.2.1":          Value{Value: "101", Type: Integer},
		".1.3.6.1.2.1.17.7.1.4.5.1.1.1":      Value{Value: vid, Type: Integer},
		".1.3.6.1.2.1.17.7.1.4.3.1.5." + vid: Value{Value: "1", Type: Integer},
		".1.3.6.1.2.1.17.7.1.4.3.1.2." + vid: Value{Value: "\x80", Type: OctetString},
		".1.3.6.1.2.1.17.7.1.4.3.1.4." + vid: Value{Value: "\x80", Type: OctetString},
		".1.3.6.1.2.1.2.2.1.7.101":           Value{Value: "1", Type: Integer},
		".1.3.6.1.2.1.2.2.1.3.101":           Value{Value: "6", Type: Integer},
		".1.3.6.1.2.1.17.7.1.4.3.1.1.20":     Value{Value: "users", Type: OctetString},
		".1.3.6.1.2.1.17.7.1.4.3.1.5.20":     Value{Value: "1", Type: Integer},
		".1.3.6.1.2.1.17.7.1.4.3.1.2.20":     Value{Value: "\x00", Type: OctetString},
		".1.3.6.1.2.1.17.7.1.4.3.1.4.20":     Value{Value: "\x00", Type: OctetString},
	}
	if name != "" {
		rows[".1.3.6.1.2.1.17.7.1.4.3.1.1."+vid] = Value{Value: name, Type: OctetString}
	}
	return rows
}

func accessPortRegistry(logger *slog.Logger) (*EntityRegistry, *diode.Interface) {
	registry := NewEntityRegistry(logger)
	iface := &diode.Interface{Name: StringPtr("Ethernet1")}
	registry.entities[InterfaceEntityType] = map[ObjectIDIndex]diode.Entity{"101": iface}
	registry.MarkInterfaceVerified(iface)
	return registry, iface
}

func emittedVLANNames(entities []diode.Entity) map[int64]string {
	names := map[int64]string{}
	for _, e := range entities {
		if v, ok := e.(*diode.VLAN); ok && v.Vid != nil && v.Name != nil {
			names[*v.Vid] = *v.Name
		}
	}
	return names
}

func TestVlanMapper_VLANNames_ReplaceTheDeviceName(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	registry, iface := accessPortRegistry(logger)
	defaults := &config.Defaults{VLAN: config.VLANDefaults{Names: config.VLANNames{1: "default"}}}

	emitted := NewVlanMapper(logger, config.Options{}).PostMap(accessPortRows("1", "Default"), registry, defaults)

	assert.Equal(t, map[int64]string{1: "default", 20: "users"}, emittedVLANNames(emitted),
		"the configured name replaces the device's; a VLAN ID outside the map keeps the device's name")
	require.NotNil(t, iface.UntaggedVlan)
	assert.Equal(t, "default", *iface.UntaggedVlan.Name, "the interface reference carries the configured name too")
}

func TestVlanMapper_VLANNames_ReplaceThePlaceholder(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	defaults := &config.Defaults{VLAN: config.VLANDefaults{Names: config.VLANNames{30: "voice"}}}
	var entities []diode.Entity

	ensure := NewVlanMapper(logger, config.Options{}).vlanIndex(&entities, defaults, nil)

	assert.Equal(t, "voice", *ensure(30).Name, "a VLAN known only from an interface reference")
	assert.Equal(t, "VLAN31", *ensure(31).Name)
	assert.Equal(t, map[int64]string{30: "voice", 31: "VLAN31"}, emittedVLANNames(entities))
}

func TestVlanMapper_VLANNames_SendNoVLANCreateUnknownVlansLeavesOut(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	registry, iface := accessPortRegistry(logger)
	defaults := &config.Defaults{VLAN: config.VLANDefaults{Names: config.VLANNames{100: "servers"}}}

	vm := NewVlanMapper(logger, config.Options{CreateUnknownVlans: ptrBool(false)})
	emitted := vm.PostMap(accessPortRows("100", ""), registry, defaults)

	assert.NotContains(t, emittedVLANNames(emitted), int64(100),
		"a configured name is not a name the device reported")
	assert.Nil(t, iface.UntaggedVlan)
}
