package mapping

import (
	"log/slog"
	"maps"
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// Some devices number an interface 0, which is also the index of the device's
// own values, such as sysName.0.
func TestIfIndexZero_KeepsTheDeviceAndTheInterface(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	cfg := newTestMappingConfig(t, logger)
	oids := ObjectIDValueMap{
		".1.3.6.1.2.1.1.1.0":         {Value: "Example OS 1.0", IdentifierSize: 1},
		".1.3.6.1.2.1.1.2.0":         {Value: ".1.3.6.1.4.1.8072.3.2.10", Type: ObjectIdentifier, IdentifierSize: 1},
		".1.3.6.1.2.1.1.5.0":         {Value: "switch1", IdentifierSize: 1},
		".1.3.6.1.2.1.2.2.1.2.0":     {Value: "mgmt", IdentifierSize: 1},
		".1.3.6.1.2.1.2.2.1.3.0":     {Value: "6", IdentifierSize: 1},
		".1.3.6.1.2.1.31.1.1.1.15.0": {Value: "1000", IdentifierSize: 1},
		".1.3.6.1.2.1.2.2.1.2.1":     {Value: "lan1", IdentifierSize: 1},
		".1.3.6.1.2.1.2.2.1.3.1":     {Value: "6", IdentifierSize: 1},
		".1.3.6.1.2.1.31.1.1.1.15.1": {Value: "100", IdentifierSize: 1},
	}
	// Which of the two was lost depended on map order.
	for range 25 {
		mapper := NewObjectIDMapper(cfg, logger, &config.Defaults{}, "192.0.2.1")
		entities := mapper.MapObjectIDsToEntity(oids)

		dev := CurrentDeviceFrom(entities)
		require.NotNil(t, dev, "the device is sent")
		assert.Equal(t, "switch1", derefString(dev.Name))
		assert.Equal(t, "Example OS 1.0", derefString(dev.Description))
		assert.NotNil(t, dev.DeviceType)
		assert.NotNil(t, dev.Platform)

		types := map[string]string{}
		for _, e := range entities {
			if iface, ok := e.(*diode.Interface); ok {
				types[derefString(iface.Name)] = derefString(iface.Type)
				assert.Same(t, dev, iface.Device)
			}
		}
		assert.Equal(t, map[string]string{"mgmt": "1000base-t", "lan1": "100base-tx"}, types)
	}
}

// Some devices add a 0 to an interface's index, so that every row ends in 0.
func TestIfIndexZero_IndexWithAFurtherZero(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	entities := NewObjectIDMapper(newTestMappingConfig(t, logger), logger, &config.Defaults{}, "192.0.2.1").
		MapObjectIDsToEntity(ObjectIDValueMap{
			".1.3.6.1.2.1.1.5.0":       {Value: "module1", IdentifierSize: 1},
			".1.3.6.1.2.1.2.2.1.2.0.0": {Value: "port 0", IdentifierSize: 1},
			".1.3.6.1.2.1.2.2.1.3.0.0": {Value: "6", IdentifierSize: 1},
			".1.3.6.1.2.1.2.2.1.5.0.0": {Value: "1000000000", IdentifierSize: 1},
			".1.3.6.1.2.1.2.2.1.2.1.0": {Value: "port 1", IdentifierSize: 1},
			".1.3.6.1.2.1.2.2.1.3.1.0": {Value: "6", IdentifierSize: 1},
			".1.3.6.1.2.1.2.2.1.5.1.0": {Value: "100000000", IdentifierSize: 1},
		})

	types := map[string]string{}
	for _, e := range entities {
		if iface, ok := e.(*diode.Interface); ok {
			types[derefString(iface.Name)] = derefString(iface.Type)
		}
	}
	assert.Equal(t, map[string]string{"port 0": "1000base-t", "port 1": "100base-tx"}, types)
	dev := CurrentDeviceFrom(entities)
	require.NotNil(t, dev)
	assert.Equal(t, "module1", derefString(dev.Name))
}

// In ipAddrTable, ifIndex 0 is the interface with that index, if the device
// has one. In ipAddressTable it is taken for no interface.
func TestIfIndexZero_AddressOfTheInterface(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	cfg := newTestMappingConfig(t, logger)
	addrTable := ObjectIDValueMap{
		".1.3.6.1.2.1.4.20.1.1.192.0.2.1": {Value: "192.0.2.1", IdentifierSize: 4},
		".1.3.6.1.2.1.4.20.1.2.192.0.2.1": {Value: "0", IdentifierSize: 4},
		".1.3.6.1.2.1.4.20.1.3.192.0.2.1": {Value: "255.255.255.0", IdentifierSize: 4},
	}
	addressTable := ObjectIDValueMap{
		".1.3.6.1.2.1.4.34.1.3.1.4.192.0.2.1": {Value: "0", IdentifierSize: 1},
		".1.3.6.1.2.1.4.34.1.4.1.4.192.0.2.1": {Value: "1", IdentifierSize: 1},
	}
	cases := []struct {
		name      string
		addresses ObjectIDValueMap
		ifIndex   string // of the device's only interface
		assigned  bool
	}{
		{"ipAddrTable, interface 0", addrTable, "0", true},
		{"ipAddrTable, interface 1", addrTable, "1", false},
		{"ipAddressTable, interface 0", addressTable, "0", false},
		{"ipAddressTable, interface 1", addressTable, "1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			oids := ObjectIDValueMap{
				".1.3.6.1.2.1.1.5.0":                {Value: "switch1", IdentifierSize: 1},
				".1.3.6.1.2.1.2.2.1.2." + c.ifIndex: {Value: "mgmt", IdentifierSize: 1},
			}
			maps.Copy(oids, c.addresses)
			entities := NewObjectIDMapper(cfg, logger, &config.Defaults{}, "192.0.2.1").MapObjectIDsToEntity(oids)

			var addrs []*diode.IPAddress
			for _, e := range entities {
				if ip, ok := e.(*diode.IPAddress); ok {
					addrs = append(addrs, ip)
				}
			}
			require.Len(t, addrs, 1)
			dev := CurrentDeviceFrom(entities)
			require.NotNil(t, dev)
			if !c.assigned {
				assert.Nil(t, addrs[0].AssignedObject)
				assert.Nil(t, dev.PrimaryIp4)
				return
			}
			iface, ok := addrs[0].AssignedObject.(*diode.Interface)
			require.True(t, ok, "the address is assigned to an interface")
			assert.Equal(t, "mgmt", derefString(iface.Name))
			assert.Same(t, dev, iface.Device)
			assert.NotNil(t, dev.PrimaryIp4, "the target's address is the device's primary IP")
		})
	}
}

// Without an interface 0 no other interface stands in for it, which would have
// no name and so could be one that the policy excludes.
func TestIfIndexZero_AddressWithoutTheInterface(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	defaults := config.Defaults{InterfaceExcludePatterns: []string{"^" + DefaultInterfaceName + "$"}}
	entities := NewObjectIDMapper(newTestMappingConfig(t, logger), logger, &defaults, "").
		MapObjectIDsToEntity(ObjectIDValueMap{
			".1.3.6.1.2.1.1.5.0":              {Value: "switch1", IdentifierSize: 1},
			".1.3.6.1.2.1.2.2.1.3.1":          {Value: "6", IdentifierSize: 1}, // has no name either
			".1.3.6.1.2.1.4.20.1.1.192.0.2.1": {Value: "192.0.2.1", IdentifierSize: 4},
			".1.3.6.1.2.1.4.20.1.2.192.0.2.1": {Value: "0", IdentifierSize: 4},
			".1.3.6.1.2.1.4.20.1.3.192.0.2.1": {Value: "255.255.255.0", IdentifierSize: 4},
		})

	var addrs []string
	for _, e := range entities {
		if ip, ok := e.(*diode.IPAddress); ok {
			addrs = append(addrs, derefString(ip.Address))
			assert.Nil(t, ip.AssignedObject)
		}
	}
	assert.Equal(t, []string{"192.0.2.1/24"}, addrs, "the address is sent")
}
