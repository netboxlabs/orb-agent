package mapping

import (
	"log/slog"
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// entPhysicalMfgName is walked only on Cumulus Linux: no other target pays
// for the column, and the generic walk set never carries it.
func TestCumulusMfgName_WalkedOnlyUnderItsVendorGate(t *testing.T) {
	cfg := newTestMappingConfig(t, slog.Default())
	const mfgName = ".1.3.6.1.2.1.47.1.1.1.1.12"

	_, ok := cfg.VendorObjectIDs("cumulus")[mfgName]
	assert.True(t, ok, "entPhysicalMfgName in the cumulus walk set")
	_, ok = cfg.GenericObjectIDs()[mfgName]
	assert.False(t, ok, "entPhysicalMfgName must not be in the generic walk set")
	_, ok = cfg.VendorObjectIDs("juniper")[mfgName]
	assert.False(t, ok, "entPhysicalMfgName must not be walked on Juniper")
}

const (
	cumulusSysObjectID   = ".1.3.6.1.4.1.40310"
	cumulusRegistryName  = "Cumulus Networks inc"
	cumulusRegistrySlug  = "cumulus-networks-inc"
	oidChassisMfgNameRow = ".1.3.6.1.2.1.47.1.1.1.1.12.1"
)

// cumulusStandalone returns a Cumulus Linux device as the mapper builds it,
// one manufacturer shared by its device type and platform, and a walk with one
// chassis row whose entPhysicalMfgName is mfgName (absent unless present).
func cumulusStandalone(mfgName string, present bool) (*diode.Device, ObjectIDValueMap) {
	mfg := &diode.Manufacturer{Name: strPtr(cumulusRegistryName)}
	master := &diode.Device{
		Name:       strPtr("leaf-1"),
		DeviceType: &diode.DeviceType{Model: strPtr(cumulusSysObjectID), Manufacturer: mfg},
		Platform:   &diode.Platform{Name: strPtr(cumulusRegistryName), Slug: strPtr(cumulusRegistrySlug), Manufacturer: mfg},
	}
	oids := ObjectIDValueMap{
		oidSysObjectIDScalar:          {Value: cumulusSysObjectID},
		".1.3.6.1.2.1.47.1.1.1.1.4.1": {Value: "0"},
		".1.3.6.1.2.1.47.1.1.1.1.5.1": {Value: "3"},
	}
	if present {
		oids[oidChassisMfgNameRow] = Value{Value: mfgName}
	}
	return master, oids
}

// assertNames checks the device type's manufacturer, the platform's
// manufacturer and the platform's name and slug.
func assertNames(t *testing.T, master *diode.Device, mfg, platform, slug string) {
	t.Helper()
	require.NotNil(t, master.DeviceType)
	require.NotNil(t, master.Platform)
	assert.Equal(t, mfg, master.DeviceType.GetManufacturer().GetName(), "device type manufacturer")
	assert.Equal(t, mfg, master.Platform.GetManufacturer().GetName(), "platform manufacturer")
	assert.Equal(t, platform, master.Platform.GetName(), "platform name")
	assert.Equal(t, slug, master.Platform.GetSlug(), "platform slug")
}

// Cumulus Linux reports one enterprise number on every switch it runs on, so
// the chassis row's maker decides: Mellanox or NVIDIA hardware is NVIDIA,
// anything else keeps the registry name.
func TestCumulusHardwareManufacturer_ChassisMakerDecides(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mfgName string
		present bool
		nvidia  bool
	}{
		{"mellanox", "Mellanox", true, true},
		{"padded upper case", "  MELLANOX\x00", true, true},
		{"mellanox technologies", "Mellanox Technologies", true, true},
		{"nvidia", "NVIDIA", true, true},
		{"nvidia corporation", "Nvidia Corporation", true, true},
		{"the os maker", "Cumulus Networks", true, false},
		{"blank", "", true, false},
		{"another maker", "VendorA", true, false},
		{"column absent", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, oids := cumulusStandalone(tc.mfgName, tc.present)
			CumulusHardwareManufacturer(master, oids, NamePins{})
			if tc.nvidia {
				assertNames(t, master, "NVIDIA", "NVIDIA", "nvidia")
			} else {
				assertNames(t, master, cumulusRegistryName, cumulusRegistryName, cumulusRegistrySlug)
			}
		})
	}
}

// The model is the device's own, and the entity the mapper shared between the
// device type and the platform is replaced, never written through.
func TestCumulusHardwareManufacturer_KeepsModelAndOldEntity(t *testing.T) {
	master, oids := cumulusStandalone("Mellanox", true)
	old := master.DeviceType.Manufacturer

	CumulusHardwareManufacturer(master, oids, NamePins{})

	assert.Equal(t, cumulusSysObjectID, master.DeviceType.GetModel())
	assert.Equal(t, cumulusRegistryName, old.GetName(), "the shared entity is not mutated")
	assert.Same(t, master.DeviceType.Manufacturer, master.Platform.Manufacturer,
		"device type and platform share the new manufacturer")
}

// A platform the operator named keeps its name; the hardware is still NVIDIA's.
func TestCumulusHardwareManufacturer_PinnedPlatformKeepsItsName(t *testing.T) {
	master, oids := cumulusStandalone("Mellanox", true)
	master.Platform.Name = strPtr("cumulus-linux")
	master.Platform.Slug = strPtr("cumulus-linux")

	CumulusHardwareManufacturer(master, oids, NamePins{Platform: true})

	assertNames(t, master, "NVIDIA", "cumulus-linux", "cumulus-linux")
}

// A manufacturer the operator chose is never replaced.
func TestCumulusHardwareManufacturer_PinnedManufacturerUntouched(t *testing.T) {
	master, oids := cumulusStandalone("Mellanox", true)
	deviceType, platform := master.DeviceType, master.Platform

	CumulusHardwareManufacturer(master, oids, NamePins{Manufacturer: true})

	assert.Same(t, deviceType, master.DeviceType)
	assert.Same(t, platform, master.Platform)
	assertNames(t, master, cumulusRegistryName, cumulusRegistryName, cumulusRegistrySlug)
}

// Other enterprises are left alone, including one whose number merely starts
// with Cumulus's.
func TestCumulusHardwareManufacturer_OnlyUnderTheCumulusArc(t *testing.T) {
	for _, oid := range []string{".1.3.6.1.4.1.403101", ".1.3.6.1.4.1.9.1.1"} {
		master, oids := cumulusStandalone("Mellanox", true)
		oids[oidSysObjectIDScalar] = Value{Value: oid}

		CumulusHardwareManufacturer(master, oids, NamePins{})

		assertNames(t, master, cumulusRegistryName, cumulusRegistryName, cumulusRegistrySlug)
	}
}

// Only a sole chassis row speaks for the device.
func TestCumulusHardwareManufacturer_NeedsOneChassisRow(t *testing.T) {
	for _, tc := range []struct {
		name  string
		shape func(ObjectIDValueMap)
	}{
		{"two chassis rows", func(oids ObjectIDValueMap) {
			oids[".1.3.6.1.2.1.47.1.1.1.1.4.2"] = Value{Value: "0"}
			oids[".1.3.6.1.2.1.47.1.1.1.1.5.2"] = Value{Value: "3"}
			oids[".1.3.6.1.2.1.47.1.1.1.1.12.2"] = Value{Value: "Mellanox"}
		}},
		{"no chassis row", func(oids ObjectIDValueMap) {
			oids[".1.3.6.1.2.1.47.1.1.1.1.5.1"] = Value{Value: "10"}
		}},
		{"chassis row inside another entity", func(oids ObjectIDValueMap) {
			oids[".1.3.6.1.2.1.47.1.1.1.1.4.1"] = Value{Value: "5"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			master, oids := cumulusStandalone("Mellanox", true)
			tc.shape(oids)

			CumulusHardwareManufacturer(master, oids, NamePins{})

			assertNames(t, master, cumulusRegistryName, cumulusRegistryName, cumulusRegistrySlug)
		})
	}
}

func TestCumulusHardwareManufacturer_NilSafe(t *testing.T) {
	_, oids := cumulusStandalone("Mellanox", true)
	assert.NotPanics(t, func() { CumulusHardwareManufacturer(nil, oids, NamePins{}) })
	bare := &diode.Device{Name: strPtr("leaf-1")}
	assert.NotPanics(t, func() { CumulusHardwareManufacturer(bare, oids, NamePins{}) })
	assert.Nil(t, bare.DeviceType)
	assert.Nil(t, bare.Platform)
}
