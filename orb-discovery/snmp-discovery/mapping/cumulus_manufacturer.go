package mapping

import (
	"strings"

	"github.com/netboxlabs/diode-sdk-go/diode"
)

// CumulusEnterprise is the IANA enterprise number Cumulus Linux reports as
// its sysObjectID on every switch it runs on, whoever made the hardware.
const CumulusEnterprise = "40310"

// nvidiaManufacturer is the catalog name for Mellanox and NVIDIA hardware.
const nvidiaManufacturer = "NVIDIA"

// nvidiaMakers are the entPhysicalMfgName prefixes, lower-cased, of a chassis
// NVIDIA built: Mellanox, which NVIDIA acquired, and NVIDIA itself.
var nvidiaMakers = []string{"mellanox", "nvidia"}

// NamePins says which of a device's names the operator set: the
// manufacturer, in defaults or in a lookup_extensions_dir entry for the
// device's enterprise number, and the platform, in defaults.
type NamePins struct {
	Manufacturer bool
	Platform     bool
}

// CumulusHardwareManufacturer files a Cumulus Linux switch under NVIDIA when
// its sole chassis row reports Mellanox or NVIDIA as entPhysicalMfgName. The
// enterprise number names the OS, which runs on other makers' switches too,
// so the chassis row is the evidence and anything else keeps the registry
// name. A manufacturer the operator set wins; a platform the operator named
// keeps its name and takes the new manufacturer. The model is kept.
//
// The device type and platform get a new Manufacturer entity: the mapper
// shares one between them, and other holders of the old one must not change.
func CumulusHardwareManufacturer(master *diode.Device, oids ObjectIDValueMap, pins NamePins) {
	if master == nil || master.DeviceType == nil || pins.Manufacturer || !underArc(oids, CumulusEnterprise) {
		return
	}
	idx, sole := soleChassisRow(oids)
	if !sole || !nvidiaMaker(trimSNMPString(oids[oidEntPhysicalMfgName+idx].Value)) {
		return
	}
	mfg := &diode.Manufacturer{Name: StringPtr(nvidiaManufacturer)}
	deviceType := *master.DeviceType
	deviceType.Manufacturer = mfg
	master.DeviceType = &deviceType
	if master.Platform == nil {
		return
	}
	platform := *master.Platform
	platform.Manufacturer = mfg
	if !pins.Platform {
		platform.Name = StringPtr(nvidiaManufacturer)
		platform.Slug = toSlug(platform.Name)
	}
	master.Platform = &platform
}

// nvidiaMaker reports whether a chassis row's maker is NVIDIA or Mellanox.
func nvidiaMaker(name string) bool {
	name = strings.ToLower(name)
	for _, maker := range nvidiaMakers {
		if strings.HasPrefix(name, maker) {
			return true
		}
	}
	return false
}
