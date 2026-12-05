package mapping

import (
	"regexp"
	"strconv"
	"strings"
)

const catalyst4948ESysObjectID = "1.3.6.1.4.1.9.1.1178"

var (
	fixedGigabitCopper  = regexp.MustCompile(`(?i)^(?:hp )?(?:fixed )?(?:(?:10/)?100/)?1000base-?t port$`)
	fixedFastCopper     = regexp.MustCompile(`(?i)^(?:fixed )?(?:10/)?100base-?tx port$`)
	explicitSFPPlus     = regexp.MustCompile(`(?i)^(?:10(?:g(?:igabit)? ethernet|ge) )?sfp\+ (?:port|cage)$`)
	catalystGigabitPort = regexp.MustCompile(`^(?:GigabitEthernet|Gi)1/(?:[1-9]|[1-3][0-9]|4[0-8])$`)
	catalystSFPPlusPort = regexp.MustCompile(`^(?:TenGigabitEthernet|Te)1/(?:49|5[0-2])$`)
)

// physicalInterfaceType prefers a known fixed chassis layout, then uses
// ENTITY-MIB evidence specific to this ifIndex.
func (r *EntityRegistry) physicalInterfaceType(index ObjectIDIndex, interfaceName, ifName string) string {
	if r.catalyst4948E {
		name := ifName
		if name == "" || name == DefaultInterfaceName || looksDescriptive(name) {
			name = interfaceName
		}
		if portType := catalyst4948EPortType(name); portType != "" {
			return portType
		}
	}
	return r.physicalPortTypes[index]
}

// The 4948E has 48 fixed copper ports and four dual-rate SFP+ cages.
// This also covers cages with no ENTITY-MIB alias and cages publishing an
// installed optic's alias. The same interface names on other models can
// describe different media.
func catalyst4948EPortType(name string) string {
	switch {
	case catalystGigabitPort.MatchString(name):
		return "1000base-t"
	case catalystSFPPlusPort.MatchString(name):
		return "10gbase-x-sfpp"
	default:
		return ""
	}
}

func physicalPortDescriptionType(description string) string {
	switch {
	case fixedGigabitCopper.MatchString(description):
		return "1000base-t"
	case fixedFastCopper.MatchString(description):
		return "100base-tx"
	case explicitSFPPlus.MatchString(description):
		return "10gbase-x-sfpp"
	default:
		return ""
	}
}

// physicalPortTypesByIfIndex uses class=port rows with no known optic PID.
// Require a default alias because the IF-MIB walk has no entLogicalIndex.
// A conflicting or malformed row disqualifies the port. Multiple ports claiming one
// ifIndex disqualify that ifIndex. Module routing has its own alias precedence.
func physicalPortTypesByIfIndex(oids ObjectIDValueMap) map[ObjectIDIndex]string {
	type association struct {
		ifIndex    string
		hasDefault bool
		invalid    bool
	}
	ports := make(map[string]association)
	owners := make(map[string]string)
	for oid, value := range oids {
		suffix, ok := strings.CutPrefix(oid, oidEntAliasMappingIdent)
		if !ok {
			continue
		}
		physicalIndex, logicalIndex, hasLogicalIndex := strings.Cut(suffix, ".")
		if !validEntityIndex(physicalIndex, false) ||
			strings.TrimSpace(oids[oidEntPhysicalClass+physicalIndex].Value) != entPhysicalClassPort {
			continue
		}
		// Some devices report installed optics as class=port.
		if isOpticPID(oids[oidEntPhysicalModelName+physicalIndex].Value, oids[oidEntPhysicalVendorType+physicalIndex].Value) {
			continue
		}
		alias := ports[physicalIndex]
		target := strings.TrimPrefix(strings.TrimSpace(value.Value), ".")
		ifIndex, isIfIndex := strings.CutPrefix(target, oidIfEntryIfIndexNoDot)
		validTarget := value.Type == ObjectIdentifier && isIfIndex && validEntityIndex(ifIndex, false)
		if !hasLogicalIndex || !validEntityIndex(logicalIndex, true) || !validTarget {
			alias.invalid = true
		} else {
			alias.invalid = alias.invalid || (alias.ifIndex != "" && alias.ifIndex != ifIndex)
			alias.ifIndex = ifIndex
			alias.hasDefault = alias.hasDefault || logicalIndex == "0"
		}
		ports[physicalIndex] = alias

		// Count claims even from ports with unusable descriptions or aliases.
		if validTarget {
			if owner, seen := owners[ifIndex]; seen && owner != physicalIndex {
				owners[ifIndex] = ""
			} else {
				owners[ifIndex] = physicalIndex
			}
		}
	}
	types := make(map[ObjectIDIndex]string)
	for physicalIndex, alias := range ports {
		if alias.invalid || !alias.hasDefault || owners[alias.ifIndex] != physicalIndex {
			continue
		}
		if portType := physicalPortDescriptionType(trimSNMPString(oids[oidEntPhysicalDescr+physicalIndex].Value)); portType != "" {
			types[ObjectIDIndex(alias.ifIndex)] = portType
		}
	}
	return types
}

func validEntityIndex(index string, allowZero bool) bool {
	value, err := strconv.ParseUint(index, 10, 31)
	return err == nil && (allowZero || value > 0) && strconv.FormatUint(value, 10) == index
}
