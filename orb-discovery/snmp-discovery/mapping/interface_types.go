package mapping

import "strings"

// looksDescriptive reports whether s looks like a hardware description
// (e.g. Dell PowerConnect's "Unit: 1 Slot: 0 Port: 1 Gigabit - Level")
// rather than a canonical interface name. The discriminator is the
// "colon-space" sequence: it appears in labeled-field descriptive
// text (Dell PowerConnect, similar vendor families) but never in
// valid subinterface names (Juniper's "ge-0/0/0:0" has no space after
// the colon) and never in the canonical names we ship today,
// including space-bearing ones (Dell FTOS "TenGigabitEthernet 0/0",
// Extreme SLX "Port-channel 1", and their subinterface forms
// "TenGigabitEthernet 0/0.100", "Port-channel 1.100").
//
// Used by both the subinterface heuristic (Lever A) and the ifDescr-
// vs-ifName name selection (Lever B). Sharing one predicate avoids
// the over-broad "any whitespace" rule that would mis-classify
// space-bearing parents like "Port-channel 1.100" as non-subinterfaces.
func looksDescriptive(s string) bool {
	return strings.Contains(s, ": ")
}

// ExtractParentInterfaceName returns the parent interface name if the supplied name
// represents a subinterface, or an empty string if it's not a subinterface.
// Subinterfaces are identified by the presence of dot (.) or colon (:) separators.
// Names that look descriptive (labeled-field ifDescr strings — see
// looksDescriptive) are never subinterfaces. Whitespace in the parent
// part is fine (Dell FTOS "TenGigabitEthernet 0/0.100", Extreme SLX
// "Port-channel 1.100") because those don't match the descriptive
// shape; only the colon-space-labeled form is filtered out.
// Examples: "eth0.100" -> "eth0", "GigabitEthernet0/0.100" -> "GigabitEthernet0/0",
// "ge-0/0/0:0" -> "ge-0/0/0", "eth0" -> "",
// "Port-channel 1.100" -> "Port-channel 1",
// "Unit: 1 Slot: 0 Port: 1 Gigabit - Level" -> ""
func ExtractParentInterfaceName(interfaceName string) string {
	if looksDescriptive(interfaceName) {
		return ""
	}
	separators := []string{".", ":"}
	for _, separator := range separators {
		if idx := strings.LastIndex(interfaceName, separator); idx > 0 {
			parent := interfaceName[:idx]
			child := interfaceName[idx+1:]
			// Both parent and child parts must be non-empty
			if parent != "" && child != "" {
				return parent
			}
		}
	}
	return ""
}

// dotSeparated reports whether name parses as a child whose separator is a
// dot.
func dotSeparated(name string) bool {
	parent := ExtractParentInterfaceName(name)
	return parent != "" && name[len(parent)] == '.'
}

// dottedNameDisputed reports whether ifName, the device's own name for the
// interface, contradicts a dot-separated name taken from ifDescr: ifName has
// no dot, and the ifType maps to a type on its own. A dot in ifName itself is
// never disputed. An empty, placeholder or descriptive ifName, or an ifType
// with no mapping, is no evidence against the name.
func dottedNameDisputed(name, ifName, ifType string) bool {
	if !dotSeparated(name) || ifName == "" || ifName == DefaultInterfaceName ||
		looksDescriptive(ifName) || dotSeparated(ifName) {
		return false
	}
	_, mapped := InterfaceTypeMap[ifType]
	return mapped || isEthernetInterfaceType(ifType)
}

// InterfaceTypeMap maps SNMP ifType integer values to NetBox interface type strings
var InterfaceTypeMap = map[string]string{
	// Virtual Interfaces
	"24":  "virtual", // softwareLoopback
	"53":  "virtual", // propVirtual
	"112": "virtual", // virtualIpAddress
	"131": "virtual", // tunnel
	"135": "virtual", // l2vlan
	"136": "virtual", // l3ipvlan
	"137": "virtual", // l3ipxvlan
	"149": "virtual", // atmVirtual
	"150": "virtual", // mplsTunnel
	"202": "virtual", // virtualTg
	"222": "virtual", // ciscoISLvlan
	"246": "virtual", // ifPwType
	"258": "virtual", // vmwareVirtualNic
	"262": "virtual", // ifVfiType
	"272": "virtual", // vmwareNicTeam

	// Bridge and LAG Interfaces
	"209": "bridge", // bridge
	"161": "lag",    // ieee8023adLag

	// Wireless Interfaces
	"71":  "ieee802.11n",    // ieee80211
	"157": "other-wireless", // propWirelessP2P
	"180": "other-wireless", // propDocsWirelessMaclayer
	"181": "other-wireless", // propDocsWirelessUpstream
	"183": "other-wireless", // hiperlan2
	"184": "other-wireless", // propBWAp2Mp
	"188": "other-wireless", // radioMAC
	"189": "other-wireless", // atmRadio
	"237": "other-wireless", // ieee80216WMAN
	"252": "other-wireless", // capwapDot11Profile
	"253": "other-wireless", // capwapDot11Bss
	"254": "other-wireless", // capwapWtpVirtualRadio
	"259": "ieee802.15.4",   // ieee802154
	"281": "other-wireless", // xboxWireless

	// Cellular Interfaces
	"243": "4g", // wwanPP
	"244": "4g", // wwanPP2
	"300": "4g", // cpri

	// SONET/SDH Interfaces
	"39":  "sonet-oc3", // sonet
	"50":  "sonet-oc3", // sonetPath
	"51":  "sonet-oc3", // sonetVT
	"171": "sonet-oc3", // pos
	"185": "sonet-oc3", // sonetOverheadChannel

	// Fibre Channel Interfaces
	"56":  "1gfc-sfp", // fibreChannel
	"224": "1gfc-sfp", // fcipLink

	// InfiniBand Interfaces
	"199": "infiniband-sdr", // infiniband

	// Serial Interfaces
	"18":  "t1", // ds1
	"19":  "e1", // e1
	"30":  "t3", // ds3
	"22":  "t1", // propPointToPointSerial
	"33":  "t1", // rs232
	"64":  "t1", // v11
	"65":  "t1", // v36
	"66":  "t1", // g703at64k
	"67":  "t1", // g703at2mb
	"81":  "t1", // ds0
	"82":  "t1", // ds0Bundle
	"170": "t1", // ds1FDL

	// ATM/DSL Interfaces
	"37":  "xdsl", // atm
	"49":  "xdsl", // aal5
	"80":  "xdsl", // atmLogical
	"105": "xdsl", // atmDxi
	"106": "xdsl", // atmFuni
	"107": "xdsl", // atmIma
	"114": "xdsl", // ipOverAtm
	"134": "xdsl", // atmSubInterface
	"152": "xdsl", // voiceOverAtm
	"187": "xdsl", // aal2
	"197": "xdsl", // propAtm
	"234": "xdsl", // atmbond
	"94":  "xdsl", // adsl
	"95":  "xdsl", // radsl
	"96":  "xdsl", // sdsl
	"97":  "xdsl", // vdsl
	"143": "xdsl", // msdsl
	"154": "xdsl", // idsl
	"168": "xdsl", // hdsl2
	"169": "xdsl", // shdsl
	"191": "xdsl", // mvl
	"192": "xdsl", // reachDSL
	"230": "xdsl", // adsl2
	"238": "xdsl", // adsl2plus
	"251": "xdsl", // vdsl2
	"279": "xdsl", // gfast
	"282": "xdsl", // fastdsl

	// Coaxial Interfaces
	"127": "docsis", // docsCableMaclayer
	"128": "docsis", // docsCableDownstream
	"129": "docsis", // docsCableUpstream
	"205": "docsis", // docsCableUpstreamChannel
	"229": "docsis", // docsCableMCmtsDownstream
	"256": "docsis", // docsCableUpstreamRfPort
	"257": "docsis", // cableDownstreamRfPort
	"277": "docsis", // docsOfdmDownstream
	"278": "docsis", // docsOfdmaUpstream
	"283": "docsis", // docsCableScte55d1FwdOob
	"284": "docsis", // docsCableScte55d1RetOob
	"285": "docsis", // docsCableScte55d2DsOob
	"286": "docsis", // docsCableScte55d2UsOob
	"287": "docsis", // docsCableNdf
	"288": "docsis", // docsCableNdr

	// MoCA Interface
	"236": "moca", // mocaVersion1

	// PON Interfaces
	"207": "bpon", // pon155
	"208": "bpon", // pon622
	"250": "gpon", // gpon
	"266": "epon", // aluEpon
	"267": "epon", // aluEponOnu
	"268": "epon", // aluEponPhysicalUni
	"269": "epon", // aluEponLogicalLink
	"270": "gpon", // aluGponOnu
	"271": "gpon", // aluGponPhysicalUni

	// Stacking Interfaces
	"111": "cisco-stackwise", // stackToStack
}

func isEthernetInterfaceType(ifType string) bool {
	return ifType == "6" || // ethernetCsmacd
		ifType == "7" || // iso88023Csmacd
		ifType == "11" || // starLan
		ifType == "26" || // ethernet3Mbit
		ifType == "55" || // ieee80212
		ifType == "62" || // fastEther
		ifType == "69" || // fastEtherFX
		ifType == "117" || // gigabitEthernet
		ifType == "233" // aviciOpticalEther
}

func getEthernetInterfaceType(speed *int64) string {
	speedMbps := *speed / 1000

	// 10 Mbps Ethernet
	if speedMbps <= 10 {
		return ""
	}
	// 100 Mbps FastEthernet
	if speedMbps <= 100 {
		return "100base-tx"
	}
	// 1 Gbps GigabitEthernet
	if speedMbps <= 1000 {
		return "1000base-t"
	}
	// 2.5 Gbps Ethernet
	if speedMbps <= 2500 {
		return "2.5gbase-t"
	}
	// 5 Gbps Ethernet
	if speedMbps <= 5000 {
		return "5gbase-t"
	}
	// 10 Gbps Ethernet
	if speedMbps <= 10000 {
		return "10gbase-t"
	}
	// 25 Gbps Ethernet
	if speedMbps <= 25000 {
		return "25gbase-t"
	}
	// 40 Gbps Ethernet
	if speedMbps <= 40000 {
		return "40gbase-x-qsfpp"
	}
	// 50 Gbps Ethernet
	if speedMbps <= 50000 {
		return "50gbase-x-sfp56"
	}
	// 100 Gbps Ethernet
	if speedMbps <= 100000 {
		return "100gbase-x-qsfp28"
	}
	// 200 Gbps Ethernet
	if speedMbps <= 200000 {
		return "200gbase-x-qsfp56"
	}
	// 400 Gbps Ethernet
	if speedMbps <= 400000 {
		return "400gbase-x-qsfpdd"
	}
	// 800 Gbps Ethernet
	if speedMbps <= 800000 {
		return "800gbase-x-qsfpdd"
	}
	return ""
}

// ResolveInterfaceType resolves structural names, user overrides, ifType,
// Ethernet speed and built-in fallbacks without device inventory.
//
// ifName is the interface's IF-MIB ifName, which can dispute a dot in an
// interfaceName taken from ifDescr. Empty when the walk carries none.
func ResolveInterfaceType(
	interfaceName string,
	ifName string,
	ifType string,
	speed *int64,
	defaultInterfaceType string,
	patternMatcher *PatternMatcher,
	userPatternCount int,
) string {
	return resolveInterfaceType(interfaceName, ifName, ifType, speed, defaultInterfaceType, patternMatcher, userPatternCount, "")
}

func resolveInterfaceType(
	interfaceName, ifName, ifType string,
	speed *int64,
	defaultInterfaceType string,
	patternMatcher *PatternMatcher,
	userPatternCount int,
	physicalType string,
) string {
	// Structural subinterface detection takes precedence.
	// A dot-separated child is a subinterface and is virtual whatever its
	// ifType: platforms commonly publish a unit with the ifType of the port
	// it runs on. ifName is the device's own name for the interface and
	// ifDescr is free text, so a dot that only ifDescr carries is set aside
	// when ifName disputes it; see dottedNameDisputed.
	//
	// The colon is not that separator. It also names channelized lanes
	// (Aruba CX 1/1/11:1, Extreme SLX Ethernet 0/54:1), ONU ports (BDCOM
	// GPON0/2:1), management ports (Junos re0:mgmt-0) and, on some
	// platforms, ports whose name IS a MAC address — every one of them a
	// port in its own right. So for a colon the device decides: the name
	// only makes it virtual when the reported ifType agrees, or when the
	// walk reported no ifType at all and there is nothing to weigh the
	// name against.
	if parent := ExtractParentInterfaceName(interfaceName); parent != "" {
		colonSeparated := len(interfaceName) > len(parent) && interfaceName[len(parent)] == ':'
		switch {
		case colonSeparated:
			if ifType == "" || isLogicalIfType(ifType) {
				return "virtual"
			}
		case !dottedNameDisputed(interfaceName, ifName, ifType):
			return "virtual"
		}
	}

	// Honor user-defined patterns for non-subinterfaces.
	if patternMatcher != nil && userPatternCount > 0 {
		if matchedType := patternMatcher.MatchInterfaceType(interfaceName, userPatternCount); matchedType != "" {
			return matchedType
		}
	}

	if netboxType, found := InterfaceTypeMap[ifType]; found {
		return netboxType
	}

	if isEthernetInterfaceType(ifType) {
		// Keep channelized interfaces on the existing resolution path.
		if physicalType != "" && !strings.Contains(interfaceName, ":") && !strings.Contains(ifName, ":") {
			return physicalType
		}
		if speed != nil && *speed > 0 {
			if eType := getEthernetInterfaceType(speed); eType != "" {
				return eType
			}
		}
	}

	// Built-in patterns provide a fallback.
	if patternMatcher != nil {
		// Match only built-in patterns by passing empty string to check all patterns after user patterns
		allPatterns := patternMatcher.compiledPatterns
		if len(allPatterns) > userPatternCount {
			builtinPatterns := allPatterns[userPatternCount:]
			if matchedType := patternMatcher.findBestMatch(interfaceName, builtinPatterns); matchedType != "" {
				return matchedType
			}
		}
	}

	if defaultInterfaceType != "" {
		return defaultInterfaceType
	}
	return "other"
}

// GetNetboxType maps an SNMP ifType integer to a NetBox interface type
// Maintained for backward compatibility - wraps ResolveInterfaceType
func GetNetboxType(ifType, defaultInterfaceType string, speed *int64) string {
	return ResolveInterfaceType("", "", ifType, speed, defaultInterfaceType, nil, 0)
}
