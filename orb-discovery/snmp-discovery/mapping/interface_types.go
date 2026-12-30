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

// ifTypeOther is IANAifType other(1), none of the types the device could give.
const ifTypeOther = "1"

// canBeEthernet reports whether an interface is an Ethernet port by its ifType or by a
// pattern: one of the user's, or a built-in one where the ifType says nothing. Those read
// how a name starts, and the layers of a port can be named after the port.
func (m *InterfaceMapper) canBeEthernet(name, ifType string) bool {
	if isEthernetInterfaceType(ifType) {
		return true
	}
	if m.patternMatcher == nil {
		return false
	}
	patterns := m.patternMatcher.userPatterns(m.userPatternCount)
	if ifType == ifTypeOther {
		patterns = m.patternMatcher.compiledPatterns
	}
	return m.patternMatcher.findBestMatch(name, patterns) != ""
}

// ethernetTypeForMbps returns the NetBox type for an Ethernet port running at
// speedMbps, or "" when the rate says nothing (10 Mbps or less, or above the
// fastest type).
func ethernetTypeForMbps(speedMbps int64) string {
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
	// 25 Gbps Ethernet: switch and router ports at this rate are SFP28
	// cages; 25GBASE-T is next to unknown on them.
	if speedMbps <= 25000 {
		return "25gbase-x-sfp28"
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

// ResolveInterfaceType determines interface type, first match wins:
// 0. Subinterface detection (structural)
// 1. User-defined patterns (only the user's own)
// 2. Ethernet speed, then a LAG name on ifType 53 (propVirtual), then the
// SNMP ifType mapping
// 3. Built-in patterns
// 4. Default fallback
//
// ifName is the interface's IF-MIB ifName, which can dispute a dot in an
// interfaceName taken from ifDescr. Empty when the walk carries none.
//
// An Ethernet port is typed at least at the rate its name states when a
// built-in pattern knows that rate: a GigabitEthernet port that negotiated
// 100 Mbps is still a 1000BASE-T port. For a 40G to 400G name, a speed a
// breakout lane runs at sets no minimum; see laneSpeed.
func ResolveInterfaceType(
	interfaceName string,
	ifName string,
	ifType string,
	speed *int64,
	defaultInterfaceType string,
	patternMatcher *PatternMatcher,
	userPatternCount int,
) string {
	interfaceType, _ := resolveInterfaceType(interfaceName, ifName, ifType, speed,
		defaultInterfaceType, patternMatcher, userPatternCount)
	return interfaceType
}

// resolveInterfaceType is ResolveInterfaceType, plus whether the type is the
// Ethernet type of a rate: the port's speed raised to the rate its name
// states, or with no usable speed, a built-in pattern that states a rate. A
// transceiver found in such a port turns the type into the cage of that rate;
// see TypeTransceiverPorts. A type from the user's patterns or defaults, from
// a pattern that states no rate, or from anything else is not one, and
// neither is the type of a port whose name states more than the speed it was
// typed at (a breakout lane, or an adapter in a larger cage), whose cage is
// not the one of that speed.
func resolveInterfaceType(
	interfaceName string,
	ifName string,
	ifType string,
	speed *int64,
	defaultInterfaceType string,
	patternMatcher *PatternMatcher,
	userPatternCount int,
) (interfaceType string, byRate bool) {
	// Tier 0: Subinterface detection (highest priority - structural)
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
				return "virtual", false
			}
		case !dottedNameDisputed(interfaceName, ifName, ifType):
			return "virtual", false
		}
	}

	// Tier 1: User-defined patterns (highest priority for non-subinterfaces).
	// Only the user's own: a built-in pattern matched here would come before
	// speed for every name the user's patterns leave alone.
	if patternMatcher != nil && userPatternCount > 0 {
		if matchedType := patternMatcher.findBestMatch(interfaceName, patternMatcher.userPatterns(userPatternCount)); matchedType != "" {
			return matchedType, false
		}
	}

	// Tier 2: Ethernet speed, raised to the rate the name states. A speed of
	// 10 Mbps or less says nothing about the port, so the name decides at
	// Tier 3.
	if isEthernetInterfaceType(ifType) && speed != nil && *speed > 0 {
		speedMbps := *speed / 1000
		lane := false
		if speedMbps > 10 && patternMatcher != nil {
			if _, rate := patternMatcher.matchBuiltin(interfaceName, userPatternCount); rate > speedMbps {
				if lane = laneSpeed(rate, speedMbps); !lane {
					speedMbps = rate
				}
			}
		}
		if eType := ethernetTypeForMbps(speedMbps); eType != "" {
			return eType, !lane
		}
	}
	// Some platforms report an aggregate as propVirtual rather than
	// ieee8023adLag; a LAG name says which it is.
	if ifType == ifTypePropVirtual && patternMatcher != nil &&
		patternMatcher.findBestMatch(interfaceName, patternMatcher.builtinPatterns(userPatternCount)) == netboxLagType {
		return netboxLagType, false
	}
	if netboxType, found := InterfaceTypeMap[ifType]; found {
		return netboxType, false
	}

	// Tier 3: Built-in patterns (vendor defaults)
	if patternMatcher != nil {
		if matchedType, rate := patternMatcher.matchBuiltin(interfaceName, userPatternCount); matchedType != "" {
			return matchedType, rate > 0 && isEthernetInterfaceType(ifType)
		}
	}

	// Tier 4: Default fallback
	if defaultInterfaceType != "" {
		return defaultInterfaceType, false
	}
	return "other", false
}

// laneSpeed reports whether a port whose name states rateMbps and that runs
// at speedMbps may be a lane of a port split into several. A 40G, 100G, 200G
// or 400G port can be split into lanes that keep its name and run at 1, 10,
// 25, 50, 100 or 200 Gbps; the name then states the rate of the port the lane
// was split from, which may not be in the walk, so it sets no minimum.
func laneSpeed(rateMbps, speedMbps int64) bool {
	switch rateMbps {
	case 40000, 100000, 200000, 400000:
	default:
		return false
	}
	switch speedMbps {
	case 1000, 10000, 25000, 50000, 100000, 200000:
		return speedMbps < rateMbps
	}
	return false
}

// GetNetboxType maps an SNMP ifType integer to a NetBox interface type
// Maintained for backward compatibility - wraps ResolveInterfaceType
func GetNetboxType(ifType, defaultInterfaceType string, speed *int64) string {
	return ResolveInterfaceType("", "", ifType, speed, defaultInterfaceType, nil, 0)
}
