package mapping

import (
	"regexp"
	"strings"
)

// ocSpeedToKbps maps an OpenConfig openconfig-if-ethernet port-speed identityref
// (module prefix already stripped by identityRefBase) to a NetBox interface speed
// in kbps. SPEED_UNKNOWN is intentionally absent so it never sets a speed.
var ocSpeedToKbps = map[string]int64{
	"SPEED_10MB":   10000,
	"SPEED_100MB":  100000,
	"SPEED_1GB":    1000000,
	"SPEED_2500MB": 2500000,
	"SPEED_5GB":    5000000,
	"SPEED_10GB":   10000000,
	"SPEED_25GB":   25000000,
	"SPEED_40GB":   40000000,
	"SPEED_50GB":   50000000,
	"SPEED_100GB":  100000000,
	"SPEED_200GB":  200000000,
	"SPEED_400GB":  400000000,
	"SPEED_800GB":  800000000,
}

// ocSpeedToType maps a port-speed identityref base to a representative NetBox
// media interface type. Mirrors device-discovery's detect_type_by_speed table.
// SPEED_10MB says nothing about a port: it sets Speed (via ocSpeedToKbps) but no
// type, which falls through to the policy default.
var ocSpeedToType = map[string]string{
	"SPEED_100MB":  "100base-tx",
	"SPEED_1GB":    "1000base-t",
	"SPEED_2500MB": "2.5gbase-t",
	"SPEED_5GB":    "5gbase-t",
	"SPEED_10GB":   type10GBaseT,
	"SPEED_25GB":   "25gbase-x-sfp28",
	"SPEED_40GB":   "40gbase-x-qsfpp",
	"SPEED_50GB":   "50gbase-x-sfp56",
	"SPEED_100GB":  "100gbase-x-qsfp28",
	"SPEED_200GB":  "200gbase-x-qsfp56",
	"SPEED_400GB":  "400gbase-x-qsfpdd",
	"SPEED_800GB":  "800gbase-x-qsfpdd",
}

// type10GBaseT is the type of a 10G port that is not known to be a cage.
const type10GBaseT = "10gbase-t"

// otherCageRe matches the part numbers of optics for the cage of a faster port.
var otherCageRe = regexp.MustCompile(`QSFP|OSFP|QDD|CFP`)

// cageType10G returns the type of the 10G cage that holds the optic with this
// part number: SFP+ unless it names another, and "" for the cage of a faster port.
func cageType10G(partNumber string) string {
	pn := strings.ToUpper(strings.TrimSpace(partNumber))
	switch {
	case strings.HasPrefix(pn, "CVR-"), otherCageRe.MatchString(pn): // CVR- is an adapter
		return ""
	case strings.HasPrefix(pn, "XFP"):
		return "10gbase-x-xfp"
	case strings.HasPrefix(pn, "X2-"):
		return "10gbase-x-x2"
	case strings.HasPrefix(pn, "XENPAK-"):
		return "10gbase-x-xenpak"
	}
	return "10gbase-x-sfpp"
}

// portCages returns the type at 10G of each port that holds a transceiver of its
// own, by the interface leaves in ports. A port names its transceiver, which can
// be one the device does not have. One that several ports name is split into
// lanes, and says nothing about the cage of a 10G port; a LAG or subinterface
// that names it is no port.
func portCages(profile *Profile, snap map[string]any, ports map[string]map[string]any) map[string]string {
	typeLeaf, transceiverLeaf := profile.Interfaces.Keys["type"], profile.Interfaces.Keys["transceiver"]
	holders := map[string][]string{}
	for port, leaves := range ports {
		name := toStr(leaves[transceiverLeaf])
		parent, _, dotted := strings.Cut(port, ".")
		if name == "" || dotted && ports[parent] != nil {
			continue
		}
		switch resolveInterfaceType(port, identityRefBase(leaves[typeLeaf]), "", "", "", nil) {
		case "lag", "virtual":
			continue
		}
		holders[name] = append(holders[name], port)
	}
	components, _ := componentsByKey(profile, snap)
	cages := map[string]string{}
	for name, held := range holders {
		leaves := components[name]
		if len(held) == 1 && componentType(leaves[profile.Components.Keys["type"]]) == "TRANSCEIVER" {
			cages[held[0]] = cageType10G(toStr(leaves[profile.Components.Keys["part"]]))
		}
	}
	return cages
}

// ocDuplex maps an OpenConfig negotiated-duplex-mode (identityRefBase-normalized:
// upper, prefix-stripped) to a NetBox interface duplex. Only the operational
// FULL/HALF are mapped; AUTO/absent leave Duplex unset.
var ocDuplex = map[string]string{
	"FULL": "full",
	"HALF": "half",
}

// compiledIfacePattern is a name regex paired with the NetBox type it implies.
type compiledIfacePattern struct {
	re  *regexp.Regexp
	typ string
}

// defaultInterfacePatterns is a built-in cross-vendor name->type table modeled on
// device-discovery's DEFAULT_INTERFACE_PATTERNS (most specific first). Compiled
// once at init. Cisco/Juniper names encode physical media reliably, so these are
// matched before the speed-based tier. The Nokia "ethernet-N/N" name is OMITTED
// (speed-agnostic; gNMI's authoritative port-speed resolves Nokia rates instead).
// The 2-letter abbreviations are anchored with \d so they don't over-match
// unrelated names; the unambiguous long forms stay prefix-only.
//
// Juniper "et-" is also OMITTED: the et- prefix spans 40G AND 100G, so a fixed
// name rule would mis-type half of them. device-discovery keeps et-→40G because
// NAPALM often lacks speed, but gNMI reports an authoritative port-speed, so we
// let the speed tier resolve et- rates. The unambiguous xe-/ge- are retained.
var defaultInterfacePatterns = []compiledIfacePattern{
	{regexp.MustCompile(`^(HundredGig|Hu\d)`), "100gbase-x-qsfp28"},
	{regexp.MustCompile(`^(FortyGig|Fo\d)`), "40gbase-x-qsfpp"},
	{regexp.MustCompile(`^(TwentyFiveGig|Twe\d)`), "25gbase-x-sfp28"},
	{regexp.MustCompile(`^(TenGig|Te\d)`), "10gbase-x-sfpp"},
	{regexp.MustCompile(`^(FiveGig|Fi\d)`), "5gbase-t"},
	{regexp.MustCompile(`^(TwoGig|Tw\d)`), "2.5gbase-t"},
	{regexp.MustCompile(`^(GigabitEthernet|Gi)\d+`), "1000base-t"},
	{regexp.MustCompile(`^(FastEthernet|Fa)\d+`), "100base-tx"},
	{regexp.MustCompile(`^xe-\d+/\d+/\d+`), "10gbase-x-sfpp"},
	{regexp.MustCompile(`^ge-\d+/\d+/\d+`), "1000base-t"},
	{regexp.MustCompile(`^([Pp]ort-[Cc]hannel|[Pp]o)\d+`), "lag"},
	{regexp.MustCompile(`^ae\d+`), "lag"},
	{regexp.MustCompile(`^Bundle-Ether\d+`), "lag"},
	// Nokia SR Linux (lag1) and SR OS (lag-1), Linux bonding (bond0): their
	// aggregates need a lag type for a member's aggregate-id to link to them
	// when the target reports no OpenConfig LAG type.
	{regexp.MustCompile(`^lag-?\d+`), "lag"},
	{regexp.MustCompile(`^bond\d+`), "lag"},
	// Huawei VRP/CloudEngine media names (10GE/25GE/40GE/100GE, descending so the
	// longer prefixes win; bare GE is Huawei 1G) plus Eth-Trunk (LAG) and Vlanif
	// (SVI). These tokens are vendor-unique and do not collide with the rules
	// above, so they benefit fallback-to-_base discovery too. PortChannel (no
	// hyphen) covers SONiC/Dell — the `[Pp]o\d+` rule above requires a digit right
	// after "Po" so it does not match "PortChannelNN".
	{regexp.MustCompile(`^100GE\d`), "100gbase-x-qsfp28"},
	{regexp.MustCompile(`^40GE\d`), "40gbase-x-qsfpp"},
	{regexp.MustCompile(`^25GE\d`), "25gbase-x-sfp28"},
	{regexp.MustCompile(`^10GE\d`), "10gbase-x-sfpp"},
	{regexp.MustCompile(`^GE\d`), "1000base-t"},
	{regexp.MustCompile(`^Eth-Trunk\d+`), "lag"},
	{regexp.MustCompile(`^Vlanif\d+`), "virtual"},
	{regexp.MustCompile(`^PortChannel\d+`), "lag"},
}

// normalizeMAC upper-cases a MAC and rejects the all-zero address. Returns ""
// when the input is empty or all-zero (so no MACAddress is emitted).
func normalizeMAC(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "" || s == "00:00:00:00:00:00" {
		return ""
	}
	return s
}

// resolveInterfaceType resolves a NetBox interface type by precedence:
//  1. user interface_patterns (first match) — operator override
//  2. OpenConfig state/type map (lag/virtual/tunnel classes)
//  3. built-in name patterns (media-encoding vendor names)
//  4. speed-based media inference
//  5. defaultType ("other" or the policy interface default)
//
// ocTypeBase and speedEnum are the identityRefBase-stripped values of the
// state/type and ethernet/state/port-speed leaves ("" when absent). cage is the
// port's type at 10G if it is known to be a cage, which the speed does not tell
// from copper ("" when not known; see portCages). userPatterns is the per-call
// compiled policy interface_patterns.
func resolveInterfaceType(name, ocTypeBase, speedEnum, cage, defaultType string, userPatterns []compiledIfacePattern) string {
	for _, p := range userPatterns {
		// Defensive: skip an empty pattern type so it can never set Interface.Type
		// to "" (policy validation already rejects these) and never short-circuit
		// the fallback chain on an empty result.
		if p.typ != "" && p.re.MatchString(name) {
			return p.typ
		}
	}
	if t, ok := ocInterfaceTypeToNetBox[ocTypeBase]; ok {
		return t
	}
	for _, p := range defaultInterfacePatterns {
		if p.re.MatchString(name) {
			return p.typ
		}
	}
	if t, ok := ocSpeedToType[speedEnum]; ok {
		if t == type10GBaseT && cage != "" {
			return cage
		}
		return t
	}
	return defaultType
}
