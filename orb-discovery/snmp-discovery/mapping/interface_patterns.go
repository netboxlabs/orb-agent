package mapping

import "github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"

// DefaultInterfacePatterns provides vendor-agnostic interface type detection
// Covers 80-90% of common deployments across major vendors
// Ordered by specificity (most specific first within each vendor)
var DefaultInterfacePatterns = []config.InterfacePattern{
	// Cisco IOS/IOS-XE - High-Speed Interfaces. The name must reach a digit
	// after the prefix, optionally past one space, so that words that merely
	// start with the same letters ("Team_1G", "Forward VLAN") are not
	// read as ports.
	{Match: `^(HundredGig(E|abitEthernet)|Hu)\s?\d\S*`, Type: "100gbase-x-qsfp28"},
	{Match: `^(FourHundredGig(E|abitEthernet)|Fou)\s?\d\S*`, Type: "400gbase-x-qsfpdd"},
	{Match: `^(TwoHundredGig(E|abitEthernet)|TwoH)\s?\d\S*`, Type: "200gbase-x-qsfp56"},
	{Match: `^(FiftyGig(E|abitEthernet)|Fif)\s?\d\S*`, Type: "50gbase-x-sfp56"},
	{Match: `^(FortyGig(E|abitEthernet)|Fo)\s?\d\S*`, Type: "40gbase-x-qsfpp"},
	{Match: `^(TwentyFiveGig(E|abitEthernet)|Twenty-FiveGig(E|abitEthernet)|Twe)\s?\d\S*`, Type: "25gbase-x-sfp28"},
	{Match: `^(TenGig(E|abitEthernet)?|TenGi|Ten-GigabitEthernet|Te)\s?\d\S*`, Type: "10gbase-x-sfpp"},
	{Match: `^(FiveGig(E|abitEthernet)|Fi)\s?\d\S*`, Type: "5gbase-t"},
	{Match: `^(TwoGig(E|abitEthernet)|Tw)\s?\d\S*`, Type: "2.5gbase-t"},

	// Cisco IOS/IOS-XE - Standard Interfaces
	{Match: `^(GigabitEthernet|Gi)\s?\d+`, Type: "1000base-t"},
	{Match: `^(FastEthernet|Fa)\s?\d+`, Type: "100base-tx"},

	// Juniper JunOS - Physical Interfaces
	{Match: `^et-\d+/\d+/\d+`, Type: "40gbase-x-qsfpp"}, // Can be 40G or 100G
	{Match: `^xe-\d+/\d+/\d+`, Type: "10gbase-x-sfpp"},
	{Match: `^ge-\d+/\d+/\d+`, Type: "1000base-t"},

	// Nokia SR OS
	{Match: `^ethernet-\d+/\d+`, Type: "1000base-t"},

	// LAG/Port-Channel (Cross-vendor)
	{Match: `^(Port-channel|port-channel|Po)\d+`, Type: "lag"},
	{Match: `^ae\d+`, Type: "lag"},           // Juniper
	{Match: `^Bundle-Ether\d+`, Type: "lag"}, // Cisco IOS-XR
	// These match whole names only: a layer stacked on a LAG starts with the
	// LAG's name too ("Eth-Trunk1-mpls").
	{Match: `^(?i:port-?channel|lagg?|trk|bond|eth-trunk|aggregateport|link[ -]aggregat(e|ion))[ -]?\d+(/\d+)?$`, Type: "lag"},
	{Match: `^((po|ch|sa|Ag|BUNDLE-)\d+|peerlink)$`, Type: "lag"},

	// Loopback Interfaces (Virtual)
	{Match: `^Loopback\d+`, Type: "virtual"}, // Cisco/Arista
	{Match: `^lo\d*$`, Type: "virtual"},      // Juniper/Linux

	// VLAN/SVI Interfaces (Virtual)
	{Match: `^Vlan\d+`, Type: "virtual"},   // Cisco/Arista
	{Match: `^vlan\.\d+`, Type: "virtual"}, // Juniper
	{Match: `^irb$`, Type: "virtual"},      // Juniper IRB

	// Tunnel Interfaces (Virtual)
	{Match: `^Tunnel\d+`, Type: "virtual"}, // Cisco

	// Management Interfaces
	{Match: `^(Management|mgmt)\d+`, Type: "1000base-t"}, // Cisco/Arista
	{Match: `^(fxp|em)\d+`, Type: "1000base-t"},          // Juniper

	// Cumulus Linux Switch Ports
	{Match: `^swp\d+`, Type: "1000base-t"},

	// Generic Linux Ethernet
	{Match: `^(eth|ens|enp)\d+`, Type: "1000base-t"},
}

// builtinMinRateMbps is the slowest rate, in Mbps, that a built-in pattern's
// names state, keyed by the pattern's Match. A port is typed at least at this
// rate when it reports a lower speed. Names that state no rate (eth, swp,
// et-, management ports) have no entry, and user patterns never carry one.
var builtinMinRateMbps = map[string]int64{
	`^(HundredGig(E|abitEthernet)|Hu)\s?\d\S*`:                                    100000,
	`^(FourHundredGig(E|abitEthernet)|Fou)\s?\d\S*`:                               400000,
	`^(TwoHundredGig(E|abitEthernet)|TwoH)\s?\d\S*`:                               200000,
	`^(FiftyGig(E|abitEthernet)|Fif)\s?\d\S*`:                                     50000,
	`^(FortyGig(E|abitEthernet)|Fo)\s?\d\S*`:                                      40000,
	`^(TwentyFiveGig(E|abitEthernet)|Twenty-FiveGig(E|abitEthernet)|Twe)\s?\d\S*`: 25000,
	`^(TenGig(E|abitEthernet)?|TenGi|Ten-GigabitEthernet|Te)\s?\d\S*`:             10000,
	`^(FiveGig(E|abitEthernet)|Fi)\s?\d\S*`:                                       5000,
	`^(TwoGig(E|abitEthernet)|Tw)\s?\d\S*`:                                        2500,
	`^(GigabitEthernet|Gi)\s?\d+`:                                                 1000,
	`^(FastEthernet|Fa)\s?\d+`:                                                    100,
	`^xe-\d+/\d+/\d+`:                                                             10000,
	`^ge-\d+/\d+/\d+`:                                                             1000,
}
