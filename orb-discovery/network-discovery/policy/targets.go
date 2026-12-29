package policy

import (
	"net/netip"
	"strings"
)

// ipv6LinkLocal is fe80::/10.
var ipv6LinkLocal = netip.MustParsePrefix("fe80::/10")

// splitTargetsByFamily splits targets into the ones nmap scans over IPv4 and
// the ones it scans with -6, keeping their order. Only an IPv6 address or
// subnet has a colon; hostnames and ranges stay with IPv4.
func splitTargetsByFamily(targets []string) (ipv4, ipv6 []string) {
	for _, target := range targets {
		if strings.Contains(target, ":") {
			ipv6 = append(ipv6, target)
		} else {
			ipv4 = append(ipv4, target)
		}
	}
	return ipv4, ipv6
}

// isIPv6LinkLocal reports whether addr, with or without a zone, is an IPv6
// link-local address.
func isIPv6LinkLocal(addr string) bool {
	ip, err := netip.ParseAddr(addr)
	if err != nil || !ip.Is6() || ip.Is4In6() {
		return false
	}
	return ipv6LinkLocal.Contains(ip.WithZone(""))
}

// withoutZone drops an IPv6 address's zone (fe80::1%eth0 → fe80::1): NetBox
// stores an address without one.
func withoutZone(addr string) string {
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		return addr[:i]
	}
	return addr
}
