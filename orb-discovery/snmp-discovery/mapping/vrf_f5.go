package mapping

import (
	"encoding/binary"
	"log/slog"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/netboxlabs/diode-sdk-go/diode"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// F5-BIGIP-SYSTEM-MIB sysSelfIpTable columns, indexed by the self IP's full
// path. BIG-IP lists only route domain 0 addresses in IP-MIB; this table
// carries the others, with the route domain id after the address bytes.
const (
	oidF5SelfIPAddrType   = "1.3.6.1.4.1.3375.2.1.2.8.1.2.1.1"
	oidF5SelfIPAddr       = "1.3.6.1.4.1.3375.2.1.2.8.1.2.1.2"
	oidF5SelfIPNetmask    = "1.3.6.1.4.1.3375.2.1.2.8.1.2.1.4"
	oidF5SelfIPIsFloating = "1.3.6.1.4.1.3375.2.1.2.8.1.2.1.6"
	oidF5SelfIPVlanName   = "1.3.6.1.4.1.3375.2.1.2.8.1.2.1.7"
)

// InetAddressType values. The zoned ones carry the route domain id.
const (
	inetAddressIPv4  = 1
	inetAddressIPv6  = 2
	inetAddressIPv4z = 3
	inetAddressIPv6z = 4
)

type f5SelfIPRow struct {
	addrType      int
	addr          []byte
	mask          []byte
	floating      bool
	floatingKnown bool
	vlan          string
}

// TranslateF5RouteDomains emits the F5 self IPs that sit in a non-zero route
// domain, each in a VRF named rd<N> for its route domain and assigned to the
// interface named like its VLAN. Route domain 0 rows are left to IP-MIB, and
// floating self IPs are skipped: both units of an HA pair report them. It
// returns the IP addresses followed by the VRFs, and each address's VRF.
//
// inRun tells whether the run sends an interface. A self IP on an interface
// an exclude pattern removed is left out with it, like its IP-MIB addresses;
// one on an interface left out for another reason is sent unassigned.
func TranslateF5RouteDomains(
	oids ObjectIDValueMap,
	ifIndexByIface map[*diode.Interface]int,
	inRun func(iface *diode.Interface) (sent, excluded bool),
	defaults *config.Defaults,
	logger *slog.Logger,
) ([]diode.Entity, map[*diode.IPAddress]*diode.VRF) {
	rows := collectF5SelfIPRows(oids)
	if len(rows) == 0 {
		return nil, nil
	}
	indexes := make([]string, 0, len(rows))
	for idx := range rows {
		indexes = append(indexes, idx)
	}
	sort.Strings(indexes)

	ifacesByName := f5InterfacesByName(oids, ifIndexByIface)
	ipMapper := NewIPAddressMapper(logger)
	vrfByRouteDomain := make(map[uint32]*diode.VRF)
	vrfByIP := make(map[*diode.IPAddress]*diode.VRF)
	seen := make(map[string]bool)
	var ips []diode.Entity

	for _, idx := range indexes {
		row := rows[idx]
		// A row whose flag did not come back may be floating, and both
		// units of an HA pair report a floating self IP.
		if row.floating || !row.floatingKnown {
			logger.Debug("f5: skipping floating self IP, or one whose floating flag did not come back", "index", idx)
			continue
		}
		ip, routeDomain, ok := decodeZonedAddress(row.addrType, row.addr)
		if !ok {
			logger.Debug("f5: skipping malformed self IP", "index", idx)
			continue
		}
		if routeDomain == 0 {
			logger.Debug("f5: route domain 0 self IP left to IP-MIB", "index", idx)
			continue
		}
		hostBits := 8 * len(ip)
		ones, bits := net.IPMask(row.mask).Size()
		if bits != hostBits || ones == 0 {
			logger.Debug("f5: self IP netmask unusable, using host length", "index", idx)
			ones = hostBits
		}
		address := ip.String() + "/" + strconv.Itoa(ones)
		if inThisNetwork(address) || isIPv6LinkLocal(address) {
			logger.Debug("f5: skipping self IP address", "address", address)
			continue
		}
		key := address + "%" + strconv.FormatUint(uint64(routeDomain), 10)
		if seen[key] {
			logger.Debug("f5: skipping duplicate self IP", "address", address, "route_domain", routeDomain)
			continue
		}
		seen[key] = true

		iface, excluded := f5SelfIPInterface(ifacesByName[row.vlan], inRun)
		if excluded {
			logger.Debug("f5: skipping self IP on an excluded interface", "address", address, "vlan", row.vlan)
			continue
		}
		if iface == nil {
			logger.Debug("f5: no single sent interface is named like the self IP's VLAN; leaving it unassigned",
				"address", address, "vlan", row.vlan)
		}

		vrf := vrfByRouteDomain[routeDomain]
		if vrf == nil {
			vrf = f5RouteDomainVrf(routeDomain, defaults)
			vrfByRouteDomain[routeDomain] = vrf
		}
		entity := &diode.IPAddress{Address: &address, Vrf: vrf}
		if iface != nil {
			entity.AssignedObject = iface
		}
		ipMapper.applyDefaults(entity, defaults)
		ips = append(ips, entity)
		vrfByIP[entity] = vrf
	}
	if len(ips) == 0 {
		return nil, nil
	}

	routeDomains := make([]uint32, 0, len(vrfByRouteDomain))
	for rd := range vrfByRouteDomain {
		routeDomains = append(routeDomains, rd)
	}
	sort.Slice(routeDomains, func(i, j int) bool { return routeDomains[i] < routeDomains[j] })
	entities := ips
	for _, rd := range routeDomains {
		entities = append(entities, vrfByRouteDomain[rd])
	}
	return entities, vrfByIP
}

// collectF5SelfIPRows joins the self IP columns by row index.
func collectF5SelfIPRows(oids ObjectIDValueMap) map[string]*f5SelfIPRow {
	rows := make(map[string]*f5SelfIPRow)
	row := func(idx string) *f5SelfIPRow {
		r := rows[idx]
		if r == nil {
			r = &f5SelfIPRow{}
			rows[idx] = r
		}
		return r
	}
	for oid, value := range oids {
		if idx, ok := oidSuffix(oid, oidF5SelfIPAddrType); ok {
			n, err := strconv.Atoi(value.Value)
			if err == nil {
				row(idx).addrType = n
			}
		} else if idx, ok := oidSuffix(oid, oidF5SelfIPAddr); ok {
			row(idx).addr = []byte(value.Value)
		} else if idx, ok := oidSuffix(oid, oidF5SelfIPNetmask); ok {
			row(idx).mask = []byte(value.Value)
		} else if idx, ok := oidSuffix(oid, oidF5SelfIPIsFloating); ok {
			switch value.Value {
			case "1":
				row(idx).floating, row(idx).floatingKnown = true, true
			case "0":
				row(idx).floatingKnown = true
			}
		} else if idx, ok := oidSuffix(oid, oidF5SelfIPVlanName); ok {
			row(idx).vlan = TrimSNMPString(value.Value)
		}
	}
	return rows
}

// decodeZonedAddress splits an ipv4z / ipv6z address into the address and
// its zone, the route domain id. Unzoned types and zone 0 are route domain 0,
// returned as zone 0 with no address; ok is false for a malformed row.
func decodeZonedAddress(addrType int, raw []byte) (net.IP, uint32, bool) {
	var size int
	switch addrType {
	case inetAddressIPv4, inetAddressIPv6:
		return nil, 0, true
	case inetAddressIPv4z:
		size = net.IPv4len
	case inetAddressIPv6z:
		size = net.IPv6len
	default:
		return nil, 0, false
	}
	if len(raw) != size+4 {
		return nil, 0, false
	}
	zone := binary.BigEndian.Uint32(raw[size:])
	if zone == 0 {
		return nil, 0, true
	}
	ip := net.IP(append([]byte(nil), raw[:size]...))
	// An IPv4-mapped address in an ipv6z row would print as IPv4 beside an
	// IPv6 length; neither it nor the unspecified address is a self IP.
	if ip.IsUnspecified() || (addrType == inetAddressIPv6z && ip.To4() != nil) {
		return nil, 0, false
	}
	return ip, zone, true
}

// f5InterfacesByName maps each interface name (ifName, else ifDescr) to the
// walked interfaces that carry it, with nil for an ifIndex the mapper has no
// interface for, so a name is ambiguous whenever two rows carry it.
func f5InterfacesByName(oids ObjectIDValueMap, ifIndexByIface map[*diode.Interface]int) map[string][]*diode.Interface {
	ifaceByIndex := make(map[int]*diode.Interface, len(ifIndexByIface))
	for iface, idx := range ifIndexByIface {
		ifaceByIndex[idx] = iface
	}
	names := make(map[int]string)
	descrs := make(map[int]string)
	for oid, value := range oids {
		if suffix, ok := oidSuffix(oid, strings.TrimSuffix(oidIfName, ".")); ok {
			if idx, err := strconv.Atoi(suffix); err == nil {
				names[idx] = TrimSNMPString(value.Value)
			}
		} else if suffix, ok := oidSuffix(oid, strings.TrimSuffix(oidIfDescr, ".")); ok {
			if idx, err := strconv.Atoi(suffix); err == nil {
				descrs[idx] = TrimSNMPString(value.Value)
			}
		}
	}
	for idx, descr := range descrs {
		if names[idx] == "" {
			names[idx] = descr
		}
	}
	out := make(map[string][]*diode.Interface)
	for idx, name := range names {
		if name != "" {
			out[name] = append(out[name], ifaceByIndex[idx])
		}
	}
	return out
}

// f5SelfIPInterface picks the interface for a self IP among those named like
// its VLAN: the only one, when the run sends it. excluded is true when an
// exclude pattern removed every one of them, which takes the self IP out too,
// as it does an interface's IP-MIB addresses.
func f5SelfIPInterface(
	candidates []*diode.Interface, inRun func(*diode.Interface) (sent, excluded bool),
) (*diode.Interface, bool) {
	allExcluded := len(candidates) > 0
	var sent *diode.Interface
	for _, iface := range candidates {
		if iface == nil {
			allExcluded = false
			continue
		}
		isSent, isExcluded := inRun(iface)
		if !isExcluded {
			allExcluded = false
		}
		if isSent {
			sent = iface
		}
	}
	if allExcluded {
		return nil, true
	}
	if len(candidates) != 1 {
		return nil, false
	}
	return sent, false
}

func f5RouteDomainVrf(routeDomain uint32, defaults *config.Defaults) *diode.VRF {
	name := "rd" + strconv.FormatUint(uint64(routeDomain), 10)
	return &diode.VRF{Name: &name, Tags: vrfDefaultTags(defaults)}
}
