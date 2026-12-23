package mapping

import (
	"log/slog"
	"net"
	"sort"
	"strings"

	"github.com/netboxlabs/diode-sdk-go/diode"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/data"
)

// DerivePrefixes derives Prefix entities from the discovered IP addresses
// (the network of each address/len), matching device-discovery's behavior.
// One Prefix is emitted per unique (network, VRF) pair, sorted for
// deterministic output.
//
// Host prefixes (/32, /128) and IPv6 link-locals (fe80::/10) are skipped:
// the former only restates an address that is already emitted as an
// IPAddress, and the latter is per-link and not globally meaningful. A host
// address's IPAddress entity is untouched, so it stays documented — only the
// derived Prefix is dropped. An IPv6 link-local reaches this pass only with
// emit_ipv6_link_local_addresses, as the IP address mapper drops it
// otherwise. Host prefixes can be opted back in with emit_host_prefixes;
// link-local prefixes cannot, by design.
//
// The prefix VRF follows device-discovery's precedence: an IP whose
// address was attached to a DISCOVERED VRF (vrfByAddress, produced by
// AttachVrfs, or vrfByIP for addresses that carry their own VRF, such as
// one address in two F5 route domains) carries that VRF onto its prefix;
// every other prefix gets the defaults.prefix vrf / vrf_ipv4 / vrf_ipv6
// resolution for its family. Note the prefix defaults are deliberately
// independent of the ip_address ones.
//
// The prefix VLAN is corroborated rather than derived: sviVlanByIfIndex
// (produced by ResolveSviVlans, keyed by ifIndex) and ifIndexByIface
// (mapper.InterfacesByIfIndex) are only consulted when
// options.PrefixVlanMode is "svi-name", and even then a prefix is
// only tagged when every contributing address resolves to the SAME
// VLAN. Any disagreement, or any contributing address with no VLAN,
// leaves the prefix untagged — see the vote accumulation below for why
// that check must span every address. The warning is reserved for a
// prefix at least one address proposed a VLAN for: a prefix no address
// proposed one for is an ordinary routed subnet, not a contest.
func DerivePrefixes(
	entities []diode.Entity,
	vrfByAddress map[string]*diode.VRF,
	vrfByIP map[*diode.IPAddress]*diode.VRF,
	sviVlanByIfIndex map[int]*diode.VLAN,
	ifIndexByIface map[*diode.Interface]int,
	defaults *config.Defaults,
	options *config.Options,
	logger *slog.Logger,
) []diode.Entity {
	type prefixSeed struct {
		network string
		vrf     *diode.VRF
	}
	seen := make(map[string]prefixSeed)
	// Candidate VLANs per prefix key. A prefix is only associated when
	// every address that formed it agrees, so this must be collected
	// across ALL contributing addresses before the first-wins collapse
	// below picks the surviving prefixSeed. Collecting only for the
	// first address per key would make the association depend on Go map
	// iteration order and flap between polls.
	// proposed counts the contributors that actually named a VLAN, which
	// is what separates a genuine disagreement from the ordinary case: on
	// an L3 switch with one SVI and many routed subnets, most prefixes
	// have no proposer at all and must be withheld silently.
	type vlanVote struct {
		vlan     *diode.VLAN
		conflict bool
		total    int
		proposed int
	}
	votes := make(map[string]*vlanVote)
	corroborateVlan := options.PrefixVlanMode() == "svi-name" && len(sviVlanByIfIndex) > 0
	warnedNamelessVrf := false
	for _, e := range entities {
		ip, ok := e.(*diode.IPAddress)
		if !ok || ip.Address == nil {
			continue
		}
		addr := *ip.Address
		// IPv4-mapped IPv6 addresses are deliberately preserved in their
		// ::ffff: textual form upstream (RFC 4001 addrType=2), but
		// net.ParseCIDR reclassifies them to dotted-quad — the derived
		// "prefix" would be an IPv4 object that isn't even the NetBox
		// parent of its own (IPv6) address. Skip them.
		if strings.HasPrefix(strings.ToLower(addr), "::ffff:") {
			logger.Debug("prefix: skipping IPv4-mapped IPv6 address", "address", addr)
			continue
		}
		addrIP, network, err := net.ParseCIDR(addr)
		if err != nil {
			logger.Debug("prefix: unparseable IP address, skipping", "address", addr)
			continue
		}
		ones, bits := network.Mask.Size()
		// A zero-length mask comes from agent quirks (ipAdEntNetMask
		// 0.0.0.0 on loopback/unnumbered rows) — no SNMP-discovered
		// subnet can legitimately be the default route, and ingesting
		// 0.0.0.0/0 or ::/0 would parent the entire IPAM tree.
		if ones == 0 {
			logger.Debug("prefix: skipping zero-length network", "address", addr)
			continue
		}
		// IPv6 link-locals are per-link and not globally meaningful, so a
		// prefix per fe80:: address is churn.
		//
		// Judged on the ADDRESS, not the masked network. A mask of /8 or
		// wider moves the network out of the fe80::/10 bit pattern —
		// fe80::1/8 masks to fe00:: and fe80::1/1 to 8000:: — so testing
		// network.IP emitted a colossal container prefix for an address
		// that is plainly link-local. Agents do report nonsense masks;
		// that is why the zero-length guard above exists.
		//
		// Deliberately NOT gated on emit_host_prefixes: an fe80::x/128 is
		// a link-local that happens to carry host length, not a loopback
		// an operator wants tracked, so opting in to host prefixes must
		// not resurrect it. Gated on the family instead, because
		// IsLinkLocalUnicast also covers IPv4 169.254.0.0/16, an ordinary
		// network by mask that stays in scope.
		if addrIP.To4() == nil && addrIP.IsLinkLocalUnicast() {
			logger.Debug("prefix: skipping IPv6 link-local", "address", addr)
			continue
		}
		// A host prefix (/32, /128) only restates the address, which is
		// already emitted as an IPAddress entity — the derived prefix is a
		// duplicate of it under a different object type. Rows with no
		// usable mask also land here, so this covers those too. Operators
		// who track loopback /32s as prefixes can opt back in.
		if ones == bits && !options.HostPrefixEmissionEnabled() {
			logger.Debug("prefix: skipping host prefix", "address", addr)
			continue
		}
		family := "ipv4"
		if strings.Contains(addr, ":") {
			family = "ipv6"
		}
		vrf := vrfByIP[ip]
		if vrf == nil {
			vrf = vrfByAddress[addr]
		}
		if vrf == nil && defaults != nil {
			var misconfigured bool
			vrf, misconfigured = prefixDefaultsVrf(&defaults.Prefix, family)
			if misconfigured && !warnedNamelessVrf {
				warnedNamelessVrf = true
				logger.Warn(
					"prefix VRF defaults dropped: name is empty but other VRF fields are set; " +
						"set defaults.prefix.vrf.name (or the vrf_ipv4 / vrf_ipv6 override's name) " +
						"to enable VRF emission on derived prefixes. " +
						"Logged once per target per discovery run.",
				)
			}
		}
		key := network.String() + "\x00" + vrfKey(vrf)
		// Vote accumulation happens for EVERY contributing address, not
		// only the one that wins the seen[key] first-wins guard below —
		// see the vlanVote doc comment above for why that ordering
		// matters.
		if corroborateVlan {
			var cand *diode.VLAN
			if iface, ok := ip.AssignedObject.(*diode.Interface); ok && iface != nil {
				if idx, known := ifIndexByIface[iface]; known {
					cand = sviVlanByIfIndex[idx]
				}
			}
			v := votes[key]
			if v == nil {
				v = &vlanVote{}
				votes[key] = v
			}
			v.total++
			if cand != nil {
				v.proposed++
			}
			switch {
			case cand == nil:
				v.conflict = true
			case v.vlan == nil && !v.conflict:
				v.vlan = cand
			case v.vlan != cand:
				v.conflict = true
			}
		}
		if _, dup := seen[key]; !dup {
			seen[key] = prefixSeed{network: network.String(), vrf: vrf}
		}
	}
	if len(seen) == 0 {
		return nil
	}

	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	prefixes := make([]diode.Entity, 0, len(seen))
	for _, k := range keys {
		seed := seen[k]
		network := seed.network
		prefix := &diode.Prefix{Prefix: &network, Vrf: seed.vrf}
		if v := votes[k]; v != nil {
			switch {
			case !v.conflict && v.vlan != nil:
				prefix.Vlan = v.vlan
			case v.proposed > 0:
				// Withheld despite a proposal: the contributors disagree,
				// or some proposed while others had no resolvable VLAN.
				logger.Warn("prefix vlan: contested or partial VLAN attribution; emitting no vlan",
					"prefix", network,
					"contributing_addresses", v.total,
					"proposing_addresses", v.proposed)
			}
		}
		applyPrefixDefaults(prefix, defaults, options)
		prefixes = append(prefixes, prefix)
	}
	return prefixes
}

// prefixDefaultsVrf builds the defaults-derived VRF for a family, or nil.
// Mirrors the ip_address defaults semantics: a nameless resolution emits
// nothing; the second return flags that misconfiguration (sub-fields set
// but no name) so the caller can warn — the IP-side warning covers only
// the defaults.ip_address knobs.
func prefixDefaultsVrf(d *config.PrefixDefaults, family string) (*diode.VRF, bool) {
	params, _ := d.VrfForFamily(family)
	if params.Name == "" {
		return nil, !params.IsZero()
	}
	return diodeVrf(params), false
}

// vrfKey returns a stable dedupe key component for a VRF reference, keyed the
// way the plugin resolves the VRF. Its matchers for ipam.vrf are, in precedence
// order:
//
//	logical_vrf_name_no_tenant      name          rd IS NULL, tenant IS NULL
//	logical_vrf_name_within_tenant  name, tenant  rd IS NULL, tenant NOT NULL
//	unique_rd                       rd            always
//
// Both name matchers are conditional on rd being NULL, so an rd-bearing VRF is
// resolved by its rd alone: two VRFs carrying one rd under different names are
// one record. Keying on the name+rd pair split them, which emitted two Prefix
// entities for a single object and, worse, split the VLAN vote so each half
// could be unanimous on its own while the object ended up with one of them.
//
// Without an rd the tenant joins the name. Its group is part of it too: a
// grouped and an ungrouped tenant of one name can be two NetBox tenants.
//
// The "rd" / "name" tag keeps the two key spaces apart. NUL cannot appear in a
// decoded VRF name, since the index decoder rejects control characters.
func vrfKey(vrf *diode.VRF) string {
	if vrf == nil || vrf.Name == nil {
		return ""
	}
	if vrf.Rd != nil && *vrf.Rd != "" {
		return "rd\x00" + *vrf.Rd
	}
	key := "name\x00" + *vrf.Name
	if vrf.Tenant != nil {
		key += "\x00" + vrf.Tenant.GetName()
		if vrf.Tenant.Group != nil {
			key += "\x00" + vrf.Tenant.Group.GetName()
		}
	}
	return key
}

// applyPrefixDefaults applies the defaults.prefix block plus the scope
// resolution to a derived Prefix entity.
func applyPrefixDefaults(prefix *diode.Prefix, defaults *config.Defaults, options *config.Options) {
	if defaults == nil {
		return
	}
	d := defaults.Prefix
	if d.Description != "" {
		desc := d.Description
		prefix.Description = &desc
	}
	if d.Comments != "" {
		comments := d.Comments
		prefix.Comments = &comments
	}
	if d.Role != "" {
		role := d.Role
		prefix.Role = &diode.Role{Name: &role}
	}
	if tenant := diodeTenant(d.Tenant); tenant != nil {
		prefix.Tenant = tenant
	}
	var tags []*diode.Tag
	for _, t := range d.Tags {
		tagName := t
		tags = append(tags, &diode.Tag{Name: &tagName})
	}
	for _, t := range defaults.Tags {
		tagName := t
		tags = append(tags, &diode.Tag{Name: &tagName})
	}
	if len(tags) > 0 {
		prefix.Tags = tags
	}
	applyPrefixScope(prefix, defaults, options)
}

// applyPrefixScope sets the Prefix scope. Explicit
// defaults.prefix.scope_* wins (location over site, being more specific);
// otherwise, when the propagate_defaults_to_prefix_scope option is on,
// defaults.site / defaults.location cascade in. A location read from an OID
// does not: it is each device's own, while a prefix, such as a management
// subnet, can be shared by devices in different locations, so the prefix
// takes the site. NetBox Locations are unique within their parent site, so a
// Location scope carries the site when one is known.
func applyPrefixScope(prefix *diode.Prefix, defaults *config.Defaults, options *config.Options) {
	scopeSite := defaults.Prefix.ScopeSite
	scopeLocation := defaults.Prefix.ScopeLocation
	anyExplicit := scopeSite != "" || scopeLocation != ""
	if !anyExplicit && options.PrefixScopeCascadeEnabled() {
		scopeSite = defaults.Site
		if !data.IsOIDReference(defaults.Location) {
			scopeLocation = defaults.Location
		}
	}
	if scopeLocation != "" {
		loc := &diode.Location{Name: &scopeLocation}
		if scopeSite != "" {
			site := scopeSite
			loc.Site = &diode.Site{Name: &site}
		}
		prefix.Scope = loc
		return
	}
	if scopeSite != "" {
		site := scopeSite
		prefix.Scope = &diode.Site{Name: &site}
	}
}
