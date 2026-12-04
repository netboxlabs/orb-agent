package mapping

import (
	"cmp"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/netboxlabs/diode-sdk-go/diode"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// mappingRow is one walked row and the mapping entry that maps it.
type mappingRow struct {
	index  ObjectIDIndex
	values map[ObjectIDIndex]*ObjectIDValue
	entry  *Entry
}

// interfaceColumns returns an interface row's ifDescr, ifName and ifType, the
// columns the name it is sent under is chosen from. Where several OIDs feed one
// column, the smallest wins, as in InterfaceMapper.Map, which reads keys in
// reverse order.
func interfaceColumns(values map[ObjectIDIndex]*ObjectIDValue, entry *Entry) (ifDescr, ifName, ifType string) {
	var descrKey, nameKey, typeKey ObjectIDIndex
	for objectID, value := range values {
		for _, e := range entry.MappingEntries {
			var key *ObjectIDIndex
			var column *string
			switch e.Field {
			case "name":
				key, column = &descrKey, &ifDescr
			case "name_alternate":
				key, column = &nameKey, &ifName
			case "type":
				key, column = &typeKey, &ifType
			default:
				continue
			}
			oid := string(objectID)
			if oid != e.OID && !strings.HasPrefix(oid, e.OID+".") {
				continue
			}
			if *key != "" && *key < objectID {
				continue
			}
			*key = objectID
			if e.Field == "type" {
				*column = value.Value
			} else {
				*column = trimSNMPString(value.Value)
			}
		}
	}
	return ifDescr, ifName, ifType
}

// nameRepeatedInterfaces finds, with the auto name source, the interfaces of
// the target that would be sent under one name, which NetBox would merge into
// one interface, and names a group by ifName when its ifNames are all set and
// none is another interface's name in any case. Names are compared as they are
// sent, after vlan_interface_name_prefix. A group whose name an exclusion
// pattern matches keeps it, so it stays excluded. It runs before a stack is
// split into member devices, so on a stack every member's interfaces count.
func (m *ObjectIDMapper) nameRepeatedInterfaces(rows []mappingRow) {
	type candidate struct {
		index        ObjectIDIndex
		name, ifName string
	}
	prefix := ""
	if m.defaults != nil {
		prefix = m.defaults.VlanInterfaceNamePrefix
	}
	groups := map[string][]candidate{}
	for _, row := range rows {
		mapper, ok := row.entry.Mapper.(*InterfaceMapper)
		if !ok || mapper.nameSource != config.InterfaceNameSourceAuto {
			continue
		}
		ifDescr, ifName, ifType := interfaceColumns(row.values, row.entry)
		name := vlanInterfaceName(row.index, resolveInterfaceName(mapper.nameSource, ifDescr, ifName), ifType, prefix)
		if name == "" {
			continue
		}
		groups[name] = append(groups[name], candidate{
			index: row.index, name: name, ifName: vlanInterfaceName(row.index, ifName, ifType, prefix),
		})
	}

	// A name that is not valid UTF-8 would keep the target from being ingested.
	byIfName := map[string]bool{}
	for name, group := range groups {
		if len(group) > 1 && !m.excludedName(name) && !slices.ContainsFunc(group, func(c candidate) bool {
			return c.ifName == "" || c.ifName == DefaultInterfaceName || !utf8.ValidString(c.ifName)
		}) {
			byIfName[name] = true
		}
	}
	// A group whose ifName meets any other interface's name keeps its own,
	// and so does every group that meets one in the same pass, whatever the
	// order. A group that keeps its name can block another, so repeat until
	// no group is dropped. Names are compared in any case, as VLAN interfaces
	// are left out on a near-duplicate.
	for dropped := true; dropped; {
		dropped = false
		sent := map[string]int{}
		for name, group := range groups {
			for _, c := range group {
				if byIfName[name] {
					sent[strings.ToLower(c.ifName)]++
				} else {
					sent[strings.ToLower(c.name)]++
				}
			}
		}
		for name := range byIfName {
			if slices.ContainsFunc(groups[name], func(c candidate) bool { return sent[strings.ToLower(c.ifName)] > 1 }) {
				delete(byIfName, name)
				dropped = true
			}
		}
	}

	names := make([]string, 0, len(byIfName))
	for name := range byIfName {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if m.registry.namedByIfName == nil {
			m.registry.namedByIfName = map[ObjectIDIndex]struct{}{}
		}
		for _, c := range groups[name] {
			m.registry.namedByIfName[c.index] = struct{}{}
		}
		m.logger.Info("interface: interfaces share one name, so each is named by its ifName",
			"name", name, "count", len(groups[name]))
	}
}

// excludedName reports whether an interface exclusion pattern matches name.
func (m *ObjectIDMapper) excludedName(name string) bool {
	return slices.ContainsFunc(m.excludePatterns, func(p *regexp.Regexp) bool { return p.MatchString(name) })
}

// ReportMergedInterfaces warns, for each device, about the interfaces sent
// under one name, which NetBox merges into one interface. It reads the names
// the run sends, so it runs after a stack is split into member devices.
func ReportMergedInterfaces(entities []diode.Entity, logger *slog.Logger) {
	type key struct {
		device *diode.Device
		name   string
	}
	seen := map[*diode.Interface]bool{}
	count := map[key]int{}
	add := func(iface *diode.Interface) {
		if iface == nil || iface.Name == nil || *iface.Name == "" || seen[iface] {
			return
		}
		seen[iface] = true
		count[key{iface.Device, *iface.Name}]++
	}
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.Interface:
			add(v)
		case *diode.IPAddress:
			if iface, ok := v.AssignedObject.(*diode.Interface); ok {
				add(iface)
			}
		}
	}
	type merged struct {
		device, name string
		count        int
	}
	var out []merged
	for k, n := range count {
		if n < 2 {
			continue
		}
		device := ""
		if k.device != nil && k.device.Name != nil {
			device = *k.device.Name
		}
		out = append(out, merged{device, k.name, n})
	}
	slices.SortFunc(out, func(a, b merged) int {
		return cmp.Or(cmp.Compare(a.device, b.device), cmp.Compare(a.name, b.name))
	})
	for _, k := range out {
		logger.Warn("interface: interfaces share one name on the device, so NetBox merges them into one",
			"device", k.device, "name", k.name, "count", k.count)
	}
}
