package mapping

import (
	"cmp"
	"log/slog"
	"regexp"
	"slices"
	"strings"

	"github.com/netboxlabs/diode-sdk-go/diode"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// mappingRow is one walked row and the mapping entry that maps it.
type mappingRow struct {
	index  ObjectIDIndex
	values map[ObjectIDIndex]*ObjectIDValue
	entry  *Entry
}

// interfaceNameSources returns an interface row's ifDescr and ifName, the two
// columns its name is chosen from. Where several OIDs feed one column, the
// smallest wins, as in InterfaceMapper.Map, which reads keys in reverse order.
func interfaceNameSources(values map[ObjectIDIndex]*ObjectIDValue, entry *Entry) (ifDescr, ifName string) {
	var descrKey, nameKey ObjectIDIndex
	for objectID, value := range values {
		for _, e := range entry.MappingEntries {
			var key *ObjectIDIndex
			switch e.Field {
			case "name":
				key = &descrKey
			case "name_alternate":
				key = &nameKey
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
			if e.Field == "name" {
				ifDescr = trimSNMPString(value.Value)
			} else {
				ifName = trimSNMPString(value.Value)
			}
		}
	}
	return ifDescr, ifName
}

// nameRepeatedInterfaces finds, with the auto name source, the interfaces of
// the target that would be sent under one name, which NetBox would merge into
// one interface, and names a group by ifName when its ifNames are all set and
// none is another interface's name. A group whose name an exclusion pattern
// matches keeps it, so it stays excluded. It runs before a stack is split into
// member devices, so on a stack every member's interfaces count.
func (m *ObjectIDMapper) nameRepeatedInterfaces(rows []mappingRow) {
	type candidate struct {
		index        ObjectIDIndex
		name, ifName string
	}
	groups := map[string][]candidate{}
	for _, row := range rows {
		mapper, ok := row.entry.Mapper.(*InterfaceMapper)
		if !ok || mapper.nameSource != config.InterfaceNameSourceAuto {
			continue
		}
		ifDescr, ifName := interfaceNameSources(row.values, row.entry)
		name := resolveInterfaceName(mapper.nameSource, ifDescr, ifName)
		if name == "" {
			continue
		}
		groups[name] = append(groups[name], candidate{index: row.index, name: name, ifName: ifName})
	}

	byIfName := map[string]bool{}
	for name, group := range groups {
		if len(group) > 1 && !m.excludedName(name) && !slices.ContainsFunc(group, func(c candidate) bool {
			return c.ifName == "" || c.ifName == DefaultInterfaceName
		}) {
			byIfName[name] = true
		}
	}
	// A group whose ifName meets any other interface's name keeps its own.
	// Dropping it frees nothing and can block another, so repeat until no
	// group is dropped.
	for dropped := true; dropped; {
		dropped = false
		sent := map[string]int{}
		for name, group := range groups {
			for _, c := range group {
				if byIfName[name] {
					sent[c.ifName]++
				} else {
					sent[c.name]++
				}
			}
		}
		for name := range byIfName {
			if slices.ContainsFunc(groups[name], func(c candidate) bool { return sent[c.ifName] > 1 }) {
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
