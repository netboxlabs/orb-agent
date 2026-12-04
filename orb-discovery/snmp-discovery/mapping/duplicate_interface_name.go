package mapping

import (
	"slices"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// mappingRow is one walked row and the mapping entry that maps it.
type mappingRow struct {
	index  ObjectIDIndex
	values map[ObjectIDIndex]*ObjectIDValue
	entry  *Entry
}

// interfaceNameSources returns an interface row's ifDescr and ifName, the two
// columns its name is chosen from. Keys are read in reverse order, as
// InterfaceMapper.Map reads the row's other columns.
func interfaceNameSources(values map[ObjectIDIndex]*ObjectIDValue, entry *Entry) (ifDescr, ifName string) {
	keys := make([]ObjectIDIndex, 0, len(values))
	for objectID := range values {
		keys = append(keys, objectID)
	}
	slices.Sort(keys)
	slices.Reverse(keys)
	for _, objectID := range keys {
		for _, e := range entry.MappingEntries {
			if !objectID.HasParent(e.OID) {
				continue
			}
			switch e.Field {
			case "name":
				ifDescr = trimSNMPString(values[objectID].Value)
			case "name_alternate":
				ifName = trimSNMPString(values[objectID].Value)
			}
		}
	}
	return ifDescr, ifName
}

// nameRepeatedInterfaces finds the interfaces of the target that would be sent
// under one name, which NetBox would merge into one interface. With the auto
// name source, a group whose ifNames are all set and name no other interface
// of the target is named by ifName instead. Every other group is sent as it
// is, with a warning. It runs before a stack is split into member devices, so
// on a stack every member's interfaces count.
func (m *ObjectIDMapper) nameRepeatedInterfaces(rows []mappingRow) {
	type candidate struct {
		index        ObjectIDIndex
		name, ifName string
	}
	var source string
	groups := map[string][]candidate{}
	for _, row := range rows {
		mapper, ok := row.entry.Mapper.(*InterfaceMapper)
		if !ok {
			continue
		}
		source = mapper.nameSource
		ifDescr, ifName := interfaceNameSources(row.values, row.entry)
		name := resolveInterfaceName(source, ifDescr, ifName)
		if name == "" {
			continue
		}
		groups[name] = append(groups[name], candidate{index: row.index, name: name, ifName: ifName})
	}

	byIfName := map[string]bool{}
	if source == config.InterfaceNameSourceAuto {
		for name, group := range groups {
			if len(group) > 1 && !slices.ContainsFunc(group, func(c candidate) bool {
				return c.ifName == "" || c.ifName == DefaultInterfaceName
			}) {
				byIfName[name] = true
			}
		}
		// A group whose ifName meets any other interface's name keeps its
		// own. Dropping it frees nothing and can block another, so repeat
		// until no group is dropped.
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
	}

	names := make([]string, 0, len(groups))
	for name, group := range groups {
		if len(group) > 1 {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		group := groups[name]
		if !byIfName[name] {
			m.logger.Warn("interface: interfaces share one name, so NetBox merges them into one",
				"name", name, "count", len(group), "interface_name_source", source)
			continue
		}
		if m.registry.namedByIfName == nil {
			m.registry.namedByIfName = map[ObjectIDIndex]struct{}{}
		}
		for _, c := range group {
			m.registry.namedByIfName[c.index] = struct{}{}
		}
		m.logger.Info("interface: interfaces share one ifDescr, so each is named by its ifName",
			"ifDescr", name, "count", len(group))
	}
}
