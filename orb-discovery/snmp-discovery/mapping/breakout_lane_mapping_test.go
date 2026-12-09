package mapping_test

import (
	"io"
	"log/slog"
	"strconv"
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/mapping"
)

// speedIface is one ifTable row with its ifHighSpeed in Mbps.
type speedIface struct {
	iface
	highSpeed int
}

// mapSpeedIfaces maps rows and returns each sent interface's type by name.
func mapSpeedIfaces(t *testing.T, defaults config.Defaults, opts config.Options, rows []speedIface) map[string]string {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	entries := vlanIfaceEntries()
	entries[0].MappingEntries = append(entries[0].MappingEntries,
		config.MappingEntry{OID: ".1.3.6.1.2.1.31.1.1.1.15", Entity: "interface", Field: "highSpeed"})
	objectIDs := mapping.ObjectIDValueMap{}
	for _, r := range rows {
		r.rows(objectIDs)
		objectIDs[".1.3.6.1.2.1.31.1.1.1.15."+strconv.Itoa(r.ifIndex)] = mapping.Value{
			Value: strconv.Itoa(r.highSpeed), Type: mapping.Asn1BER(mapping.Gauge32), IdentifierSize: 1,
		}
	}
	if defaults.Interface.Type == "" {
		defaults.Interface.Type = "other"
	}
	cfg, err := mapping.NewConfig(entries, logger, &FakeManufacturers{}, &FakeDeviceLookup{}, &defaults, opts)
	require.NoError(t, err)
	types := map[string]string{}
	for _, e := range mapping.NewObjectIDMapper(cfg, logger, &defaults, "").MapObjectIDsToEntity(objectIDs) {
		if i, ok := e.(*diode.Interface); ok {
			types[i.GetName()] = i.GetType()
		}
	}
	return types
}

func breakoutRows() []speedIface {
	return []speedIface{
		{iface{100, "HundredGigE2/6/0/9/3", "HundredGigE2/6/0/9/3", "6"}, 25000},
		{iface{200, "HundredGigE2/6/0/9", "HundredGigE2/6/0/9", "6"}, 100000},
	}
}

// A lane and the port it was split from are each typed by their own speed.
func TestBreakoutLane_ParentPresent(t *testing.T) {
	types := mapSpeedIfaces(t, config.Defaults{}, config.Options{}, breakoutRows())
	assert.Equal(t, "25gbase-x-sfp28", types["HundredGigE2/6/0/9/3"])
	assert.Equal(t, "100gbase-x-qsfp28", types["HundredGigE2/6/0/9"])
}

// Excluding the port leaves its lanes typed by their own speed.
func TestBreakoutLane_ParentExcluded(t *testing.T) {
	defaults := config.Defaults{InterfaceExcludePatterns: []string{"^HundredGigE2/6/0/9$"}}
	types := mapSpeedIfaces(t, defaults, config.Options{}, breakoutRows())
	assert.Equal(t, "25gbase-x-sfp28", types["HundredGigE2/6/0/9/3"])
	assert.NotContains(t, types, "HundredGigE2/6/0/9")
}

func ifNameRows() []speedIface {
	return []speedIface{
		{iface{100, "100G port", "Hu2/6/0/9/3", "6"}, 25000},
		{iface{200, "100G port", "Hu2/6/0/9", "6"}, 100000},
	}
}

func TestBreakoutLane_NamesFromIfName(t *testing.T) {
	source := config.InterfaceNameSourceIfName
	types := mapSpeedIfaces(t, config.Defaults{}, config.Options{InterfaceNameSource: &source}, ifNameRows())
	assert.Equal(t, "25gbase-x-sfp28", types["Hu2/6/0/9/3"])
	assert.Equal(t, "100gbase-x-qsfp28", types["Hu2/6/0/9"])
}

func hundredGigLanes(port string, ifIndex int) []speedIface {
	var rows []speedIface
	for lane := 1; lane <= 4; lane++ {
		name := port + "/" + strconv.Itoa(lane)
		rows = append(rows, speedIface{iface{ifIndex + lane, name, name, "6"}, 25000})
	}
	return rows
}

// A lane keeps its type when the port it was split from is not in the walk,
// however many lanes and ports there are.
func TestBreakoutLane_ParentAbsent(t *testing.T) {
	whole := speedIface{iface{1, "HundredGigE1/0/1", "HundredGigE1/0/1", "6"}, 100000}
	cases := map[string][]speedIface{
		"more lanes than ports":  append([]speedIface{whole}, hundredGigLanes("HundredGigE1/0/2", 10)...),
		"as many lanes as ports": {whole, {iface{11, "HundredGigE1/0/2/1", "HundredGigE1/0/2/1", "6"}, 25000}},
		"only lanes":             append(hundredGigLanes("HundredGigE1/0/1", 10), hundredGigLanes("HundredGigE1/0/2", 20)...),
		"colon lane":             {{iface{1, "HundredGigE1/0/1:1", "HundredGigE1/0/1:1", "6"}, 25000}},
	}
	for name, rows := range cases {
		t.Run(name, func(t *testing.T) {
			types := mapSpeedIfaces(t, config.Defaults{}, config.Options{}, rows)
			for _, r := range rows {
				want := "25gbase-x-sfp28"
				if r.highSpeed == 100000 {
					want = "100gbase-x-qsfp28"
				}
				assert.Equal(t, want, types[r.ifDescr], r.ifDescr)
			}
		})
	}
}

// A router's module ports named below an on-board port (GigabitEthernet0/1/0
// next to GigabitEthernet0/1) are typed at least at the rate their name states.
func TestBreakoutLane_ModulePortsGetMinimum(t *testing.T) {
	types := mapSpeedIfaces(t, config.Defaults{}, config.Options{}, []speedIface{
		{iface{1, "GigabitEthernet0/0", "GigabitEthernet0/0", "6"}, 1000},
		{iface{2, "GigabitEthernet0/1", "GigabitEthernet0/1", "6"}, 1000},
		{iface{3, "GigabitEthernet0/0/0", "GigabitEthernet0/0/0", "6"}, 100},
		{iface{4, "GigabitEthernet0/1/0", "GigabitEthernet0/1/0", "6"}, 100},
		{iface{5, "GigabitEthernet0/1/1", "GigabitEthernet0/1/1", "6"}, 100},
	})
	for _, name := range []string{"GigabitEthernet0/0/0", "GigabitEthernet0/1/0", "GigabitEthernet0/1/1"} {
		assert.Equal(t, "1000base-t", types[name], name)
	}
}
