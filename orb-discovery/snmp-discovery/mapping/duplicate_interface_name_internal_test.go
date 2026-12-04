package mapping

import (
	"log/slog"
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// The names are grouped from the same ifDescr and ifName the interface is
// mapped from, also when a mapping feeds a column from more than one OID.
func TestInterfaceNameSources_ReadsWhatMapReads(t *testing.T) {
	entry := &Entry{MappingEntries: []Entry{
		{OID: ".1.3.6.1.4.1.99999.1", Field: "name"},
		{OID: ".1.3.6.1.2.1.2.2.1.2", Field: "name"},
		{OID: ".1.3.6.1.4.1.99999.2", Field: "name_alternate"},
		{OID: ".1.3.6.1.2.1.31.1.1.1.1", Field: "name_alternate"},
	}}
	values := map[ObjectIDIndex]*ObjectIDValue{
		".1.3.6.1.2.1.2.2.1.2.7":    {Index: "7", Value: "descr-a"},
		".1.3.6.1.4.1.99999.1.7":    {Index: "7", Value: "descr-b"},
		".1.3.6.1.2.1.31.1.1.1.1.7": {Index: "7", Value: "name-a"},
		".1.3.6.1.4.1.99999.2.7":    {Index: "7", Value: "name-b"},
	}
	ifDescr, ifName := interfaceNameSources(values, entry)
	require.NotEmpty(t, ifDescr)
	require.NotEmpty(t, ifName)

	logger := slog.New(slog.DiscardHandler)
	for source, want := range map[string]string{
		config.InterfaceNameSourceIfDescr: ifDescr,
		config.InterfaceNameSourceIfName:  ifName,
	} {
		mapper, err := NewInterfaceMapper(logger, nil, source)
		require.NoError(t, err)
		entry.Mapper = mapper
		iface, ok := mapper.Map(values, entry, NewEntityRegistry(logger), &config.Defaults{}).(*diode.Interface)
		require.True(t, ok, source)
		assert.Equal(t, want, iface.GetName(), source)
	}
}
