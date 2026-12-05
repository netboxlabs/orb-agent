package policy

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/snmp"
)

func TestQueryTargetPhysicalInterfaceTypes(t *testing.T) {
	mappingConfig, err := loadMappingConfig()
	require.NoError(t, err)

	const (
		ifTable     = "1.3.6.1.2.1.2.2.1."
		ifHighSpeed = "1.3.6.1.2.1.31.1.1.1.15"
		physical    = "1.3.6.1.2.1.47.1.1.1.1."
		alias       = "1.3.6.1.2.1.47.1.3.2.1.2"
	)

	for _, tc := range []struct {
		label, name, want string
		speed             string
		model             bool
		class             int
		ifType            int
		child             bool
		description       string
		partNumber        string
		extraAlias        string
		extraTarget       string
		userType          string
	}{
		{label: "down numeric port", child: true, name: "4", speed: "10", class: 10, description: "HP Fixed 100/1000BASE-T Port", want: "1000base-t"},
		{label: "100 Mbps numeric port", name: "4", speed: "100", class: 10, description: "HP Fixed 100/1000BASE-T Port", want: "1000base-t"},
		{label: "gigabit numeric port", name: "4", speed: "1000", class: 10, description: "HP Fixed 100/1000BASE-T Port", want: "1000base-t"},
		{label: "zero speed", name: "4", speed: "0", class: 10, description: "HP Fixed 100/1000BASE-T Port", want: "1000base-t"},
		{label: "missing speed", name: "4", class: 10, description: "HP Fixed 100/1000BASE-T Port", want: "1000base-t"},
		{label: "conflicting aliases", name: "4", speed: "100", class: 10, description: "HP Fixed 100/1000BASE-T Port", extraAlias: "18.1", extraTarget: ifTable + "1.5", want: "100base-tx"},
		{label: "multiple physical ports", name: "4", speed: "100", class: 10, description: "HP Fixed 100/1000BASE-T Port", extraAlias: "19.0", extraTarget: ifTable + "1.4", want: "100base-tx"},
		{label: "malformed alias", name: "4", speed: "100", class: 10, description: "HP Fixed 100/1000BASE-T Port", extraAlias: "18.1.2", extraTarget: ifTable + "1.4", want: "100base-tx"},
		{label: "Cisco gigabit", name: "GigabitEthernet1/2", speed: "100", model: true, class: 10, description: "Gigabit Ethernet Port", want: "1000base-t"},
		{label: "Cisco fast", name: "FastEthernet1", speed: "100", model: true, want: "100base-tx"},
		{label: "Cisco 1G optic", name: "TenGigabitEthernet1/49", speed: "1000", model: true, class: 9, description: "1000BaseSX", want: "10gbase-x-sfpp"},
		{label: "Cisco no optic row", name: "TenGigabitEthernet1/50", speed: "10000", model: true, want: "10gbase-x-sfpp"},
		{label: "Cisco 10G optic", name: "TenGigabitEthernet1/51", speed: "10000", model: true, class: 9, description: "SFP-10Gbase-LR", want: "10gbase-x-sfpp"},
		{label: "explicit SFP+ cage", name: "4", speed: "1000", class: 10, description: "SFP+ cage", want: "10gbase-x-sfpp"},
		{label: "installed copper module", name: "4", speed: "100", class: 9, description: "1000BASE-T", want: "100base-tx"},
		{label: "optic published as a port", name: "4", speed: "100", class: 10, description: "1000BASE-T Port", partNumber: "SFP-GE-T", want: "100base-tx"},
		{label: "generic name", name: "eth0", speed: "10000", want: "10gbase-t"},
		{label: "same Cisco name unknown model", name: "TenGigabitEthernet1/49", speed: "1000", want: "1000base-t"},
		{label: "user override", name: "4", speed: "10", class: 10, description: "HP Fixed 100/1000BASE-T Port", userType: "100base-tx", want: "100base-tx"},
		{label: "subinterface", name: "GigabitEthernet1/2.100", speed: "100", model: true, class: 10, description: "1000BASE-T Port", userType: "100base-tx", want: "virtual"},
		{label: "channelized", name: "GigabitEthernet1/2:1", speed: "100", model: true, class: 10, description: "1000BASE-T Port", want: "100base-tx"},
		{label: "LAG", name: "4", ifType: 161, speed: "100", class: 10, description: "1000BASE-T Port", want: "lag"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			walker := &staticWalker{pdus: make(map[string]map[string]snmp.PDU)}
			add := func(column, index string, value any, typ gosnmp.Asn1BER, size int) {
				column = "." + column
				if walker.pdus[column] == nil {
					walker.pdus[column] = make(map[string]snmp.PDU)
				}
				oid := column
				if index != "" {
					oid += "." + index
				}
				walker.pdus[column][oid] = snmp.PDU{Value: value, Type: typ, IdentifierSize: size}
			}
			add("1.3.6.1.2.1.1.5.0", "", "example-switch", gosnmp.OctetString, 1)
			add(ifTable+"2", "4", tc.name, gosnmp.OctetString, 1)
			ifType := tc.ifType
			if ifType == 0 {
				ifType = 6
			}
			add(ifTable+"3", "4", ifType, gosnmp.Integer, 1)
			if tc.child {
				add(ifTable+"2", "5", tc.name+".100", gosnmp.OctetString, 1)
				add(ifTable+"3", "5", 6, gosnmp.Integer, 1)
			}
			var wantSpeed *int64
			if tc.speed != "" {
				speed, err := strconv.Atoi(tc.speed)
				require.NoError(t, err)
				add(ifHighSpeed, "4", uint(speed), gosnmp.Gauge32, 1)
				kbps := int64(speed) * 1000
				wantSpeed = &kbps
			}
			if tc.model {
				add("1.3.6.1.2.1.1.2.0", "", ".1.3.6.1.4.1.9.1.1178", gosnmp.ObjectIdentifier, 1)
			}
			if tc.class != 0 {
				add(physical+"5", "18", tc.class, gosnmp.Integer, 2)
				add(physical+"2", "18", tc.description, gosnmp.OctetString, 2)
				if tc.partNumber != "" {
					add(physical+"13", "18", tc.partNumber, gosnmp.OctetString, 2)
				}
				add(alias, "18.0", "."+ifTable+"1.4", gosnmp.ObjectIdentifier, 2)
			}
			if tc.extraAlias != "" {
				if index, _, _ := strings.Cut(tc.extraAlias, "."); index != "18" {
					add(physical+"5", index, 10, gosnmp.Integer, 2)
				}
				add(alias, tc.extraAlias, "."+tc.extraTarget, gosnmp.ObjectIdentifier, 2)
			}
			factory := func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
				return walker, nil
			}
			runner := queryTargetRunner(factory, mappingConfig.Entries)
			runner.manufacturers = fixedLookup{}
			runner.deviceLookup = fixedLookup{}
			if tc.userType != "" {
				runner.config.Defaults.InterfacePatterns = []config.InterfacePattern{{Match: ".*", Type: tc.userType}}
			}
			entities, _, err := runner.queryTarget(context.Background(), 0, config.Target{Host: "192.0.2.1", Port: 161})
			require.NoError(t, err)
			var found, child *diode.Interface
			for _, entity := range entities {
				switch e := entity.(type) {
				case *diode.Interface:
					if e.GetName() == tc.name {
						found = e
					}
					if e.GetName() == tc.name+".100" {
						child = e
					}
				case *diode.Module:
					t.Fatal("module emitted with module discovery disabled")
				}
			}
			require.NotNil(t, found)
			assert.Equal(t, tc.want, found.GetType())
			assert.Equal(t, wantSpeed, found.Speed)
			if tc.child {
				require.NotNil(t, child)
				require.NotNil(t, child.Parent)
				assert.Equal(t, tc.want, child.Parent.GetType())
			}
		})
	}
}
