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
	"google.golang.org/protobuf/encoding/prototext"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/snmp"
)

// f5SelfIPRows is one sysSelfIpTable row: an ipv4z address in route domain
// rd on vlan, indexed by the self IP's full path.
func f5SelfIPRows(name string, addr [4]byte, rd byte, vlan string) map[string]snmp.PDU {
	idx := "." + strconv.Itoa(len(name))
	for _, c := range []byte(name) {
		idx += "." + strconv.Itoa(int(c))
	}
	const table = ".1.3.6.1.4.1.3375.2.1.2.8.1.2.1."
	return map[string]snmp.PDU{
		table + "1" + idx: {Type: gosnmp.Integer, Value: 3},
		table + "2" + idx: {Type: gosnmp.OctetString, Value: []byte{addr[0], addr[1], addr[2], addr[3], 0, 0, 0, rd}},
		table + "4" + idx: {Type: gosnmp.OctetString, Value: []byte{255, 255, 255, 0}},
		table + "6" + idx: {Type: gosnmp.Integer, Value: 0},
		table + "7" + idx: {Type: gosnmp.OctetString, Value: vlan},
	}
}

func f5Agent() snmp.ClientFactory {
	rows := map[string]snmp.PDU{
		".1.3.6.1.2.1.1.1.0":         {Type: gosnmp.OctetString, Value: "Linux lb1"},
		".1.3.6.1.2.1.1.2.0":         {Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.3375.2.1.3.4.43"},
		".1.3.6.1.2.1.1.5.0":         {Type: gosnmp.OctetString, Value: "lb1"},
		".1.3.6.1.2.1.2.2.1.2.10":    {Type: gosnmp.OctetString, Value: "/Common/vlan_a"},
		".1.3.6.1.2.1.2.2.1.3.10":    {Type: gosnmp.Integer, Value: 6},
		".1.3.6.1.2.1.31.1.1.1.1.10": {Type: gosnmp.OctetString, Value: "/Common/vlan_a"},
		".1.3.6.1.2.1.2.2.1.2.11":    {Type: gosnmp.OctetString, Value: "/Common/vlan_b"},
		".1.3.6.1.2.1.2.2.1.3.11":    {Type: gosnmp.Integer, Value: 6},
		".1.3.6.1.2.1.31.1.1.1.1.11": {Type: gosnmp.OctetString, Value: "/Common/vlan_b"},
	}
	for _, more := range []map[string]snmp.PDU{
		f5SelfIPRows("/PartA/self_a", [4]byte{192, 0, 2, 10}, 10, "/Common/vlan_a"),
		f5SelfIPRows("/PartB/self_b", [4]byte{192, 0, 2, 10}, 20, "/Common/vlan_b"),
	} {
		for k, v := range more {
			rows[k] = v
		}
	}
	return func(string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
		return &rowWalker{rows: rows}, nil
	}
}

func f5Policy(options string) string {
	return `
policies:
  p1:
    config:
      defaults:
        site: DC1` + options + `
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: public
      targets:
        - host: 192.0.2.7
`
}

func TestQueryTargetEmitsF5RouteDomainSelfIPs(t *testing.T) {
	r, _ := newPolicyRunner(t, f5Policy(`
      options:
        discover_vrfs: true`), f5Agent(), &recordingClient{}, discardLogger())
	entities, _, err := r.queryTarget(context.Background(), 0, config.Target{Host: "192.0.2.7", Port: 161})
	require.NoError(t, err)

	var ips, vrfs, prefixes []string
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.IPAddress:
			if v.Address == nil || *v.Address != "192.0.2.10/24" {
				continue
			}
			require.NotNil(t, v.Vrf)
			iface, _ := v.AssignedObject.(*diode.Interface)
			require.NotNil(t, iface)
			ips = append(ips, *v.Vrf.Name+" "+*iface.Name)
		case *diode.VRF:
			vrfs = append(vrfs, *v.Name)
		case *diode.Prefix:
			if *v.Prefix == "192.0.2.0/24" {
				require.NotNil(t, v.Vrf)
				prefixes = append(prefixes, *v.Vrf.Name)
			}
		}
	}
	assert.ElementsMatch(t, []string{"rd10 /Common/vlan_a", "rd20 /Common/vlan_b"}, ips)
	assert.ElementsMatch(t, []string{"rd10", "rd20"}, vrfs)
	assert.ElementsMatch(t, []string{"rd10", "rd20"}, prefixes)
}

// An interface removed by interface_exclude_patterns takes its addresses with
// it, so a self IP on it, and the route domain only it carried, stay out of
// the payload whether or not addresses are sent.
func TestRunLeavesOutF5SelfIPsOnExcludedInterfaces(t *testing.T) {
	for _, emitIPs := range []bool{true, false} {
		t.Run("emit_ip_addresses="+strconv.FormatBool(emitIPs), func(t *testing.T) {
			client := &recordingClient{}
			r, _ := newPolicyRunner(t, f5Policy(`
        interface_exclude_patterns: ["vlan_b"]
      options:
        discover_vrfs: true
        emit_ip_addresses: `+strconv.FormatBool(emitIPs)), f5Agent(), client, discardLogger())
			r.run(0, config.Target{Host: "192.0.2.7", Port: 161})
			require.Len(t, client.batches, 1)

			var payload strings.Builder
			var ips []string
			for _, e := range client.batches[0] {
				payload.WriteString(prototext.Format(e.ConvertToProtoEntity()))
				if ip, ok := e.(*diode.IPAddress); ok && ip.GetAddress() == "192.0.2.10/24" {
					iface, _ := ip.AssignedObject.(*diode.Interface)
					require.NotNil(t, iface)
					ips = append(ips, ip.GetVrf().GetName()+" "+iface.GetName())
				}
			}
			assert.NotContains(t, payload.String(), "vlan_b")
			assert.NotContains(t, payload.String(), "rd20")
			assert.Contains(t, payload.String(), "rd10")
			if emitIPs {
				assert.Equal(t, []string{"rd10 /Common/vlan_a"}, ips)
			} else {
				assert.Empty(t, ips)
			}
		})
	}
}

func TestQueryTargetSkipsF5RouteDomainsWithoutVrfDiscovery(t *testing.T) {
	r, _ := newPolicyRunner(t, f5Policy(""), f5Agent(), &recordingClient{}, discardLogger())
	entities, _, err := r.queryTarget(context.Background(), 0, config.Target{Host: "192.0.2.7", Port: 161})
	require.NoError(t, err)

	for _, e := range entities {
		switch v := e.(type) {
		case *diode.IPAddress:
			assert.NotEqual(t, "192.0.2.10/24", *v.Address)
		case *diode.VRF:
			t.Errorf("no VRF expected without discover_vrfs, got %s", *v.Name)
		}
	}
}
