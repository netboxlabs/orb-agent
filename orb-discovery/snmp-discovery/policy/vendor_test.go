package policy

import (
	"testing"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/mapping"
)

func TestResolveVendor(t *testing.T) {
	tests := []struct {
		name        string
		sysObjectID string
		sysDescr    string
		want        string
	}{
		{"cisco prefix", ".1.3.6.1.4.1.9.1.1234", "Cisco IOS Software", "cisco"},
		{"cisco meraki", ".1.3.6.1.4.1.29671.5.1", "Meraki MS220", "cisco"},
		{"unknown enterprise", ".1.3.6.1.4.1.9999.1", "Unknown", ""},
		{"empty sysObjectID", "", "", ""},
		{"cisco no-dot prefix", "1.3.6.1.4.1.9.1.1234", "Cisco IOS Software", "cisco"},
		{"cisco no-dot meraki", "1.3.6.1.4.1.29671.5.1", "Meraki MS220", "cisco"},
		// SmartAX OLTs sit under the Huawei enterprise arc like every other
		// Huawei product; the gate is the enterprise, not a product family.
		{"huawei smartax olt", ".1.3.6.1.4.1.2011.2.80.8", "Huawei Integrated Access Software", "huawei"},
		{"huawei vrp switch", ".1.3.6.1.4.1.2011.2.23.96", "S5720-28X-SI-AC", "huawei"},
		{"huawei no-dot prefix", "1.3.6.1.4.1.2011.2.80.8", "", "huawei"},
		{"an arc that merely starts like huawei", ".1.3.6.1.4.1.20111.1", "", ""},
		{"mikrotik routeros", ".1.3.6.1.4.1.14988.1", "RouterOS CCR1016-12S-1S+", "mikrotik"},
		{"mikrotik swos", ".1.3.6.1.4.1.14988.2", "", "mikrotik"},
		{"mikrotik no-dot prefix", "1.3.6.1.4.1.14988.1", "", "mikrotik"},
		{"an arc that merely starts like mikrotik", ".1.3.6.1.4.1.149881.1", "", ""},
		// Cumulus Linux reports its bare enterprise number, with no product arc.
		{"cumulus bare enterprise", ".1.3.6.1.4.1.40310", "Cumulus-Linux 5.9.2", "cumulus"},
		{"cumulus no-dot bare", "1.3.6.1.4.1.40310", "", "cumulus"},
		{"cumulus subtree", ".1.3.6.1.4.1.40310.1.1", "", "cumulus"},
		{"an arc that merely starts like cumulus", ".1.3.6.1.4.1.403101", "", ""},
		{"cisco bare enterprise", ".1.3.6.1.4.1.9", "", "cisco"},
		{"f5 big-ip", ".1.3.6.1.4.1.3375.2.1.3.4.43", "", "f5"},
		{"f5 bare enterprise", ".1.3.6.1.4.1.3375", "", "f5"},
		{"an arc that merely starts like f5", ".1.3.6.1.4.1.33750.1", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ResolveVendor(tt.sysObjectID, tt.sysDescr, defaultVendorMatchers)
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestExtractSysIdentity(t *testing.T) {
	all := mapping.ObjectIDValueMap{
		".1.3.6.1.2.1.1.2.0": mapping.Value{Value: ".1.3.6.1.4.1.9.1.123", Type: mapping.ObjectIdentifier},
		".1.3.6.1.2.1.1.1.0": mapping.Value{Value: "Cisco IOS XE", Type: mapping.OctetString},
	}
	soid, sdescr := ExtractSysIdentity(all)
	if soid != ".1.3.6.1.4.1.9.1.123" || sdescr != "Cisco IOS XE" {
		t.Errorf("got (%q, %q), want (.1.3.6.1.4.1.9.1.123, Cisco IOS XE)", soid, sdescr)
	}
}

// TestResolveVendor_ToleratesPaddedSysObjectID covers the decorations agents
// put on a DisplayString-like value.
//
// The consequence of a miss here is silent and total: no vendor means the
// vendor's whole OID set is never walked, so a feature that depends on an
// enterprise table simply does nothing, with no error anywhere.
func TestResolveVendor_ToleratesPaddedSysObjectID(t *testing.T) {
	for _, tc := range []struct{ what, sysObjectID, want string }{
		{"canonical", ".1.3.6.1.4.1.2636.1.1.1.2.92", "juniper"},
		{"no leading dot", "1.3.6.1.4.1.2636.1.1.1.2.92", "juniper"},
		{"NUL padded", ".1.3.6.1.4.1.2636.1.1.1.2.92\x00", "juniper"},
		{"space padded", "  .1.3.6.1.4.1.2636.1.1.1.2.92 ", "juniper"},
		{"trailing newline", ".1.3.6.1.4.1.2636.1.1.1.2.92\n", "juniper"},
		{"an arc that merely starts the same", ".1.3.6.1.4.1.26361.1", ""},
		{"empty", "", ""},
	} {
		if got := ResolveVendor(tc.sysObjectID, "", defaultVendorMatchers); got != tc.want {
			t.Errorf("%s: ResolveVendor(%q) = %q, want %q", tc.what, tc.sysObjectID, got, tc.want)
		}
	}
}
