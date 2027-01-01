package mapping

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/netboxlabs/diode-sdk-go/diode"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// CableEnd is the reference to an interface that a cable carries: what Diode
// finds the interface by, which is its device, name and primary MAC, and the
// type NetBox needs to create it. It carries nothing else: the read it comes
// from can be older than what NetBox has. iface is an interface as sent, on its
// own or nested in an address.
func CableEnd(iface *diode.Interface) *diode.Interface {
	if iface == nil {
		return nil
	}
	return &diode.Interface{
		Device:            newDeviceStub(iface.Device),
		Name:              iface.Name,
		Type:              iface.Type,
		PrimaryMacAddress: newMACMatchStub(iface.PrimaryMacAddress),
	}
}

// DeviceKey tells two device references apart: equal keys mean the same
// NetBox device. It is "" for a reference Diode could not match.
//
// The name comes before the asset tag although Diode tries the tag first: a
// tag is claimed by one target and left off the stubs of another that reports
// the same one, so two references to one device can differ in it. Device type
// and role are not part of the key because Diode does not match on them.
//
// A device name is unique per site and tenant, and a tenant name per group:
// a grouped and an ungrouped tenant of one name can be two NetBox tenants, so
// the group is part of the key. Each part is taken as Diode reads it, trimmed.
// The name ignores the case of the letters A to Z, since NetBox takes device
// names that differ only in case as one device. Which other letters it lowers
// depends on the Unicode version of its Python and its database, so those keep
// their case. A site, tenant or group keeps its case: NetBox can hold two whose
// names differ only in case, when one slug was set by hand, and two devices of
// one name in them are two devices. NetBox tells asset tags apart by case.
func DeviceKey(d *diode.Device) string {
	if d == nil {
		return ""
	}
	if v, ok := d.Metadata["source_match"]; ok && !blankValue(v) {
		return "match:" + fmt.Sprint(v)
	}
	if name := nonBlank(d.Name); name != "" {
		var site, tenant, group string
		if d.Site != nil {
			site = nonBlank(d.Site.Name)
		}
		if d.Tenant != nil {
			tenant = nonBlank(d.Tenant.Name)
			if tenant != "" && d.Tenant.Group != nil {
				group = nonBlank(d.Tenant.Group.Name)
			}
		}
		key := "name:" + lowerASCII(name) + "\x00" + site + "\x00" + tenant
		if group != "" {
			key += "\x00" + group
		}
		return key
	}
	if tag := nonBlank(d.AssetTag); tag != "" {
		return "tag:" + tag
	}
	return ""
}

// lowerASCII lowers the letters A to Z and keeps every other character.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

// NewCable joins two cable ends. It carries the tags, the run ID and the ends
// and nothing else: Diode would write any other field over what an operator
// set on the cable in NetBox.
func NewCable(a, b *diode.Interface, tags []string, runID string) *diode.Cable {
	cable := &diode.Cable{
		ATerminations: []*diode.GenericObject{{Object: a}},
		BTerminations: []*diode.GenericObject{{Object: b}},
		Metadata:      diode.Metadata{"run_id": runID},
	}
	for _, t := range tags {
		cable.Tags = append(cable.Tags, &diode.Tag{Name: diode.String(t)})
	}
	return cable
}

// nonBlank returns the value as Diode reads it, trimmed, or "" when it is nil
// or blank.
func nonBlank(s *string) string {
	if s == nil {
		return ""
	}
	return config.Trim(*s)
}

// blankValue reports whether a metadata value says nothing to match on.
func blankValue(v any) bool {
	if v == nil {
		return true
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s) == ""
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Map, reflect.Slice:
		return rv.Len() == 0
	case reflect.Pointer, reflect.Interface:
		return rv.IsNil()
	default:
		return false
	}
}
