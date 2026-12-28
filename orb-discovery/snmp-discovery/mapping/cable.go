package mapping

import (
	"fmt"
	"reflect"
	"strings"

	"github.com/netboxlabs/diode-sdk-go/diode"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// CableEnd is the reference to an interface that a cable carries: name, type,
// plain attributes, primary MAC and a device stub. iface is an interface as
// sent, on its own or nested in an address.
func CableEnd(iface *diode.Interface) *diode.Interface {
	if iface == nil {
		return nil
	}
	return newInterfaceStub(iface, newDeviceStub(iface.Device))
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
// The name key ignores case: NetBox takes device names that differ only in
// case as one device, and Diode finds a site, tenant or group written in
// another case by the slug it makes of the name. NetBox tells asset tags
// apart by case.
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
		key := "name:" + name + "\x00" + site + "\x00" + tenant
		if group != "" {
			key += "\x00" + group
		}
		return strings.ToLower(key)
	}
	if tag := nonBlank(d.AssetTag); tag != "" {
		return "tag:" + tag
	}
	return ""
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
