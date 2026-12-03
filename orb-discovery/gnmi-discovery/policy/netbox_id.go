package policy

import (
	"github.com/netboxlabs/diode-sdk-go/diode"

	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/config"
)

// dropPlaceholders clears the placeholder site and role on a device sent with
// netbox_id, and the placeholder site on its location, its rack, the VLANs in
// entities, the scope of their group and the scope of the prefixes.
//
// Such a device is updated, never created, and the plugin applies every field
// the payload carries. The placeholders stand in for a site and role the
// policy never set, so sending them would move the device to them; without
// them it keeps its own. The VLANs carry the device's site, and NetBox refuses
// a VLAN of another site on its interfaces, so they go without it too. Their
// group goes without a scope resting on the placeholder site: within it the
// plugin would match them to VLANs sent there by targets without netbox_id.
// The prefixes take the device's site, and the plugin matches a prefix on its
// network and VRF alone, so that scope would move a prefix NetBox already has.
// Call it before the device is copied into its primary IP and its nested
// references, so they go without them as well.
func dropPlaceholders(entities []diode.Entity, d *diode.Device) {
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.VLAN:
			if v.Site != nil && isPlaceholder(v.Site.Name) {
				v.Site = nil
			}
			if v.Group != nil && scopeIsPlaceholder(v.Group.Scope) {
				v.Group.Scope = nil
			}
		case *diode.Prefix:
			if scopeIsPlaceholder(v.Scope) {
				v.Scope = nil
			}
		}
	}
	if d.Site != nil && isPlaceholder(d.Site.Name) {
		d.Site = nil
	}
	if d.Role != nil && isPlaceholder(d.Role.Name) {
		d.Role = nil
	}
	// The location and rack take the device's site, and belong to this device
	// alone, so they are changed in place; the rack shares the location.
	if d.Location != nil && d.Location.Site != nil && isPlaceholder(d.Location.Site.Name) {
		d.Location.Site = nil
	}
	if d.Rack != nil && d.Rack.Site != nil && isPlaceholder(d.Rack.Site.Name) {
		d.Rack.Site = nil
	}
}

// scopeIsPlaceholder reports whether a scope is the placeholder site or a
// location in it. A location is unique only within its site: sent without
// it, the plugin looks it up by its name in any site and cannot create it, so
// the scope is dropped whole.
func scopeIsPlaceholder(scope any) bool {
	switch s := scope.(type) {
	case *diode.Site:
		return s != nil && isPlaceholder(s.Name)
	case *diode.Location:
		return s != nil && s.Site != nil && isPlaceholder(s.Site.Name)
	}
	return false
}

func isPlaceholder(name *string) bool {
	return name != nil && *name == config.UndefinedPlaceholder
}
