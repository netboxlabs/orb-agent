package policy

import (
	"github.com/netboxlabs/diode-sdk-go/diode"

	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/config"
)

// dropPlaceholders clears the placeholder site and role on a device sent with
// netbox_id, and the placeholder site on its location, its rack, the VLANs in
// entities and the scope of their group.
//
// Such a device is updated, never created, and the plugin applies every field
// the payload carries. The placeholders stand in for a site and role the
// policy never set, so sending them would move the device to them; without
// them it keeps its own. The VLANs carry the device's site, and NetBox refuses
// a VLAN of another site on its interfaces, so they go without it too. Their
// group goes without the placeholder scope: within it the plugin would match
// them to VLANs sent in the placeholder site by targets without netbox_id.
// Call it before the device is copied into its primary IP and its nested
// references, so they go without them as well.
func dropPlaceholders(entities []diode.Entity, d *diode.Device) {
	for _, e := range entities {
		v, ok := e.(*diode.VLAN)
		if !ok {
			continue
		}
		if v.Site != nil && isPlaceholder(v.Site.Name) {
			v.Site = nil
		}
		if v.Group != nil {
			if site, ok := v.Group.Scope.(*diode.Site); ok && site != nil && isPlaceholder(site.Name) {
				v.Group.Scope = nil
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

func isPlaceholder(name *string) bool {
	return name != nil && *name == config.UndefinedPlaceholder
}
