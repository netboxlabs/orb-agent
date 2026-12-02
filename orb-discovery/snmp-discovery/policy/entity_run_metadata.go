package policy

import (
	"unsafe"

	"github.com/netboxlabs/diode-sdk-go/diode"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// annotateDeviceWithSourceMatch sets source_match metadata on the *diode.Device
// reachable from the entity batch — either at the top level, via Interface.Device,
// or via IPAddress→Interface.Device. This covers the shapes produced by
// MapObjectIDsToEntity; deeper links (Interface.Parent/Bridge/Lag,
// IPAddress.NatInside) are not traversed.
//
// It also drops a VLAN group or prefix scope that rests on the placeholder
// site. The VLANs are sent without a site, so the plugin matches them by VID
// within their group; scoped to the placeholder, that group holds the VLANs
// targets without netbox_id send there, and NetBox refuses those on an
// interface of a device in another site. Interfaces carry the same VLANs as
// the batch, so the top-level ones are enough. The plugin matches a prefix on
// its network and VRF alone, so a placeholder scope would move a prefix NetBox
// already has.
func annotateDeviceWithSourceMatch(entities []diode.Entity, netboxID int) {
	seen := make(map[unsafe.Pointer]struct{})
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.Device:
			setDeviceSourceMatch(v, netboxID, seen)
			// Inline master ref inside a member's VirtualChassis.Master must
			// also carry source_match so Diode's unique_master matcher
			// resolves consistently with the rich master Device.
			if v.VirtualChassis != nil {
				setDeviceSourceMatch(v.VirtualChassis.Master, netboxID, seen)
			}
		case *diode.Interface:
			if v != nil {
				setDeviceSourceMatch(v.Device, netboxID, seen)
			}
		case *diode.IPAddress:
			if v != nil {
				if iface, ok := v.AssignedObject.(*diode.Interface); ok && iface != nil {
					setDeviceSourceMatch(iface.Device, netboxID, seen)
				}
			}
		case *diode.VirtualChassis:
			// Top-level VC carries the master ref that needs source_match
			// for unique_master matcher resolution. That ref carries the
			// master's VcPosition, so it is stamped without the member check.
			if v != nil && v.Master != nil {
				stampSourceMatch(v.Master, netboxID, seen)
			}
		case *diode.VLAN:
			if v != nil && v.Group != nil && scopeIsPlaceholder(v.Group.Scope) {
				v.Group.Scope = nil
			}
		case *diode.Prefix:
			if v != nil && scopeIsPlaceholder(v.Scope) {
				v.Scope = nil
			}
		}
	}
}

func setDeviceSourceMatch(d *diode.Device, netboxID int, seen map[unsafe.Pointer]struct{}) {
	if d == nil {
		return
	}
	// Skip non-master members emitted by mapping.TranslateAsStack:
	// each carries VcPosition. Annotating them with master's
	// netbox_id would make Diode's source_match matcher collapse
	// every member onto the same NetBox device row.
	if d.VcPosition != nil {
		return
	}
	stampSourceMatch(d, netboxID, seen)
}

// stampSourceMatch sets source_match on d once per batch, and drops the
// placeholder site and role from it.
//
// A device sent with netbox_id is updated, never created, and the plugin
// applies every field the payload carries. The placeholders stand in for a
// site and role the policy never set, so sending them would move the device
// to them; without them it keeps its own.
func stampSourceMatch(d *diode.Device, netboxID int, seen map[unsafe.Pointer]struct{}) {
	p := unsafe.Pointer(d)
	if _, ok := seen[p]; ok {
		return
	}
	seen[p] = struct{}{}
	if d.Metadata == nil {
		d.Metadata = make(diode.Metadata)
	}
	d.Metadata["source_match"] = diode.Metadata{"netbox_id": netboxID}
	dropPlaceholders(d)
}

// dropPlaceholders clears the placeholder site and role on d, and the
// placeholder site on its location and rack, which take the device's. The
// location and rack are copied rather than changed, since stack members share
// the location and keep theirs.
func dropPlaceholders(d *diode.Device) {
	if d.Site != nil && isPlaceholder(d.Site.Name) {
		d.Site = nil
	}
	if d.Role != nil && isPlaceholder(d.Role.Name) {
		d.Role = nil
	}
	d.Location = withoutPlaceholderSite(d.Location)
	if d.Rack != nil {
		rack := *d.Rack
		if rack.Site != nil && isPlaceholder(rack.Site.Name) {
			rack.Site = nil
		}
		rack.Location = withoutPlaceholderSite(rack.Location)
		d.Rack = &rack
	}
}

// withoutPlaceholderSite returns loc, or a copy of it without its site when
// that is the placeholder.
func withoutPlaceholderSite(loc *diode.Location) *diode.Location {
	if loc == nil || loc.Site == nil || !isPlaceholder(loc.Site.Name) {
		return loc
	}
	copied := *loc
	copied.Site = nil
	return &copied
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

// annotateEntitiesWithRunID sets per-entity Diode metadata key "run_id" on each entity
// in the batch and on nested Device, Interface, IPAddress, and VLAN references.
func annotateEntitiesWithRunID(entities []diode.Entity, runID string) {
	seen := make(map[unsafe.Pointer]struct{})
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.Device:
			annotateDevice(v, runID, seen)
			// A member's ref to its chassis master is not the VC entity's
			// own master ref, so it is annotated here.
			if v.VirtualChassis != nil && v.VirtualChassis.Master != nil {
				annotateDevice(v.VirtualChassis.Master, runID, seen)
			}
		case *diode.Interface:
			annotateInterface(v, runID, seen)
		case *diode.IPAddress:
			annotateIPAddress(v, runID, seen)
		case *diode.VLAN:
			annotateVLAN(v, runID, seen)
		case *diode.VirtualChassis:
			annotateVirtualChassis(v, runID, seen)
		}
	}
}

func mergeRunID(md *diode.Metadata, runID string) {
	if md == nil {
		return
	}
	if *md == nil {
		*md = make(diode.Metadata)
	}
	(*md)["run_id"] = runID
}

func annotateDevice(d *diode.Device, runID string, seen map[unsafe.Pointer]struct{}) {
	if d == nil {
		return
	}
	p := unsafe.Pointer(d)
	if _, ok := seen[p]; ok {
		return
	}
	seen[p] = struct{}{}
	mergeRunID(&d.Metadata, runID)
}

func annotateInterface(iface *diode.Interface, runID string, seen map[unsafe.Pointer]struct{}) {
	if iface == nil {
		return
	}
	p := unsafe.Pointer(iface)
	if _, ok := seen[p]; ok {
		return
	}
	seen[p] = struct{}{}
	mergeRunID(&iface.Metadata, runID)
	annotateDevice(iface.Device, runID, seen)
	annotateInterface(iface.Parent, runID, seen)
	annotateInterface(iface.Bridge, runID, seen)
	annotateInterface(iface.Lag, runID, seen)
	annotateVLAN(iface.UntaggedVlan, runID, seen)
	for _, v := range iface.TaggedVlans {
		annotateVLAN(v, runID, seen)
	}
}

func annotateIPAddress(ip *diode.IPAddress, runID string, seen map[unsafe.Pointer]struct{}) {
	if ip == nil {
		return
	}
	p := unsafe.Pointer(ip)
	if _, ok := seen[p]; ok {
		return
	}
	seen[p] = struct{}{}
	mergeRunID(&ip.Metadata, runID)
	if ip.AssignedObject != nil {
		switch a := ip.AssignedObject.(type) {
		case *diode.Interface:
			annotateInterface(a, runID, seen)
		case *diode.FHRPGroup:
			mergeRunID(&a.Metadata, runID)
		case *diode.VMInterface:
			mergeRunID(&a.Metadata, runID)
		}
	}
	if ip.NatInside != nil {
		annotateIPAddress(ip.NatInside, runID, seen)
	}
}

func annotateVirtualChassis(vc *diode.VirtualChassis, runID string, seen map[unsafe.Pointer]struct{}) {
	if vc == nil {
		return
	}
	p := unsafe.Pointer(vc)
	if _, ok := seen[p]; ok {
		return
	}
	seen[p] = struct{}{}
	mergeRunID(&vc.Metadata, runID)
	// Stamp run_id on the inline Master Device stub so it lines up with
	// the run_id on the rich top-level Device that the stub matches —
	// keeps annotation consistent with how VLAN and Interface
	// annotation reach their nested Device refs. annotateDevice only
	// mutates d.Metadata (no recursion into Device's nested fields), so
	// no cycle risk through Master.VirtualChassis.
	if vc.Master != nil {
		annotateDevice(vc.Master, runID, seen)
	}
}

func annotateVLAN(vlan *diode.VLAN, runID string, seen map[unsafe.Pointer]struct{}) {
	if vlan == nil {
		return
	}
	p := unsafe.Pointer(vlan)
	if _, ok := seen[p]; ok {
		return
	}
	seen[p] = struct{}{}
	mergeRunID(&vlan.Metadata, runID)
}
