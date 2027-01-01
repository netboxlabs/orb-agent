package neighbors

import "strings"

// Interface is one interface of a device, as the matcher needs to know it.
type Interface struct {
	Device    string   // identity of the NetBox device this interface belongs to
	Name      string   // the name this read gives it
	AltNames  []string // other names the device gives it
	IfName    string   // the one of its names that is its ifName, "" when not known
	Type      string   // NetBox interface type
	MAC       string   // 12 lower-case hex digits; "" when none, and all zeros is none
	Parent    string   // name of its parent interface on the same Device, "" when none
	PortID    *ID      // its own LLDP port ID, when known
	HearsOnly bool     // a port like any other, but no cable ends on it
	Unsent    bool     // the read does not send it: HearsOnly is set too, and its MAC may be another device's
	Payload   any      // what the cable builder needs to reference it; never read here
}

// areOne reports whether two entries of a record, either of them nil when it has none, are
// one interface in NetBox: both are sent, on one device and by one name.
func areOne(a, b *Interface) bool {
	return a != nil && b != nil && !a.Unsent && !b.Unsent && a.Device == b.Device && a.Name == b.Name
}

// Neighbor is one row heard on a local port, as collected.
type Neighbor struct {
	LocalPort   string // "" in Record.Unplaced
	LocalDevice string // the Device of the local port when the backend knows it, else ""
	ChassisID   *ID
	SystemName  string
	PortID      *ID
	PortDesc    string
}

// Record is what one read of a device contributes to a policy's store.
type Record struct {
	Names         []string
	ChassisID     *ID
	LLDPRead      bool // false: the neighbor data was not read, and the record then carries no rows
	Interfaces    []Interface
	UnsentMACs    []string   // MACs of interfaces it has beside these, which the read does not send
	SharedPortIDs []ID       // port IDs of its own LLDP ports that find no port (see PlaceLocalPorts)
	Neighbors     []Neighbor // not cleaned; the store cleans them
	Unplaced      []Neighbor
}

// CanCable reports whether a NetBox interface type can carry a cable.
func CanCable(netboxType string) bool {
	switch netboxType {
	case "virtual", "lag", "bridge", "other-wireless":
		return false
	}
	return !strings.HasPrefix(netboxType, "ieee802.11") && !strings.HasPrefix(netboxType, "ieee802.15")
}
