// Package neighbors holds the vendor-neutral parts of cable discovery from LLDP neighbors.
package neighbors

import (
	"encoding/hex"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ID is an LLDP chassis or port ID. Subtype is 0 when the source gave none.
type ID struct {
	Subtype int
	Value   string // as received: text, or raw bytes held in a string
}

// LLDP ID subtypes the matcher relies on.
const (
	// ChassisSubtypeMAC is the chassis ID subtype for a MAC address.
	ChassisSubtypeMAC = 4
	// PortSubtypeInterfaceAlias is the port ID subtype for an interface alias.
	PortSubtypeInterfaceAlias = 1
	// PortSubtypePortComponent is the port ID subtype for a port component.
	PortSubtypePortComponent = 2
	// PortSubtypeMAC is the port ID subtype for a MAC address.
	PortSubtypeMAC = 3
	// PortSubtypeInterfaceName is the port ID subtype for an interface name.
	PortSubtypeInterfaceName = 5
	// PortSubtypeLocal is the port ID subtype for a locally assigned value.
	PortSubtypeLocal = 7
)

const zeroMACText = "000000000000"

// MACFromText parses a MAC written as six pairs joined by ":" or "-", three
// groups of four joined by ".", or twelve bare digits. It returns 12 lower-case
// hex digits.
func MACFromText(s string) (mac string, ok bool) {
	var digits string
	switch {
	case len(s) == 17 && (s[2] == ':' || s[2] == '-'):
		sep := s[2:3]
		for i := 2; i < len(s); i += 3 {
			if s[i:i+1] != sep {
				return "", false
			}
		}
		digits = strings.ReplaceAll(s, sep, "")
	case len(s) == 14 && s[4] == '.' && s[9] == '.':
		digits = strings.ReplaceAll(s, ".", "")
	case len(s) == 12:
		digits = s
	default:
		return "", false
	}
	if len(digits) != 12 {
		return "", false
	}
	digits = strings.ToLower(digits)
	if _, err := hex.DecodeString(digits); err != nil {
		return "", false
	}
	return digits, true
}

// MAC returns the ID as a MAC address. Under macSubtype it may be text or six
// raw bytes; with no subtype only text counts, since six characters of text are
// not a MAC unless the subtype says so.
func (id ID) MAC(macSubtype int) (mac string, ok bool) {
	switch id.Subtype {
	case macSubtype:
		if len(id.Value) == 6 {
			return hex.EncodeToString([]byte(id.Value)), true
		}
	case 0:
	default:
		return "", false
	}
	return MACFromText(id.Value)
}

// None reports whether the ID is no ID at all: an empty value or the all-zero MAC.
func (id ID) None(macSubtype int) bool {
	if id.Value == "" {
		return true
	}
	mac, ok := id.MAC(macSubtype)
	return ok && mac == zeroMACText
}

// SameID reports whether two IDs name the same chassis or port. An ID that is
// None never matches.
func SameID(a, b ID, macSubtype int) bool {
	if a.None(macSubtype) || b.None(macSubtype) {
		return false
	}
	am, aok := a.MAC(macSubtype)
	bm, bok := b.MAC(macSubtype)
	if aok && bok {
		return am == bm
	}
	if a.Subtype != b.Subtype && a.Subtype != 0 && b.Subtype != 0 {
		return false
	}
	return a.Value == b.Value
}

// Text renders the ID for logs: a MAC as 12 hex digits, printable text as is,
// anything else as hex.
func (id ID) Text(macSubtype int) string {
	if mac, ok := id.MAC(macSubtype); ok {
		return mac
	}
	if utf8.ValidString(id.Value) && strings.IndexFunc(id.Value, func(r rune) bool { return !unicode.IsPrint(r) }) < 0 {
		return id.Value
	}
	return hex.EncodeToString([]byte(id.Value))
}

// CanCable reports whether a NetBox interface type can carry a cable.
func CanCable(netboxType string) bool {
	switch netboxType {
	case "virtual", "lag", "bridge", "other-wireless":
		return false
	}
	return !strings.HasPrefix(netboxType, "ieee802.11") && !strings.HasPrefix(netboxType, "ieee802.15")
}
