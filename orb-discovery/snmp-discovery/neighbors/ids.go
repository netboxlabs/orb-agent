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
	Value   string // as received, less a NUL that ends text: text, or raw bytes held in a string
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

// anyMAC returns the MAC the ID could be, whatever its subtype: a MAC, six bytes
// without a subtype, or MAC text. It tells which reads may be of one device,
// which only holds links back; it never proves one.
func (id ID) anyMAC(macSubtype int) (string, bool) {
	if id.None(macSubtype) {
		return "", false
	}
	if mac, ok := id.MAC(macSubtype); ok {
		return mac, true
	}
	if id.Subtype == 0 && len(id.Value) == 6 {
		mac := hex.EncodeToString([]byte(id.Value))
		return mac, mac != zeroMACText
	}
	mac, ok := MACFromText(id.Value)
	return mac, ok && mac != zeroMACText
}

// zeroMAC reports whether the ID could be the all-zero MAC in any form: six
// zero bytes, or zero MAC text, under any subtype. Many devices can give it.
func (id ID) zeroMAC() bool {
	if mac, ok := MACFromText(id.Value); ok {
		return mac == zeroMACText
	}
	return id.Value == "\x00\x00\x00\x00\x00\x00"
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

// withoutFinalNUL drops the NUL that ends the text of an ID as a C string: some
// agents send it and others do not. It drops one, since a number held in
// several bytes can end in more. Under a local or no subtype one character and
// a NUL stay, since they can be a number in two bytes, the low one first. Bytes
// that may be a MAC stay: under macSubtype only the text of a MAC loses it, and
// six bytes without a subtype keep it.
func (id ID) withoutFinalNUL(macSubtype int) ID {
	text, ended := strings.CutSuffix(id.Value, "\x00")
	if !ended || text == "" || !printable(text) {
		return id
	}
	switch id.Subtype {
	case macSubtype:
		if _, ok := MACFromText(text); !ok {
			return id
		}
	case 0, PortSubtypeLocal:
		if len(text) == 1 || id.Subtype == 0 && len(id.Value) == 6 {
			return id
		}
	}
	id.Value = text
	return id
}

// printable reports whether s is valid UTF-8 whose every character prints.
func printable(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// Text renders the ID for logs: a MAC as 12 hex digits, printable text as is,
// anything else as hex.
func (id ID) Text(macSubtype int) string {
	if mac, ok := id.MAC(macSubtype); ok {
		return mac
	}
	if printable(id.Value) {
		return id.Value
	}
	return hex.EncodeToString([]byte(id.Value))
}
