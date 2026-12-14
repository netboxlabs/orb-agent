package neighbors

import "strings"

// DeviceNamesMatch reports whether two device names are the same, ignoring case,
// allowing one to be the other plus a domain suffix. An empty name matches nothing.
func DeviceNamesMatch(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	if strings.EqualFold(a, b) {
		return true
	}
	return len(b) > len(a)+1 && b[len(a)] == '.' && strings.EqualFold(a, b[:len(a)])
}

// PortNamesMatch reports whether two port names are the same, ignoring case and
// surrounding space, allowing one to abbreviate the other's leading letters
// ("Gi1/0/1" and "GigabitEthernet1/0/1"). An empty name matches nothing.
func PortNamesMatch(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	al, ar := splitLetters(a)
	bl, br := splitLetters(b)
	if al == "" || bl == "" || ar == "" || ar != br {
		return false
	}
	return strings.HasPrefix(al, bl) || strings.HasPrefix(bl, al)
}

// splitLetters splits s into its leading ASCII letters and the rest.
func splitLetters(s string) (letters, rest string) {
	i := 0
	for i < len(s) && s[i] >= 'a' && s[i] <= 'z' {
		i++
	}
	return s[:i], s[i:]
}
