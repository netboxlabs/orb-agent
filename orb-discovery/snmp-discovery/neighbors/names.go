package neighbors

import "strings"

// DeviceNamesMatch reports whether two device names are the same, ignoring ASCII
// case, allowing one to be the other plus a domain suffix. An empty name matches nothing.
func DeviceNamesMatch(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	if equalFoldASCII(a, b) {
		return true
	}
	return len(b) > len(a)+1 && b[len(a)] == '.' && equalFoldASCII(a, b[:len(a)])
}

// PortNamesMatch reports whether two port names are the same, ignoring ASCII case
// and surrounding space, allowing one to abbreviate the other's leading letters
// ("Gi1/0/1" and "GigabitEthernet1/0/1"). An empty name matches nothing, and a name
// that Linux gives a port only itself.
func PortNamesMatch(a, b string) bool {
	a = foldASCII(strings.TrimSpace(a))
	b = foldASCII(strings.TrimSpace(b))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	al, ar := splitLetters(a)
	bl, br := splitLetters(b)
	if al == "" || bl == "" || ar == "" || ar != br || isLinuxPort(a) || isLinuxPort(b) {
		return false
	}
	return strings.HasPrefix(al, bl) || strings.HasPrefix(bl, al)
}

// isLinuxPort reports whether a folded name is "eth" and a number, as Linux names a port.
// A switch whose system runs on Linux can have a management port "eth0" and a front port
// "Ethernet0".
func isLinuxPort(name string) bool {
	number, ok := strings.CutPrefix(name, "eth")
	return ok && strings.Trim(number, "0123456789") == ""
}

// nameFit says how well the names of an interface fit the text that names one, 0 when
// none does. One that is the text goes before one that only matches it (see
// PortNamesMatch), and the ifName, which LLDP agents give as the port ID, before any
// other. Of two alike, the one with no name that does not match goes first. A port whose
// ifName is the text goes before all else, and its other names say nothing: another port
// with that ifName gives the same port ID.
func nameFit(text, ifName string, port bool, names ...string) int {
	if port && sameName(ifName, text) && strings.TrimSpace(text) != "" {
		return 7
	}
	fit, all := 0, 1
	for _, name := range names {
		switch {
		case strings.TrimSpace(name) == "":
		case !PortNamesMatch(name, text):
			all = 0
		case !sameName(name, text):
			fit = max(fit, 1)
		case !sameName(ifName, text):
			fit = 3
		default:
			fit = 5
		}
	}
	if fit == 0 {
		return 0
	}
	return fit + all
}

// sameName reports whether two names are equal, ignoring ASCII case and the space around them.
func sameName(a, b string) bool {
	return equalFoldASCII(strings.TrimSpace(a), strings.TrimSpace(b))
}

// nameKey is what an index files a port name under: what follows its leading
// letters, without the space around the name and with A to Z as a to z. Two
// names PortNamesMatch calls the same have the same key. A name with nothing
// after its leading letters matches only itself, so it is filed under itself
// rather than beside every other such name.
func nameKey(name string) string {
	folded := foldASCII(strings.TrimSpace(name))
	if _, rest := splitLetters(folded); rest != "" {
		return rest
	}
	return "\x00" + folded
}

// splitLetters splits s into its leading ASCII letters and the rest.
func splitLetters(s string) (letters, rest string) {
	i := 0
	for i < len(s) && s[i] >= 'a' && s[i] <= 'z' {
		i++
	}
	return s[:i], s[i:]
}

// equalFoldASCII reports whether a and b are equal with the bytes A to Z taken
// as a to z; every other byte must be equal. Unicode case folding differs from
// one language to another, and these rules are shared between backends.
func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

// foldASCII turns the bytes A to Z of s into a to z and keeps every other
// byte: two names equalFoldASCII calls equal fold to the same string.
func foldASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if lowerASCII(s[i]) != s[i] {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				b[j] = lowerASCII(b[j])
			}
			return string(b)
		}
	}
	return s
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}
