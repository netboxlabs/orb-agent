package config

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

// maxVLANNameLength is NetBox's limit on a VLAN name.
const maxVLANNameLength = 64

// VLANNames maps a VLAN ID to the name sent for that VLAN, whatever the
// device reports. Switches that spell one VLAN differently otherwise rename
// it in NetBox on every run.
type VLANNames map[int]string

// UnmarshalYAML accepts VLAN IDs written as integers or as decimal strings,
// the form the agent's re-encoded Fleet policies use, and refuses a map
// NetBox would refuse or that YAML would have read differently than written:
// a name that is not text (100: 0100 reads as 64), empty or too long, a VLAN
// ID written twice, or one name given to two VLANs.
func (n *VLANNames) UnmarshalYAML(node *yaml.Node) error {
	*n = nil
	if node.Tag == "!!null" {
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return errors.New("vlan.names: expected a mapping of VLAN ID to name")
	}
	names := VLANNames{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := resolveAlias(node.Content[i])
		if key.Tag == "!!merge" {
			return errors.New("vlan.names: a << merge is not supported here; write the map out in full")
		}
		vid, err := vlanNamesKey(key)
		if err != nil {
			return err
		}
		if _, dup := names[vid]; dup {
			return fmt.Errorf("vlan.names: VLAN %d is named twice", vid)
		}
		value := resolveAlias(node.Content[i+1])
		if value.Tag == "!!null" {
			return fmt.Errorf("vlan.names: VLAN %d has no name", vid)
		}
		if value.Tag != "!!str" {
			return fmt.Errorf("vlan.names: VLAN %d: the name must be text; quote it", vid)
		}
		name := strings.TrimSpace(value.Value)
		if name == "" {
			return fmt.Errorf("vlan.names: VLAN %d has no name", vid)
		}
		if utf8.RuneCountInString(name) > maxVLANNameLength {
			return fmt.Errorf("vlan.names: VLAN %d: the name is longer than %d characters", vid, maxVLANNameLength)
		}
		if strings.ContainsFunc(name, unicode.IsControl) {
			return fmt.Errorf("vlan.names: VLAN %d: the name contains a control character", vid)
		}
		names[vid] = name
	}
	named := map[string]int{}
	for _, vid := range slices.Sorted(maps.Keys(names)) {
		if other, dup := named[names[vid]]; dup {
			return fmt.Errorf("vlan.names: VLAN %d and VLAN %d are both named %q", other, vid, names[vid])
		}
		named[names[vid]] = vid
	}
	if len(names) > 0 {
		*n = names
	}
	return nil
}

// vlanNamesKey reads a VLAN ID from a key written in plain decimal, as an
// integer or a string. An integer with a leading zero is refused rather than
// read as YAML reads it, in octal. The agent decodes a policy and encodes it
// again before sending it, so only a policy posted here directly still has
// the text these checks look at.
func vlanNamesKey(key *yaml.Node) (int, error) {
	bad := fmt.Errorf("vlan.names: %q is not a VLAN ID (1-4094)", key.Value)
	if key.Tag != "!!int" && key.Tag != "!!str" {
		return 0, bad
	}
	if key.Value == "" || strings.Trim(key.Value, "0123456789") != "" {
		return 0, bad
	}
	if key.Tag == "!!int" && len(key.Value) > 1 && key.Value[0] == '0' {
		return 0, fmt.Errorf("vlan.names: %q: YAML reads a number with a leading zero as octal; write it without the zero, or quote it", key.Value)
	}
	vid, err := strconv.Atoi(key.Value)
	if err != nil || vid < 1 || vid > 4094 {
		return 0, bad
	}
	return vid, nil
}

// resolveAlias follows an alias to the node it names.
func resolveAlias(n *yaml.Node) *yaml.Node {
	// Bounded rather than a bare loop: yaml.v3 rejects a recursive anchor, but
	// this runs on operator-supplied input and must not be the thing that spins
	// on a malformed document.
	for range 100 {
		if n == nil || n.Kind != yaml.AliasNode {
			return n
		}
		n = n.Alias
	}
	return nil
}
