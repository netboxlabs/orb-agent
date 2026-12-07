package config

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// yaml.v3 ignores unrecognized keys, so a key written at the wrong nesting
// level decodes without complaint and is then dropped: the setting silently
// never takes effect, and nothing downstream can tell that apart from the
// option being absent. UnknownPolicyKeys finds those keys, and ParsePolicies
// refuses a policy that carries one, so the agent reports it failed with the
// key and its line rather than running it without the setting.

// unknownFieldRe pulls the line, the key and the type out of a yaml.TypeError
// entry, which reads: `line 5: field snmp_timout not found in type
// config.PolicyConfig`. The key capture allows whitespace: `metrics interval:
// 60` is a valid YAML mapping key, and skipping it would hide the very mistake
// this check exists to catch.
var unknownFieldRe = regexp.MustCompile(`(?s)^(?:line (\d+): )?field (.*) not found in type (\S+)$`)

// narrowedTypes are the blocks whose keys are a closed, documented set, by the
// name a refusal gives the block. The policy map carries operator-chosen names
// with no set to check against, so checking those would refuse correct files.
var narrowedTypes = map[string]string{
	"config.Policy":         "the policy",
	"config.PolicyConfig":   "config",
	"config.Scope":          "scope",
	"config.Target":         "a target",
	"config.Authentication": "authentication",
	"config.Traps":          "traps",
}

// credentialParents are the blocks that hold an authentication block one level
// down. A credential written directly under one of them would be dropped, and
// the poll would then fail the same way a wrong community string does.
var credentialParents = map[string]bool{
	"config.Scope":  true,
	"config.Target": true,
}

// UnknownPolicyKeys returns an error naming every key, and its line, that a
// policy's config, scope, target, authentication or traps block does not know,
// and the path a credential written one level too high belongs at; nil when
// there is none. The body is decoded a second time, strictly, only to find
// them; a syntax error is left to the permissive decode, which reports it.
func UnknownPolicyKeys(data []byte) error {
	var throwaway Policies
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var typeErr *yaml.TypeError
	if err := dec.Decode(&throwaway); err == nil || !errors.As(err, &typeErr) {
		return nil
	}
	authKeys := yamlFieldNames(reflect.TypeFor[Authentication]())
	var found []string
	for _, entry := range typeErr.Errors {
		match := unknownFieldRe.FindStringSubmatch(entry)
		if match == nil {
			continue
		}
		block, ok := narrowedTypes[match[3]]
		if !ok {
			continue
		}
		line, key := match[1], match[2]
		desc := describeUnknownKey(line, key, block)
		if credentialParents[match[3]] && authKeys[key] {
			desc += ", it belongs at authentication." + key
		}
		found = append(found, desc)
	}
	return unknownKeysError(found)
}

// describeUnknownKey is one unknown key as a refusal names it.
func describeUnknownKey(line, key, block string) string {
	if line == "" {
		return fmt.Sprintf("%q is not a key of %s", key, block)
	}
	return fmt.Sprintf("line %s: %q is not a key of %s", line, key, block)
}

// unknownKeysError joins the unknown keys found into one error, nil for none.
// yaml.v3 reports a key inside an anchored block once for each alias of the
// block, all at the anchor's line, so each is named once, where it first
// appears.
func unknownKeysError(found []string) error {
	seen := make(map[string]bool, len(found))
	found = slices.DeleteFunc(found, func(desc string) bool {
		dup := seen[desc]
		seen[desc] = true
		return dup
	})
	switch len(found) {
	case 0:
		return nil
	case 1:
		return errors.New("unknown policy key: " + found[0])
	default:
		return errors.New("unknown policy keys: " + strings.Join(found, "; "))
	}
}

// yamlFieldNames returns the yaml key each field of a struct accepts.
func yamlFieldNames(t reflect.Type) map[string]bool {
	names := make(map[string]bool)
	for field := range t.Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
		if name != "" && name != "-" {
			names[name] = true
		}
	}
	return names
}
