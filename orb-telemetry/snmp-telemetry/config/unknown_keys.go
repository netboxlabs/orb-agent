package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// yaml.v3 ignores unrecognized keys, so a key written at the wrong nesting
// level decodes without complaint and is then dropped: the setting silently
// never takes effect, and nothing downstream can tell that apart from the
// option being absent. UnknownPolicyKeys finds those keys, and ParsePolicies
// refuses a policy that carries one, so the agent reports it failed with the
// key and where it is rather than running it without the setting.
//
// A key is named by its path in the policy, such as
// scope.targets[0].authentication, never by a line. The agent sends a policy
// re-encoded from the copy it holds, nested under policies.<name> and with
// its keys sorted, so a line of the body this backend receives is no line of
// the YAML the operator wrote, while the path is the same in both.

// narrowedTypes are the blocks whose keys are a closed, documented set, by the
// name a refusal gives the block. The policy map carries operator-chosen names
// with no set to check against, so checking those would refuse correct files.
var narrowedTypes = map[reflect.Type]string{
	reflect.TypeFor[Policy]():         "the policy",
	reflect.TypeFor[PolicyConfig]():   "config",
	reflect.TypeFor[Scope]():          "scope",
	reflect.TypeFor[Target]():         "a target",
	reflect.TypeFor[Authentication](): "authentication",
	reflect.TypeFor[Traps]():          "traps",
}

// credentialParents are the blocks that hold an authentication block one level
// down. A credential written directly under one of them would be dropped, and
// the poll would then fail the same way a wrong community string does.
var credentialParents = map[reflect.Type]bool{
	reflect.TypeFor[Scope]():  true,
	reflect.TypeFor[Target](): true,
}

var authenticationKeys = yamlFields(reflect.TypeFor[Authentication]())

// UnknownPolicyKeys returns an error naming every key, by its path, that a
// policy's config, scope, target, authentication or traps block does not
// know, and the path a credential written one level too high belongs at; nil
// when there is none. A path starts at the policy when the body holds one
// policy, as the agent always sends, and at the top of the body otherwise. A
// body that does not parse is left to the permissive decode, which reports it.
func UnknownPolicyKeys(data []byte) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil || len(doc.Content) == 0 {
		return nil
	}
	root := resolveAlias(doc.Content[0])
	if root.Kind != yaml.MappingNode {
		return nil
	}
	w := &keyWalker{named: make(map[*yaml.Node]bool), walked: make(map[walkStep]bool)}
	for _, top := range mappingPairs(root) {
		if top.name != "policies" {
			continue
		}
		policies := resolveAlias(top.value)
		if policies.Kind != yaml.MappingNode {
			continue
		}
		pairs := mappingPairs(policies)
		for _, p := range pairs {
			path := ""
			if len(pairs) > 1 {
				path = "policies." + p.name
			}
			w.walk(p.value, reflect.TypeFor[Policy](), path)
		}
	}
	return unknownKeysError(w.found)
}

// keyWalker walks a policy body beside the types it decodes into.
type keyWalker struct {
	found []string
	// named holds the key nodes already named: a key inside an anchored block
	// is reached once for the anchor and once more for each alias, and is
	// named once, where it first appears.
	named map[*yaml.Node]bool
	// walked holds each node already walked as a type, so an alias is not
	// walked again and a block that refers to itself ends the walk.
	walked map[walkStep]bool
}

type walkStep struct {
	node *yaml.Node
	typ  reflect.Type
}

func (w *keyWalker) walk(n *yaml.Node, t reflect.Type, path string) {
	n = resolveAlias(n)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	step := walkStep{n, t}
	if w.walked[step] {
		return
	}
	w.walked[step] = true
	switch t.Kind() {
	case reflect.Struct:
		if n.Kind != yaml.MappingNode {
			return
		}
		block, narrowed := narrowedTypes[t]
		fields := yamlFields(t)
		for _, p := range mappingPairs(n) {
			if p.key.Kind != yaml.ScalarNode {
				continue
			}
			key := p.name
			if ft, ok := fields[key]; ok {
				w.walk(p.value, ft, joinPath(path, key))
				continue
			}
			if !narrowed || w.named[p.key] {
				continue
			}
			w.named[p.key] = true
			w.found = append(w.found, describeUnknownKey(path, key, block, credentialParents[t]))
		}
	case reflect.Slice, reflect.Array:
		if n.Kind != yaml.SequenceNode {
			return
		}
		for i, item := range n.Content {
			w.walk(item, t.Elem(), fmt.Sprintf("%s[%d]", path, i))
		}
	case reflect.Map:
		if n.Kind != yaml.MappingNode {
			return
		}
		for _, p := range mappingPairs(n) {
			w.walk(p.value, t.Elem(), joinPath(path, p.name))
		}
	}
}

// describeUnknownKey is one unknown key as a refusal names it: its path, the
// key and its block, and for a credential written one level too high, the
// path it belongs at.
func describeUnknownKey(path, key, block string, credentialParent bool) string {
	desc := fmt.Sprintf("%s: %q is not a key of %s", joinPath(path, key), key, block)
	if _, isCredential := authenticationKeys[key]; credentialParent && isCredential {
		desc += ", it belongs at " + joinPath(path, "authentication."+key)
	}
	return desc
}

// unknownKeysError joins the unknown keys found into one error, nil for none,
// each named once.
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

type mappingPair struct {
	key, value *yaml.Node
	// name is the key as the decode reads it.
	name string
	// merged is set on a key a `<<` merge brings in.
	merged bool
}

// mappingPairs returns a mapping's keys and values, followed by those of the
// mappings it merges in through `<<`, as yaml.v3 decodes them: a key written
// as an alias is the key it names, a !!binary key is the text it encodes, a
// null key is skipped, every key the mapping gives itself is kept (a repeated
// one too, which the decode refuses), and a key the mapping gives itself, or an
// earlier merge gives it, hides the same key from a later merge, which the
// decode never reads. A merge that leads back to a mapping already being read
// is not read again.
func mappingPairs(n *yaml.Node) []mappingPair {
	pairs := appendMappingPairs(nil, n, make(map[*yaml.Node]bool), false)
	given := make(map[string]bool, len(pairs))
	for _, p := range pairs {
		if !p.merged && p.key.Kind == yaml.ScalarNode {
			given[p.name] = true
		}
	}
	return slices.DeleteFunc(pairs, func(p mappingPair) bool {
		if !p.merged || p.key.Kind != yaml.ScalarNode {
			return false
		}
		hidden := given[p.name]
		given[p.name] = true
		return hidden
	})
}

func appendMappingPairs(out []mappingPair, n *yaml.Node, reading map[*yaml.Node]bool, merged bool) []mappingPair {
	if n.Kind != yaml.MappingNode || reading[n] {
		return out
	}
	reading[n] = true
	var merges []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := resolveAlias(n.Content[i]), n.Content[i+1]
		if k.Kind == yaml.ScalarNode && k.ShortTag() == "!!null" {
			continue
		}
		if k.Kind == yaml.ScalarNode && k.ShortTag() == "!!merge" {
			v = resolveAlias(v)
			if v.Kind == yaml.SequenceNode {
				for _, m := range v.Content {
					merges = append(merges, resolveAlias(m))
				}
			} else {
				merges = append(merges, v)
			}
			continue
		}
		out = append(out, mappingPair{k, v, keyName(k), merged})
	}
	for _, m := range merges {
		out = appendMappingPairs(out, m, reading, true)
	}
	return out
}

// keyName is a scalar key as yaml.v3 decodes it into a string: a !!binary
// key is the text it encodes. A key that does not decode is left as written;
// the permissive decode reports it.
func keyName(k *yaml.Node) string {
	if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!binary" {
		return k.Value
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(k.Value), ""))
	if err != nil {
		return k.Value
	}
	return string(decoded)
}

// resolveAlias follows an alias to the node it names.
func resolveAlias(n *yaml.Node) *yaml.Node {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n
}

// joinPath appends a key to a path.
func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// yamlFields returns the type each key of a struct decodes into, by the key,
// as yaml.v3 names them: the field's yaml tag, or its name in lower case
// when the tag gives none, with an inline struct's keys taken as its own.
func yamlFields(t reflect.Type) map[string]reflect.Type {
	fields := make(map[string]reflect.Type)
	for field := range t.Fields() {
		if !field.IsExported() {
			continue
		}
		tag := field.Tag.Get("yaml")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if slices.Contains(strings.Split(opts, ","), "inline") {
			inner := field.Type
			for inner.Kind() == reflect.Pointer {
				inner = inner.Elem()
			}
			if inner.Kind() == reflect.Struct {
				maps.Copy(fields, yamlFields(inner))
			}
			continue
		}
		if name == "" {
			name = strings.ToLower(field.Name)
		}
		fields[name] = field.Type
	}
	return fields
}
