package config

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"
)

// go-yaml ignores unrecognized keys, so a key written at the wrong nesting
// level decodes without complaint and is then dropped: the setting silently
// never takes effect, and nothing downstream can tell that apart from the
// option being absent. WarnUnknownPolicyKeys keeps the permissive decode and
// reports those keys instead.

// unknownFieldRe pulls the key and the type out of a strict decode's entry
// (see strictEntries), which reads:
// `line 5: field discover_modules not found in type config.Options`.
// The key capture allows whitespace: `discover modules: full` is a valid YAML
// mapping key, and skipping it would hide the very mistake this warning exists
// to surface.
var unknownFieldRe = regexp.MustCompile(`field (.+) not found in type (\S+)$`)

// narrowedTypes are the blocks whose keys are a closed, documented set. The
// policy map, scope entries and surrounding YAML carry operator-chosen keys
// and anchors with no set to check against, so reporting those would fire on
// correct files and train operators to ignore the warning.
var narrowedTypes = map[string]bool{
	"config.PolicyConfig": true,
	"config.Options":      true,
}

// WarnUnknownPolicyKeys logs one warning per unrecognized key in a policy's
// config or options block, naming the path the key belongs at when it is a
// field of the options block one level down.
//
// Decoding happens a second time purely to collect the report; the error is
// never returned, so an unrecognized key stays non-fatal.
func WarnUnknownPolicyKeys(data []byte, logger *slog.Logger) {
	if logger == nil {
		return
	}
	var throwaway Policies
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	entries := strictEntries(dec.Decode(&throwaway))
	if entries == nil {
		// No unknown fields, or a syntax error the permissive decode reports.
		return
	}
	optionKeys := yamlFieldNames(reflect.TypeFor[Options]())
	for _, entry := range entries {
		match := unknownFieldRe.FindStringSubmatch(entry)
		if match == nil || !narrowedTypes[match[2]] {
			continue
		}
		key := match[1]
		if match[2] == "config.PolicyConfig" && optionKeys[key] {
			logger.Warn("ignoring unrecognized config key",
				"key", key, "did_you_mean", "options."+key, "detail", entry)
			continue
		}
		logger.Warn("ignoring unrecognized policy key", "key", key, "detail", entry)
	}
}

// strictEntries returns each entry of a strict decode's error as
// `line N: message`, or nil when err holds none, as a syntax error does not.
func strictEntries(err error) []string {
	var loadErrs *yaml.LoadErrors
	if !errors.As(err, &loadErrs) {
		return nil
	}
	entries := make([]string, 0, len(loadErrs.Errors))
	for _, e := range loadErrs.Errors {
		entries = append(entries, fmt.Sprintf("line %d: %s", e.Mark.Line, e.Message))
	}
	return entries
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
