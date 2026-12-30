package mapping

import (
	"fmt"
	"regexp"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// CompiledPattern wraps a pattern with its pre-compiled regex
type CompiledPattern struct {
	Pattern *regexp.Regexp
	Type    string
}

// PatternMatcher handles interface name pattern matching with caching
type PatternMatcher struct {
	compiledPatterns []CompiledPattern
}

// NewPatternMatcher creates a PatternMatcher with pre-compiled patterns
func NewPatternMatcher(patterns []config.InterfacePattern) (*PatternMatcher, error) {
	compiled := make([]CompiledPattern, 0, len(patterns))

	for i, pattern := range patterns {
		regex, err := regexp.Compile(pattern.Match)
		if err != nil {
			return nil, fmt.Errorf("failed to compile pattern %d ('%s'): %w", i, pattern.Match, err)
		}
		compiled = append(compiled, CompiledPattern{
			Pattern: regex,
			Type:    pattern.Type,
		})
	}

	return &PatternMatcher{compiledPatterns: compiled}, nil
}

// userPatterns returns the compiled user patterns, which come first.
func (pm *PatternMatcher) userPatterns(userPatternCount int) []CompiledPattern {
	return pm.compiledPatterns[:min(userPatternCount, len(pm.compiledPatterns))]
}

// builtinPatterns returns the compiled built-in patterns, which follow the
// user patterns.
func (pm *PatternMatcher) builtinPatterns(userPatternCount int) []CompiledPattern {
	return pm.compiledPatterns[min(userPatternCount, len(pm.compiledPatterns)):]
}

// bestBuiltin returns the built-in pattern with the longest match for name;
// on equal lengths the earlier pattern wins, as in findBestMatch.
func (pm *PatternMatcher) bestBuiltin(name string, userPatternCount int) (CompiledPattern, bool) {
	var best CompiledPattern
	bestLength := 0
	for _, compiled := range pm.builtinPatterns(userPatternCount) {
		if match := compiled.Pattern.FindString(name); len(match) > bestLength {
			best, bestLength = compiled, len(match)
		}
	}
	return best, bestLength > 0
}

// matchBuiltin returns the type of the built-in pattern that best matches
// name, and the slowest rate in Mbps that the name states, or 0 when it
// states none.
func (pm *PatternMatcher) matchBuiltin(name string, userPatternCount int) (patternType string, minRateMbps int64) {
	compiled, ok := pm.bestBuiltin(name, userPatternCount)
	if !ok {
		return "", 0
	}
	return compiled.Type, builtinMinRateMbps[compiled.Pattern.String()]
}

// isLag reports whether a built-in pattern knows the whole name as a LAG's.
// That of a unit or a layer on a LAG, such as "ae1.10", only starts with one.
func (pm *PatternMatcher) isLag(name string, userPatternCount int) bool {
	if pm == nil {
		return false
	}
	best, ok := pm.bestBuiltin(name, userPatternCount)
	return ok && best.Type == netboxLagType && best.Pattern.FindString(name) == name
}

// findBestMatch finds the most specific (longest) match in a pattern list
func (pm *PatternMatcher) findBestMatch(interfaceName string, patterns []CompiledPattern) string {
	bestMatchLength := 0
	bestMatchType := ""

	for _, compiled := range patterns {
		match := compiled.Pattern.FindString(interfaceName)
		if match != "" {
			matchLength := len(match)
			if matchLength > bestMatchLength {
				bestMatchLength = matchLength
				bestMatchType = compiled.Type
			}
		}
	}

	return bestMatchType
}

// MergePatterns merges user patterns with built-in defaults
// User patterns always come first (highest priority)
func MergePatterns(userPatterns []config.InterfacePattern, includeDefaults bool) []config.InterfacePattern {
	if !includeDefaults {
		return userPatterns
	}

	merged := make([]config.InterfacePattern, 0, len(userPatterns)+len(DefaultInterfacePatterns))

	// User patterns first (highest priority)
	if len(userPatterns) > 0 {
		merged = append(merged, userPatterns...)
	}

	// Built-in patterns as fallback
	merged = append(merged, DefaultInterfacePatterns...)

	return merged
}
