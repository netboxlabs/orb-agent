package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

// captureWarnings is the refusal UnknownPolicyKeys gives a body, "" for none.
func captureWarnings(t *testing.T, yamlText string) string {
	t.Helper()
	if err := UnknownPolicyKeys([]byte(yamlText)); err != nil {
		return err.Error()
	}
	return ""
}

// A mistyped config key is dropped by the permissive decode, and this backend
// parses config keys it does not act on, so without the warning the operator
// sees no difference between a typo and the option being absent.
func TestMistypedConfigKeyIsReported(t *testing.T) {
	out := captureWarnings(t, `
policies:
  p1:
    config:
      metrics_interval: 60
      snmp_timout: 10
    scope:
      authentication:
        protocol_version: v2c
        community: public
      targets:
        - host: 192.0.2.1
`)
	require.Contains(t, out, "snmp_timout")
	assert.NotContains(t, out, "belongs at", "a key matching no known block must not get an invented suggestion")
}

// Credentials written one level up, directly under scope, are silently dropped
// and the run then fails as if the community string were wrong.
func TestMisplacedCredentialNamesTheCorrectPath(t *testing.T) {
	out := captureWarnings(t, `
policies:
  p1:
    config:
      metrics_interval: 60
    scope:
      protocol_version: v2c
      community: public
      targets:
        - host: 192.0.2.1
`)
	assert.Equal(t, `unknown policy keys: scope.protocol_version: "protocol_version" is not a key of scope, it belongs at scope.authentication.protocol_version; `+
		`scope.community: "community" is not a key of scope, it belongs at scope.authentication.community`, out,
		"the refusal must name the path the key belongs at")
}

// A credential written directly under a target belongs at that target's own
// authentication block, so the path it is named at keeps the target's index.
func TestMisplacedTargetCredentialNamesThatTargetsPath(t *testing.T) {
	out := captureWarnings(t, `
policies:
  p1:
    config:
      metrics_interval: 60
    scope:
      targets:
        - host: 192.0.2.1
          authentication:
            protocol_version: v2c
            community: public
        - host: 192.0.2.2
          community: public
`)
	assert.Equal(t, `unknown policy key: scope.targets[1].community: "community" is not a key of a target, it belongs at scope.targets[1].authentication.community`, out)
}

func TestUnknownKeyInsideAuthenticationIsReported(t *testing.T) {
	out := captureWarnings(t, `
policies:
  p1:
    config:
      metrics_interval: 60
    scope:
      authentication:
        protocol_version: v3
        auth_protocl: SHA
      targets:
        - host: 192.0.2.1
`)
	require.Contains(t, out, "auth_protocl")
}

func TestUnknownKeyOnATargetIsReported(t *testing.T) {
	out := captureWarnings(t, `
policies:
  p1:
    config:
      metrics_interval: 60
    scope:
      authentication:
        protocol_version: v2c
        community: public
      targets:
        - host: 192.0.2.1
          prt: 1161
`)
	require.Contains(t, out, "prt")
}

// `metrics interval: 60` is a valid YAML mapping key, and yaml.v3 reports it
// with the space intact. Requiring a single non-whitespace token would skip the
// entry, hiding the very mistake this warning exists to surface.
func TestKeyContainingWhitespaceIsReported(t *testing.T) {
	out := captureWarnings(t, `
policies:
  p1:
    config:
      metrics interval: 60
    scope:
      targets:
        - host: 192.0.2.1
`)
	require.Contains(t, out, "metrics interval")
}

// Policy names are operator-chosen, so nothing in the policy map itself has a
// closed set of keys to check against.
func TestPolicyNamesStaySilent(t *testing.T) {
	out := captureWarnings(t, `
policies:
  anything_at_all:
    config:
      metrics_interval: 60
    scope:
      authentication:
        protocol_version: v2c
        community: public
      targets:
        - host: 192.0.2.1
`)
	assert.Empty(t, out, "a valid policy must not be refused")
}

func TestValidPolicyIsSilent(t *testing.T) {
	out := captureWarnings(t, `
policies:
  p1:
    config:
      metrics_interval: 60
      profiles_dir: /etc/snmp
      snmp_timeout: 5
      retries: 2
    scope:
      authentication:
        protocol_version: SNMPv3
        security_level: authPriv
        username: u
        auth_protocol: SHA
        auth_passphrase: p
        priv_protocol: AES
        priv_passphrase: p
        context_name: ctx
      targets:
        - host: 192.0.2.1
          port: 161
          id: dev1
          authentication:
            protocol_version: v2c
            community: public
`)
	assert.Empty(t, out, "a valid policy must not be refused")
}

// attributes is a closed key in scope and in a target, and the keys inside it
// are operator-chosen, so neither level may be refused.
func TestAttributesAreSilent(t *testing.T) {
	out := captureWarnings(t, `
policies:
  p1:
    config:
      metrics_interval: 60
    scope:
      attributes:
        site: dc-west
        netbox.tenant: tenant-a
      authentication:
        protocol_version: v2c
        community: public
      targets:
        - host: 192.0.2.1
          attributes:
            site: dc-east
            rack_units: 2
`)
	assert.Empty(t, out, "attributes must not be refused in scope or in a target")
}

// schedule is a policy field the discovery backends implement and this one does
// not: every target is scheduled on metrics_interval, and nothing reads a cron
// expression. Carrying the field made a policy asking to be polled at specific
// times poll continuously instead, with nothing said about it. It is reported as
// an unrecognised key rather than accepted, so an operator moving a policy from a
// discovery backend is told the field does nothing here.
func TestScheduleIsReportedAsUnsupported(t *testing.T) {
	out := captureWarnings(t, `
policies:
  p1:
    config:
      schedule: "* * * * *"
      metrics_interval: 60
    scope:
      authentication:
        protocol_version: v2c
        community: public
      targets:
        - host: 192.0.2.1
`)
	assert.Contains(t, out, "schedule", "a policy asking for a cron schedule must be told this backend does not honour one")
}

func TestMalformedYamlIsLeftToThePermissiveDecode(t *testing.T) {
	out := captureWarnings(t, "policies: [this is not a map")
	assert.Empty(t, out, "syntax errors are reported by the real decode")
}

// A key inside an anchored block is reached once for the anchor and once more
// for each alias, even with another unknown key found between them; the
// refusal names it once, where it first appears. With more than one policy in
// the body, a path starts at the top of the body, so it says which policy.
func TestAKeyInAnAliasedBlockIsNamedOnce(t *testing.T) {
	out := captureWarnings(t, "policies:\n  p1:\n    config: &cfg\n      metrics_interval: 30\n      metrics_intervall: 60\n    scope:\n      targets:\n        - host: 192.0.2.1\n          prt: 1\n  p2:\n    config: *cfg\n    scope:\n      targets:\n        - host: 192.0.2.2\n")
	assert.Equal(t, `unknown policy keys: policies.p1.config.metrics_intervall: "metrics_intervall" is not a key of config; policies.p1.scope.targets[0].prt: "prt" is not a key of a target`, out)
}

// A key in a mapping merged into several targets is named once, at the first
// target that merges it.
func TestAKeyInAMergedMappingIsNamedOnce(t *testing.T) {
	out := captureWarnings(t, `
policies:
  p1:
    config:
      metrics_interval: 60
    scope:
      targets:
        - &base
          host: 192.0.2.1
          prt: 1161
        - <<: *base
          host: 192.0.2.2
`)
	assert.Equal(t, `unknown policy key: scope.targets[0].prt: "prt" is not a key of a target`, out)
}

// A key written as an alias is the key it names, so it is checked like any
// other: here the alias names "prt" under a target.
func TestAKeyWrittenAsAnAliasIsChecked(t *testing.T) {
	out := captureWarnings(t, "policies:\n  p1:\n    config:\n      metrics_interval: 60\n    scope:\n      attributes:\n        marker: &key prt\n      targets:\n        - host: 192.0.2.1\n          *key : 1161\n")
	assert.Equal(t, `unknown policy key: scope.targets[0].prt: "prt" is not a key of a target`, out)
}

// A !!binary key is the text it encodes, as the decode reads it: a known key
// written that way is accepted, an unknown one is named by its text, and a
// policies wrapper written that way is still checked.
func TestABinaryKeyIsTheTextItEncodes(t *testing.T) {
	accepted := captureWarnings(t, "policies:\n  p1:\n    config:\n      metrics_interval: 60\n    scope:\n      targets:\n        - !!binary aG9zdA==: 192.0.2.1\n")
	assert.Empty(t, accepted, "!!binary aG9zdA== is host")

	named := captureWarnings(t, "policies:\n  p1:\n    config:\n      metrics_interval: 60\n      !!binary Ym9ndXM=: 1\n    scope:\n      targets:\n        - host: 192.0.2.1\n")
	assert.Equal(t, `unknown policy key: config.bogus: "bogus" is not a key of config`, named)

	wrapped := captureWarnings(t, "!!binary cG9saWNpZXM=:\n  p1:\n    config:\n      metrics_interval: 60\n      bogus: 1\n    scope:\n      targets:\n        - host: 192.0.2.1\n")
	assert.Equal(t, `unknown policy key: config.bogus: "bogus" is not a key of config`, wrapped)
}

// The decode skips a null key, so it is not refused either.
func TestANullKeyIsSkippedAsTheDecodeSkipsIt(t *testing.T) {
	out := captureWarnings(t, "policies:\n  p1:\n    config:\n      metrics_interval: 60\n      ~: 1\n    scope:\n      targets:\n        - host: 192.0.2.1\n")
	assert.Empty(t, out)
}

// Every key a mapping gives itself is checked, a repeated one too: the decode
// refuses the repeat, and the check does not rely on it having run first.
func TestEveryKeyAMappingGivesItselfIsChecked(t *testing.T) {
	out := captureWarnings(t, "policies:\n  p1:\n    config:\n      metrics_interval: 60\n    config:\n      bogus: 1\n    scope:\n      targets:\n        - host: 192.0.2.1\n")
	assert.Equal(t, `unknown policy key: config.bogus: "bogus" is not a key of config`, out)
}

// A block the policy gives itself hides the same block from a mapping it
// merges, which the decode never reads, so a key only that merged block holds
// is not refused.
func TestAKeyOnlyInAMergedBlockThePolicyOverridesIsNotRefused(t *testing.T) {
	out := captureWarnings(t, "policies:\n  p1:\n    <<: {config: {bogus: 1}}\n    config:\n      metrics_interval: 60\n    scope:\n      targets:\n        - host: 192.0.2.1\n")
	assert.Empty(t, out, "the merged config is never decoded, so its keys must not refuse the policy")
}

// A merged key the block does not override is decoded, so an unknown one is
// still refused.
func TestAnUnknownKeyMergedIntoABlockIsRefused(t *testing.T) {
	out := captureWarnings(t, "policies:\n  p1:\n    config:\n      <<: {metrics_interval: 5, bogus: 1}\n      metrics_interval: 60\n    scope:\n      targets:\n        - host: 192.0.2.1\n")
	assert.Equal(t, `unknown policy key: config.bogus: "bogus" is not a key of config`, out)
}

// The refusal names each unknown key with its path and its block, so the
// reason the agent reports points at them.
func TestRefusalNamesEveryKeyWithItsPath(t *testing.T) {
	out := captureWarnings(t, "policies:\n  p1:\n    config:\n      bogus: 1\n    scope:\n      targets:\n        - host: 192.0.2.1\n          prt: 1\n")
	assert.Equal(t, `unknown policy keys: config.bogus: "bogus" is not a key of config; scope.targets[0].prt: "prt" is not a key of a target`, out)
}

// The agent sends a policy re-encoded from the copy it holds: nested under
// policies.<name>, with its keys sorted. The lines of that body are not the
// operator's, so a refusal names paths, which are the same in both bodies.
func TestARefusalNamesTheSamePathsInTheBodyTheAgentSends(t *testing.T) {
	written := `config:
  snmp_timout: 5
  metrics_interval: 60
scope:
  targets:
    - host: 192.0.2.1
      zz_port: 161
`
	var body map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(written), &body))
	sent, err := yaml.Marshal(map[string]any{"policies": map[string]any{"p1": body}})
	require.NoError(t, err)

	want := `unknown policy keys: config.snmp_timout: "snmp_timout" is not a key of config; scope.targets[0].zz_port: "zz_port" is not a key of a target`
	assert.Equal(t, want, captureWarnings(t, string(sent)))
	assert.Equal(t, want, captureWarnings(t, "policies:\n  p1:\n"+indent(written, "    ")))
}

// A block that refers to itself ends the walk rather than looping.
func TestABlockThatRefersToItselfEndsTheWalk(t *testing.T) {
	out := captureWarnings(t, "policies:\n  p1:\n    config: &cfg\n      metrics_interval: 60\n      again: *cfg\n")
	if out != "" {
		assert.Equal(t, `unknown policy key: config.again: "again" is not a key of config`, out)
	}
}

// indent puts prefix before every line of text.
func indent(text, prefix string) string {
	lines := strings.SplitAfter(text, "\n")
	for i, line := range lines {
		if line != "" {
			lines[i] = prefix + line
		}
	}
	return strings.Join(lines, "")
}

// A misspelled key under scope.traps is dropped like any other unknown key,
// so the block is one of the narrowed types the warning covers.
func TestUnknownKeyInsideTrapsIsReported(t *testing.T) {
	out := captureWarnings(t, `
policies:
  p1:
    config:
      metrics_interval: 60
    scope:
      authentication:
        protocol_version: v2c
        community: public
      targets:
        - host: 192.0.2.1
      traps:
        listen: "0.0.0.0:162"
        accept_unknown: true
`)
	require.Contains(t, out, "accept_unknown")
	assert.NotContains(t, out, "belongs at")
}
