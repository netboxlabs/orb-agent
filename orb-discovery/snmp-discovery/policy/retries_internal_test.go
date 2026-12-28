package policy

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/snmp"
)

// retryAgents answers every walk and records the retries each client was
// built with, telling a probe from a crawl by its timeout.
type retryAgents struct {
	probeTimeout time.Duration
	mu           sync.Mutex
	probes       []int
	crawls       []int
}

func (a *retryAgents) dial(host string, _ uint16, retries int, timeout time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if timeout == a.probeTimeout {
		a.probes = append(a.probes, retries)
	} else {
		a.crawls = append(a.crawls, retries)
	}
	return &rowWalker{rows: agentRows(host)}, nil
}

// retriesPolicy is a one-host policy with retriesLine, indented under config,
// added to its config.
func retriesPolicy(retriesLine string) string {
	return fmt.Sprintf(`
policies:
  p1:
    config:
      timeout: 10
      snmp_timeout: 3
      snmp_probe_timeout: 1
%s
    scope:
      authentication:
        protocol_version: SNMPv2c
        community: example-community
      targets:
        - host: 192.0.2.1
`, retriesLine)
}

// A crawl resends a request that gets no answer three times unless the policy
// says otherwise, and never when it says 0. A probe sends once whatever the
// policy says.
func TestCrawlRetries(t *testing.T) {
	for name, tc := range map[string]struct {
		line string
		want int
	}{
		"unset":      {line: "", want: 3},
		"zero":       {line: "      retries: 0", want: 0},
		"at the cap": {line: "      retries: 10", want: 10},
	} {
		t.Run(name, func(t *testing.T) {
			agents := &retryAgents{probeTimeout: time.Second}
			r, _ := newPolicyRunner(t, retriesPolicy(tc.line), agents.dial, &recordingClient{}, discardLogger())
			target := config.Target{Host: "192.0.2.1", Port: 161}

			_, _, _, err := r.queryTarget(context.Background(), 0, target)
			require.NoError(t, err)
			require.True(t, r.probeTarget(context.Background(), target))

			agents.mu.Lock()
			defer agents.mu.Unlock()
			require.NotEmpty(t, agents.crawls)
			for _, got := range agents.crawls {
				assert.Equal(t, tc.want, got)
			}
			assert.Equal(t, []int{0}, agents.probes)
		})
	}
}

// A retries count outside 0 to 10 is refused when the policy is parsed, and
// by NewRunner for a policy that did not come through the parser.
func TestRetriesOutOfRangeRefused(t *testing.T) {
	cases := map[int]string{
		-1: "retries must not be negative",
		11: "retries must be at most 10",
	}

	m, err := NewManager(context.Background(), discardLogger(), nil, nil)
	require.NoError(t, err)
	for retries, want := range cases {
		_, err := m.ParsePolicies([]byte(retriesPolicy(fmt.Sprintf("      retries: %d", retries))))
		require.Error(t, err, retries)
		assert.Contains(t, err.Error(), want)
	}

	scope := config.Scope{Targets: []config.Target{{Host: "192.0.2.1", Port: 161}}}
	for retries, want := range cases {
		p := config.Policy{Config: config.PolicyConfig{Retries: &retries}, Scope: scope}
		r, err := NewRunner(context.Background(), discardLogger(), "p1", p, nil, (&retryAgents{}).dial,
			&config.Mapping{}, nil, nil, NewRunStore())
		require.Error(t, err, retries)
		assert.Contains(t, err.Error(), want)
		assert.Nil(t, r)
	}
}
