package policy

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/collector"
	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/config"
	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/gnmi"
	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/metrics"
	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/profiles"
)

type spyCollector struct {
	mu      sync.Mutex
	started []collector.Options
	hosts   []string
	ports   []uint16
	attrs   map[string]config.Attributes
	forgot  []string
}

func (s *spyCollector) StartPolicy(string) {}

func (s *spyCollector) CollectTarget(_ context.Context, t config.Target, o collector.Options) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started = append(s.started, o)
	s.hosts = append(s.hosts, t.Host)
	s.ports = append(s.ports, t.Port)
	if s.attrs == nil {
		s.attrs = map[string]config.Attributes{}
	}
	s.attrs[t.Host] = t.Attributes
	return nil
}

func (s *spyCollector) ForgetPolicy(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgot = append(s.forgot, name)
}

func (s *spyCollector) TargetStatuses(string) []collector.TargetStatus { return nil }

func (s *spyCollector) ProfileAttribute(string) (name, profile string, ok bool) { return "", "", false }

// forgotten is what the lifecycle tests assert on.
func (s *spyCollector) forgotten() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.forgot...)
}

// startedHosts is what the sweep tests assert on: bare hosts, in start order.
func (s *spyCollector) startedHosts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.hosts...)
}

func intp(i int) *int { return &i }

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestRunnerStartsExplicitTargetsWithTheirModes(t *testing.T) {
	spy := &spyCollector{}
	policy := config.Policy{
		Config: config.PolicyConfig{MetricsInterval: intp(30), Mode: "sample"},
		Scope:  config.Scope{Targets: []config.Target{{Host: "10.0.0.1", Port: 9339}, {Host: "10.0.0.2", Mode: "on_change"}}},
	}
	r, err := NewRunner(context.Background(), quietLogger(), "p", policy, spy, &gnmi.FakeDialer{})
	require.NoError(t, err)
	r.Start()
	require.NoError(t, r.Stop())
	spy.mu.Lock()
	defer spy.mu.Unlock()
	require.Len(t, spy.started, 2)
	assert.Equal(t, []string{"10.0.0.1", "10.0.0.2"}, spy.hosts)
	assert.Equal(t, []uint16{9339, config.DefaultGNMIPort}, spy.ports, "a target with no port dials the gNMI default")
	assert.Equal(t, 30*time.Second, spy.started[0].MetricsInterval)
	assert.Equal(t, "sample", spy.started[0].Mode, "the policy's mode")
	assert.Equal(t, "on_change", spy.started[1].Mode, "the target's mode wins")
	assert.Equal(t, "p", spy.started[0].PolicyName)
	assert.Equal(t, []string{"p"}, spy.forgot, "stop forgets the policy once")
}

func TestRunnerRejectsAMissingInterval(t *testing.T) {
	_, err := NewRunner(context.Background(), quietLogger(), "p", config.Policy{Scope: config.Scope{Targets: []config.Target{{Host: "h"}}}}, &spyCollector{}, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "metrics_interval must be from 1")
}

func TestRunnerSweepsARangeBeforeSubscribing(t *testing.T) {
	spy := &spyCollector{}
	// The per-host dialer answers every probe with its own session, so every
	// address is admitted and concurrent probes share no fake; a /29 is six
	// hosts because the network and broadcast addresses are dropped.
	policy := config.Policy{
		Config: config.PolicyConfig{MetricsInterval: intp(10)},
		Scope:  config.Scope{Targets: []config.Target{{Host: "10.0.0.0/29", Port: 9339}}},
	}
	r, err := NewRunner(context.Background(), quietLogger(), "p", policy, spy, newPerHostDialer(nil))
	require.NoError(t, err)
	r.Start()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		spy.mu.Lock()
		n := len(spy.started)
		spy.mu.Unlock()
		if n == 6 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	require.NoError(t, r.Stop())
	spy.mu.Lock()
	defer spy.mu.Unlock()
	assert.Len(t, spy.started, 6)
	for _, h := range spy.hosts {
		assert.NotContains(t, h, ":", "an expanded host carries no port")
	}
}

func TestRunnerRegistersPolicyHealthWithoutAdmittedTargets(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	metrics.SetMeterProviderForTest(provider)
	t.Cleanup(metrics.ResetMeter)

	store, err := profiles.LoadProfiles("", quietLogger())
	require.NoError(t, err)
	dialer := newPerHostDialer(nil)
	dialer.defaultCapsErr = dialingErr()
	dialer.blockOn = make(chan struct{})
	c := collector.New(dialer, store, quietLogger())
	t.Cleanup(c.Close)
	policy := config.Policy{
		Config: config.PolicyConfig{MetricsInterval: intp(10)},
		Scope:  config.Scope{Targets: []config.Target{{Host: "10.0.0.0/30"}}},
	}
	r, err := NewRunner(context.Background(), quietLogger(), "p", policy, c, dialer)
	require.NoError(t, err)
	var unblock sync.Once
	stopped := false
	t.Cleanup(func() {
		unblock.Do(func() { close(dialer.blockOn) })
		if !stopped {
			_ = r.Stop()
		}
	})
	r.Start()
	require.Eventually(t, func() bool { return len(dialer.dialedHosts()) > 0 }, 3*time.Second, 5*time.Millisecond)

	collect := func() map[string]metricdata.Metrics {
		t.Helper()
		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		result := map[string]metricdata.Metrics{}
		for _, scope := range rm.ScopeMetrics {
			name, ok := scope.Scope.Attributes.Value(attribute.Key(metrics.PolicyNameAttribute))
			if ok && name.AsString() == "p" {
				for _, m := range scope.Metrics {
					result[m.Name] = m
				}
			}
		}
		return result
	}
	checkBaseline := func() {
		t.Helper()
		got := collect()
		for _, name := range []string{
			"gnmi.subscription_reconnects_total", "gnmi.mode_fallback_total",
			"gnmi.profile_fallback_total", "gnmi.exports_failed_total", "gnmi.updates_dropped_total",
		} {
			m, ok := got[name]
			require.True(t, ok, "%s", name)
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok, "%s", name)
			want := 1
			if name == "gnmi.updates_dropped_total" {
				want = 4
			}
			require.Len(t, sum.DataPoints, want, "%s", name)
			for _, point := range sum.DataPoints {
				assert.Zero(t, point.Value, "%s", name)
			}
		}
	}
	checkBaseline()
	unblock.Do(func() { close(dialer.blockOn) })
	require.Eventually(t, func() bool {
		msg, _ := r.SweepError()
		return msg != ""
	}, 3*time.Second, 5*time.Millisecond)
	assert.Empty(t, r.TargetStatuses())
	checkBaseline()
	require.NoError(t, r.Stop())
	stopped = true
	assert.Empty(t, collect())
}

func TestRunnerStopWaitsForTheSweep(t *testing.T) {
	spy := &spyCollector{}
	policy := config.Policy{
		Config: config.PolicyConfig{MetricsInterval: intp(10)},
		Scope:  config.Scope{Targets: []config.Target{{Host: "10.0.0.0/24", Port: 9339}}},
	}
	// blockOn ignores ctx on purpose: it models a probe already past the point
	// of cancellation, so this measures whether Stop waits for the sweep
	// goroutine, not whether cancellation propagates.
	dialer := newPerHostDialer(nil)
	dialer.blockOn = make(chan struct{})
	r, err := NewRunner(context.Background(), quietLogger(), "p", policy, spy, dialer)
	require.NoError(t, err)
	r.Start()
	require.Eventually(t, func() bool { return len(dialer.dialedHosts()) > 0 }, 3*time.Second, 5*time.Millisecond)
	stopped := make(chan struct{})
	go func() {
		_ = r.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned while the sweep was still probing")
	case <-time.After(150 * time.Millisecond):
	}
	close(dialer.blockOn)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return after the sweep was released")
	}
	spy.mu.Lock()
	defer spy.mu.Unlock()
	assert.Equal(t, []string{"p"}, spy.forgot, "the policy is forgotten after the sweep ended")
}

// The path probes a session runs before it opens a stream are bounded by the
// policy, not by the loop's own context, so the probe timeout has to reach the
// collector with the target it applies to. What passes is the field as written,
// not the resolved value: the sweep's three-second default is a reachability
// check on an address that answers or does not, while a path probe waits on a
// live device's Get, and resolving here would have handed the shorter of the
// two to both and pruned a slow but healthy path. An unset field passes zero,
// which leaves the session on its own default.
func TestRunnerHandsTheCollectorTheProbeTimeoutAsWritten(t *testing.T) {
	start := func(cfg config.PolicyConfig) collector.Options {
		spy := &spyCollector{}
		cfg.MetricsInterval = intp(30)
		r, err := NewRunner(context.Background(), quietLogger(), "p",
			config.Policy{Config: cfg, Scope: config.Scope{Targets: []config.Target{{Host: "10.0.0.1"}}}},
			spy, &gnmi.FakeDialer{})
		require.NoError(t, err)
		r.Start()
		require.NoError(t, r.Stop())
		spy.mu.Lock()
		defer spy.mu.Unlock()
		require.Len(t, spy.started, 1)
		return spy.started[0]
	}

	assert.Zero(t, start(config.PolicyConfig{}).ProbeTimeout,
		"a policy that names no probe timeout hands over none, leaving the session its own default")
	assert.Equal(t, 750*time.Millisecond, start(config.PolicyConfig{ProbeTimeoutMs: 750}).ProbeTimeout,
		"a policy that names one hands over what it named")
}
