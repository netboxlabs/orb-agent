package collector

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/gnmi"
	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/metrics"
	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/profiles"
)

// The counters a policy's scope carries about the backend itself, as the
// exporter writes them.
const (
	reconnectsSeries       = "gnmi.subscription_reconnects_total"
	modeFallbacksSeries    = "gnmi.mode_fallback_total"
	profileFallbacksSeries = "gnmi.profile_fallback_total"
	exportsFailedSeries    = "gnmi.exports_failed_total"
	updatesDroppedSeries   = "gnmi.updates_dropped_total"
)

// policyHealthSeries is every one of them.
var policyHealthSeries = []string{reconnectsSeries, modeFallbacksSeries, profileFallbacksSeries, exportsFailedSeries, updatesDroppedSeries}

// counted reads one collection's value of a policy's counter, for reason
// when the counter has reasons, and whether the policy's scope carried it.
func counted(t *testing.T, by map[string]map[string]metricdata.Metrics, policy, name, reason string) (int64, bool) {
	t.Helper()
	m, ok := by[policy][name]
	if !ok {
		return 0, false
	}
	sum, isSum := m.Data.(metricdata.Sum[int64])
	require.True(t, isSum, "%s is a counter", name)
	require.True(t, sum.IsMonotonic, "%s only grows", name)
	require.Equal(t, metricdata.CumulativeTemporality, sum.Temporality)
	for _, pt := range sum.DataPoints {
		if v, _ := pt.Attributes.Value(dropReasonAttr); v.AsString() == reason {
			return pt.Value, true
		}
	}
	return 0, false
}

// serve starts a collector on a session and has it collect one target for
// policy.
func serve(t *testing.T, sess *gnmi.FakeSession, store *profiles.Store, budget *Budget, policy, host string) *Collector {
	t.Helper()
	c := NewWithShared(&gnmi.FakeDialer{Session: sess}, store, nil, budget, nil)
	t.Cleanup(c.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	require.NoError(t, c.CollectTarget(ctx, target(host, ""), Options{MetricsInterval: 30 * time.Second, Mode: "auto", PolicyName: policy}))
	return c
}

// healthy is a session whose target matches a profile and streams values the
// profile claims.
func healthy() *gnmi.FakeSession {
	return &gnmi.FakeSession{
		Caps:            &gnmi.CapabilitiesResult{Vendor: "Nokia", Encodings: []string{"PROTO"}},
		SubscribeManyFn: streamOf(sample(1394, time.Now().UnixNano())),
	}
}

// overlayStore is a profile set with one overlay, for the NOS a target
// reports as SONiC, so such a target matches it and uses no _base.
func overlayStore(t *testing.T) *profiles.Store {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "acme_nos.yaml"), []byte("extends: _base\nmatch: {nos: sonic}\n"), 0o600))
	store, err := profiles.LoadProfiles(dir, nil)
	require.NoError(t, err)
	return store
}

// A policy with nothing to report still has every one of its counters, at 0,
// under its own scope, from its first collection: an alert on an increase has
// a series to start from. The drops are one series for each reason of the
// fixed set, and the process's scope carries none of them.
func TestAPolicyWithNothingToReportHasItsCountersAtZero(t *testing.T) {
	reader := testReader(t)
	serve(t, &gnmi.FakeSession{Caps: &gnmi.CapabilitiesResult{NOS: "SONiC"}, SubscribeManyFn: streamOf()}, overlayStore(t), nil, "core", "10.0.0.1")

	by := collectByPolicy(t, reader)
	for _, name := range []string{reconnectsSeries, modeFallbacksSeries, profileFallbacksSeries, exportsFailedSeries} {
		v, ok := counted(t, by, "core", name, "")
		require.True(t, ok, "%s is written for the policy before anything was counted", name)
		assert.Zero(t, v, name)
		assert.Len(t, by["core"][name].Data.(metricdata.Sum[int64]).DataPoints, 1, "%s is one series for the policy", name)
	}
	var reasons []string
	for _, pt := range by["core"][updatesDroppedSeries].Data.(metricdata.Sum[int64]).DataPoints {
		assert.Zero(t, pt.Value)
		assert.Equal(t, 1, pt.Attributes.Len(), "the reason is the only label: the policy is the scope's")
		v, _ := pt.Attributes.Value(dropReasonAttr)
		reasons = append(reasons, v.AsString())
	}
	sort.Strings(reasons)
	assert.Equal(t, []string{"schema_conflict", "series_limit", "unconvertible_value", "unmatched_path"}, reasons)
	for _, name := range policyHealthSeries {
		assert.NotContains(t, by[""], name, "the process's scope names no policy, so none of these is written there")
		assert.Contains(t, metrics.HealthNames(), name[len("gnmi."):], "what the collector registers is reserved from profiles")
	}
}

// What is counted for a policy's target is written under that policy and no
// other: the updates no profile metric claims, the attempts that used the
// _base profile, and the times the target was dialled again.
func TestWhatATargetCountsIsWrittenUnderItsPolicyAlone(t *testing.T) {
	reader := testReader(t)
	store := overlayStore(t)
	// noisy's target reports no NOS, so it uses _base, sends an update no
	// profile metric claims, and then ends its stream, so it is dialled again.
	unclaimed := gnmi.Notification{Updates: []gnmi.Update{{Path: "/nothing/the/profiles/name", Value: uint64(1)}}}
	serve(t, &gnmi.FakeSession{
		Caps: &gnmi.CapabilitiesResult{},
		SubscribeManyFn: func(ctx context.Context, _ []gnmi.Subscription) (<-chan gnmi.Notification, <-chan error, error) {
			out := make(chan gnmi.Notification)
			errs := make(chan error)
			go func() {
				defer close(out)
				defer close(errs)
				for _, n := range []gnmi.Notification{unclaimed, {SyncDone: true}} {
					select {
					case out <- n:
					case <-ctx.Done():
						return
					}
				}
			}()
			return out, errs, nil
		},
	}, store, nil, "noisy", "10.0.0.1")
	serve(t, &gnmi.FakeSession{Caps: &gnmi.CapabilitiesResult{NOS: "SONiC"}, SubscribeManyFn: streamOf()}, store, nil, "quiet", "10.0.0.2")

	var by map[string]map[string]metricdata.Metrics
	read := func(policy, name, reason string) int64 {
		v, ok := counted(t, by, policy, name, reason)
		require.True(t, ok, "%s under %s", name, policy)
		return v
	}
	waitFor(t, 5*time.Second, func() bool {
		by = collectByPolicy(t, reader)
		return read("noisy", updatesDroppedSeries, dropUnmatchedPath) > 0 &&
			read("noisy", profileFallbacksSeries, "") > 0 && read("noisy", reconnectsSeries, "") > 0
	})
	assert.Zero(t, read("noisy", updatesDroppedSeries, dropSeriesLimit), "each reason is counted apart")
	for _, name := range []string{reconnectsSeries, modeFallbacksSeries, profileFallbacksSeries, exportsFailedSeries} {
		assert.Zero(t, read("quiet", name, ""), "%s of the policy that had nothing to report", name)
	}
	for _, reason := range dropReasons {
		assert.Zero(t, read("quiet", updatesDroppedSeries, reason), reason)
	}
}

// A point the series budget refuses is counted for the policy that asked for
// it, not for the one whose series hold the allowance.
func TestASeriesBudgetRefusalIsCountedForItsPolicy(t *testing.T) {
	reader := testReader(t)
	budget := newBudget(1)
	serve(t, healthy(), loadStore(t), budget, "first", "10.0.0.1")
	waitFor(t, 3*time.Second, func() bool { _, ok := exportedByPolicy(t, reader)["first"]["gnmi.memory_physical"]; return ok })

	serve(t, healthy(), loadStore(t), budget, "late", "10.0.0.2")
	var by map[string]map[string]metricdata.Metrics
	waitFor(t, 3*time.Second, func() bool {
		by = collectByPolicy(t, reader)
		v, _ := counted(t, by, "late", updatesDroppedSeries, dropSeriesLimit)
		// The up point's refusal is one; the values the stream then sent, each
		// refused a series, are the rest.
		return v > 1
	})
	v, ok := counted(t, by, "first", updatesDroppedSeries, dropSeriesLimit)
	require.True(t, ok)
	assert.Zero(t, v, "the policy whose series fit lost nothing")
	assert.NotContains(t, by["late"], "gnmi.memory_physical", "the refused values were not exported")
}

// An export that failed is counted by the metrics package for each policy it
// carried, and the collector writes that count under the policy's scope.
func TestAFailedExportCountedForAPolicyIsWrittenUnderItsScope(t *testing.T) {
	reader := testReader(t)
	serve(t, healthy(), loadStore(t), nil, "core", "10.0.0.1")
	serve(t, healthy(), loadStore(t), nil, "edge", "10.0.0.2")

	metrics.Count("core", metrics.ExportsFailed)
	metrics.Count("core", metrics.ExportsFailed)
	by := collectByPolicy(t, reader)
	v, ok := counted(t, by, "core", exportsFailedSeries, "")
	require.True(t, ok)
	assert.Equal(t, int64(2), v)
	v, ok = counted(t, by, "edge", exportsFailedSeries, "")
	require.True(t, ok)
	assert.Zero(t, v)
}

// The counts are the process's, by policy name, so two collectors serving one
// policy write them once between them, not once each: the SDK adds up what
// one collection observes for a series. The counters stay while either
// collector serves the policy and go with the last.
func TestTwoCollectorsServingOnePolicyWriteItsCountersOnce(t *testing.T) {
	reader := testReader(t)
	first := serve(t, healthy(), loadStore(t), nil, "p", "10.0.0.1")
	second := serve(t, healthy(), loadStore(t), nil, "p", "10.0.0.2")
	for range 3 {
		metrics.Count("p", metrics.ModeFallbacks)
	}
	read := func() (int64, bool) {
		return counted(t, collectByPolicy(t, reader), "p", modeFallbacksSeries, "")
	}

	v, ok := read()
	require.True(t, ok)
	assert.Equal(t, int64(3), v, "one callback observes the count, whichever collector asked first")

	first.ForgetPolicy("p")
	v, ok = read()
	require.True(t, ok, "the other collector still serves the policy")
	assert.Equal(t, int64(3), v)

	second.Close()
	_, ok = read()
	assert.False(t, ok, "no collector serves the policy, so its counters are no longer written")
}

// A policy applied again under its name goes on from the counts it had: a
// counter that began again at 0 would read as a decrease. While the policy is
// stopped its counters are not written.
func TestAPolicyAppliedAgainGoesOnFromItsCounts(t *testing.T) {
	reader := testReader(t)
	store := loadStore(t)
	c := NewWithShared(&gnmi.FakeDialer{Session: healthy()}, store, nil, nil, nil)
	t.Cleanup(c.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	opts := Options{MetricsInterval: 30 * time.Second, Mode: "auto", PolicyName: "p"}
	require.NoError(t, c.CollectTarget(ctx, target("10.0.0.1", ""), opts))
	metrics.CountDropped("p", dropUnconvertibleValue)
	metrics.CountDropped("p", dropUnconvertibleValue)
	read := func() (int64, bool) {
		return counted(t, collectByPolicy(t, reader), "p", updatesDroppedSeries, dropUnconvertibleValue)
	}
	v, ok := read()
	require.True(t, ok)
	require.Equal(t, int64(2), v)

	c.ForgetPolicy("p")
	_, ok = read()
	require.False(t, ok, "a stopped policy's counters are not written")

	require.NoError(t, c.CollectTarget(ctx, target("10.0.0.1", ""), opts))
	v, ok = read()
	require.True(t, ok, "the policy applied again registers its counters afresh")
	assert.Equal(t, int64(2), v, "and goes on from the count it had")
}

// A collector that is closed takes no hold on a policy's counters: nothing
// would give it back, and the callback would write the policy's counters for
// the rest of the process's life.
func TestAClosedCollectorRegistersNoCounters(t *testing.T) {
	reader := testReader(t)
	c := New(&gnmi.FakeDialer{Session: healthy()}, loadStore(t), nil)
	c.Close()

	require.Error(t, c.CollectTarget(context.Background(), target("10.0.0.1", ""), Options{MetricsInterval: 30 * time.Second, Mode: "auto", PolicyName: "p"}))
	for _, name := range policyHealthSeries {
		assert.NotContains(t, collectByPolicy(t, reader)["p"], name)
	}
}
