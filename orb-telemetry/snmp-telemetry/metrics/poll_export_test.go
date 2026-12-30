package metrics

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	collectormetricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
)

// countingExporter counts the exports handed to it.
type countingExporter struct {
	sdkmetric.Exporter
	exports int
}

func (c *countingExporter) Export(context.Context, *metricdata.ResourceMetrics) error {
	c.exports++
	return nil
}

// clockedPollExporter is a pollExporter over a counting exporter, on a clock
// the test moves.
func clockedPollExporter() (*pollExporter, *countingExporter, *time.Time) {
	next := &countingExporter{}
	e := newPollExporter(next)
	now := time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC)
	e.now = func() time.Time { return now }
	return e, next, &now
}

// collection is what one collection holds: one gauge datapoint per scope, a
// policy's scope for each name in policies and, when process is set, the
// process's own scope.
func collection(process bool, policies ...string) *metricdata.ResourceMetrics {
	scope := func(attrs ...attribute.KeyValue) metricdata.ScopeMetrics {
		return metricdata.ScopeMetrics{
			Scope: instrumentation.Scope{Name: scopeName, Attributes: attribute.NewSet(attrs...)},
			Metrics: []metricdata.Metrics{{
				Name: "snmp.cpuutil",
				Data: metricdata.Gauge[int64]{DataPoints: []metricdata.DataPoint[int64]{{Value: 1}}},
			}},
		}
	}
	rm := &metricdata.ResourceMetrics{}
	if process {
		rm.ScopeMetrics = append(rm.ScopeMetrics, scope())
	}
	for _, p := range policies {
		rm.ScopeMetrics = append(rm.ScopeMetrics, scope(attribute.String(PolicyNameAttribute, p)))
	}
	return rm
}

// Every collection that carries a policy's series is a poll's values, so it is
// sent, however soon after the last.
func TestPollExporter_SendsEveryExportCarryingAPolicysSeries(t *testing.T) {
	e, next, now := clockedPollExporter()
	for range 6 {
		require.NoError(t, e.Export(t.Context(), collection(true, "core")))
		*now = now.Add(time.Second)
	}
	require.NoError(t, e.Export(t.Context(), collection(false, "edge")))
	assert.Equal(t, 7, next.exports)
}

// A collection carrying only the process's own series is sent at most once
// per IdleExportInterval: the first one, then none until the interval has
// passed. At the default period that is one of every six collections, so a
// process between polls sends one small export a minute rather than six.
func TestPollExporter_SendsTheProcessSeriesAloneOncePerIdleInterval(t *testing.T) {
	e, next, now := clockedPollExporter()
	sent := 0
	for tick := range 13 {
		require.NoError(t, e.Export(t.Context(), collection(true)))
		if next.exports > sent {
			sent = next.exports
			assert.Equal(t, 0, tick%6, "sent at %ds", tick*10)
		}
		*now = now.Add(10 * time.Second)
	}
	assert.Equal(t, 3, next.exports, "at 0s, 60s and 120s")
}

// The process's series leave with every poll's export, so a poll restarts the
// idle interval: a process polling every minute sends one export a minute.
func TestPollExporter_APollRestartsTheIdleInterval(t *testing.T) {
	e, next, now := clockedPollExporter()
	for second := 0; second < 180; second += 10 {
		policies := []string{}
		if second%60 == 30 {
			policies = append(policies, "core")
		}
		require.NoError(t, e.Export(t.Context(), collection(true, policies...)))
		*now = now.Add(10 * time.Second)
	}
	assert.Equal(t, 4, next.exports, "the first collection, then the polls at 30s, 90s and 150s")
}

// Once sendAll has been called, a collection with none of a policy's series
// is sent however soon after the last: that is the final collection of a
// shutdown, which would otherwise wait for an idle interval that never comes.
func TestPollExporter_SendsAnExportWithNoPolicysSeriesOnceSendAllIsCalled(t *testing.T) {
	e, next, now := clockedPollExporter()
	require.NoError(t, e.Export(t.Context(), collection(true)))
	*now = now.Add(time.Second)
	require.NoError(t, e.Export(t.Context(), collection(true)))
	assert.Equal(t, 1, next.exports, "the second is within the idle interval")

	e.sendAll()
	require.NoError(t, e.Export(t.Context(), collection(true)))
	assert.Equal(t, 2, next.exports, "and is sent once the bound is lifted")
	require.NoError(t, e.Export(t.Context(), &metricdata.ResourceMetrics{}))
	assert.Equal(t, 2, next.exports, "an empty collection still is not")
}

// A collection that holds nothing at all is never sent.
func TestPollExporter_SendsNothingForAnEmptyCollection(t *testing.T) {
	e, next, now := clockedPollExporter()
	require.NoError(t, e.Export(t.Context(), &metricdata.ResourceMetrics{}))
	*now = now.Add(time.Hour)
	require.NoError(t, e.Export(t.Context(), &metricdata.ResourceMetrics{}))
	require.NoError(t, e.Export(t.Context(), nil))
	assert.Zero(t, next.exports)
}

// Through the exporter SetupMetricsExport builds, a collection with none of a
// policy's series is held back once the process has sent one, and the next
// that carries a policy's is sent.
func TestSetupMetricsExport_HoldsBackAnExportWithNoPolicysSeries(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	addr, srv := startOTLPServer(t)
	require.NoError(t, SetupMetricsExport(context.Background(), testLogger(), addr, 3600))
	t.Cleanup(func() { _ = Shutdown(context.Background()) })
	ctx := context.Background()

	processCounter := GetCounter("snmp.test.process", "a series of the process's own")
	require.NotNil(t, processCounter)
	processCounter.Add(ctx, 1)
	require.NoError(t, meterProvider.ForceFlush(ctx))
	first := receive(t, srv)
	assert.Len(t, first.GetResourceMetrics()[0].GetScopeMetrics(), 1, "the first is sent")

	processCounter.Add(ctx, 1)
	require.NoError(t, meterProvider.ForceFlush(ctx))
	select {
	case req := <-srv.requests:
		t.Fatalf("an export with no policy's series was sent within the idle interval: %v", req)
	case <-time.After(200 * time.Millisecond):
	}

	g, err := PolicyMeter("core").Int64Gauge("snmp.cpuutil")
	require.NoError(t, err)
	g.Record(ctx, 7)
	require.NoError(t, meterProvider.ForceFlush(ctx))
	scopes := map[string]bool{}
	for _, sm := range receive(t, srv).GetResourceMetrics()[0].GetScopeMetrics() {
		policy := ""
		for _, kv := range sm.GetScope().GetAttributes() {
			if kv.GetKey() == PolicyNameAttribute {
				policy = kv.GetValue().GetStringValue()
			}
		}
		scopes[policy] = true
	}
	assert.Equal(t, map[string]bool{"": true, "core": true}, scopes, "the poll's export carries the process's series too")
}

// Shutdown's final collection is sent whatever it carries, so the process's
// counters leave with their final totals: here a count raised after the last
// export, within the idle interval of it.
func TestShutdown_SendsTheFinalCollection(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	addr, srv := startOTLPServer(t)
	require.NoError(t, SetupMetricsExport(context.Background(), testLogger(), addr, 3600))
	ctx := context.Background()

	processCounter := GetCounter("snmp.test.final", "a series of the process's own")
	require.NotNil(t, processCounter)
	processCounter.Add(ctx, 1)
	require.NoError(t, meterProvider.ForceFlush(ctx))
	assert.Equal(t, int64(1), sumOf(t, receive(t, srv), "snmp.test.final"))

	processCounter.Add(ctx, 1)
	require.NoError(t, Shutdown(ctx))
	assert.Equal(t, int64(2), sumOf(t, receive(t, srv), "snmp.test.final"), "the final total left with the shutdown")
}

// failingExporter refuses every export handed to it.
type failingExporter struct {
	sdkmetric.Exporter
}

func (failingExporter) Export(context.Context, *metricdata.ResourceMetrics) error {
	return errors.New("the collector refused the export")
}

// withCounters adds to rm, for each of policies, the policy's scope holding
// only the counters the backend writes about it: what a collection between
// two polls carries of a policy.
func withCounters(rm *metricdata.ResourceMetrics, policies ...string) *metricdata.ResourceMetrics {
	for _, p := range policies {
		rm.ScopeMetrics = append(rm.ScopeMetrics, metricdata.ScopeMetrics{
			Scope: instrumentation.Scope{Name: scopeName, Attributes: attribute.NewSet(attribute.String(PolicyNameAttribute, p))},
			Metrics: []metricdata.Metrics{
				{Name: ExportsFailedName, Data: metricdata.Sum[int64]{IsMonotonic: true, DataPoints: []metricdata.DataPoint[int64]{{Value: 0}}}},
				{Name: TrapsDroppedName, Data: metricdata.Sum[int64]{IsMonotonic: true, DataPoints: []metricdata.DataPoint[int64]{{Value: 0}}}},
			},
		})
	}
	return rm
}

// A failed export is counted for each policy whose values it carried, and
// for no other: not one whose scope held only the backend's counters about
// it, which lost nothing, and not one the export did not carry.
func TestPollExporter_CountsAFailedExportForEachPolicyItCarried(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	e := newPollExporter(failingExporter{})

	require.Error(t, e.Export(t.Context(), withCounters(collection(true, "core", "edge"), "quiet")))
	require.Error(t, e.Export(t.Context(), collection(false, "core")))
	assert.Equal(t, int64(2), ExportsFailed("core"))
	assert.Equal(t, int64(1), ExportsFailed("edge"))
	assert.Equal(t, int64(0), ExportsFailed("quiet"), "its counters alone are no values lost")
	assert.Equal(t, int64(0), ExportsFailed("elsewhere"), "a policy the exports did not carry")
}

// An export that gets through counts for no one.
func TestPollExporter_CountsNoExportThatWasSent(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	e, next, _ := clockedPollExporter()
	require.NoError(t, e.Export(t.Context(), collection(true, "core")))
	require.Equal(t, 1, next.exports)
	assert.Equal(t, int64(0), ExportsFailed("core"))
}

// A policy's scope that holds only the backend's counters about it carries
// none of a poll's values: every collection has it, so sending each would
// be one export per period again. Such a collection waits for the idle
// interval, as one of the process's own series does, and the counters leave
// with every poll's export and once per idle interval meanwhile.
func TestPollExporter_HoldsBackAPolicysCountersAloneUntilTheIdleInterval(t *testing.T) {
	e, next, now := clockedPollExporter()
	sent := 0
	for tick := range 13 {
		require.NoError(t, e.Export(t.Context(), withCounters(collection(true), "core", "edge")))
		if next.exports > sent {
			sent = next.exports
			assert.Equal(t, 0, tick%6, "sent at %ds", tick*10)
		}
		*now = now.Add(10 * time.Second)
	}
	assert.Equal(t, 3, next.exports, "at 0s, 60s and 120s")

	require.NoError(t, e.Export(t.Context(), withCounters(collection(false, "core"), "core", "edge")))
	assert.Equal(t, 4, next.exports, "a poll's values beside them are sent at once")
}

// An export the collector refuses for good is counted for the policy whose
// poll it carried, and the count leaves with the next export that gets
// through, under that policy's scope: the poll is lost, and this is where
// that shows. A policy whose values the export did not carry stays at 0.
func TestSetupMetricsExport_CountsAnExportThatFailedUnderItsPolicysScope(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	addr, srv := startOTLPServer(t)
	srv.refusals.Store(1)
	require.NoError(t, SetupMetricsExport(context.Background(), testLogger(), addr, 3600))
	t.Cleanup(func() { _ = Shutdown(context.Background()) })
	ctx := context.Background()

	// Each policy's counter, as the collector registers it.
	for _, policy := range []string{"core", "quiet"} {
		failed, err := PolicyMeter(policy).Int64ObservableCounter(ExportsFailedName)
		require.NoError(t, err)
		_, err = PolicyMeter(policy).RegisterCallback(func(_ context.Context, o metric.Observer) error {
			o.ObserveInt64(failed, ExportsFailed(policy))
			return nil
		}, failed)
		require.NoError(t, err)
	}
	g, err := PolicyMeter("core").Int64Gauge("snmp.cpuutil")
	require.NoError(t, err)
	g.Record(ctx, 7)
	require.Error(t, meterProvider.ForceFlush(ctx), "the collector refused the poll's export")

	g.Record(ctx, 8)
	require.NoError(t, meterProvider.ForceFlush(ctx))
	got := receive(t, srv)
	assert.Equal(t, int64(1), policySum(t, got, "core", ExportsFailedName))
	assert.Equal(t, int64(0), policySum(t, got, "quiet", ExportsFailedName), "written all the same, at 0")
}

// policySum is the value of the one data point of the sum named name under
// policy's scope in req.
func policySum(t *testing.T, req *collectormetricspb.ExportMetricsServiceRequest, policy, name string) int64 {
	t.Helper()
	for _, rm := range req.GetResourceMetrics() {
		for _, sm := range rm.GetScopeMetrics() {
			named := ""
			for _, kv := range sm.GetScope().GetAttributes() {
				if kv.GetKey() == PolicyNameAttribute {
					named = kv.GetValue().GetStringValue()
				}
			}
			if named != policy {
				continue
			}
			for _, m := range sm.GetMetrics() {
				if m.GetName() != name {
					continue
				}
				points := m.GetSum().GetDataPoints()
				require.Len(t, points, 1, "one data point of %s for %s", name, policy)
				return points[0].GetAsInt()
			}
		}
	}
	t.Fatalf("the export carries no %s under %s's scope", name, policy)
	return 0
}

// sumOf is the value of the one data point of the sum named name in req.
func sumOf(t *testing.T, req *collectormetricspb.ExportMetricsServiceRequest, name string) int64 {
	t.Helper()
	for _, rm := range req.GetResourceMetrics() {
		for _, sm := range rm.GetScopeMetrics() {
			for _, m := range sm.GetMetrics() {
				if m.GetName() != name {
					continue
				}
				points := m.GetSum().GetDataPoints()
				require.Len(t, points, 1, "one data point of %s", name)
				return points[0].GetAsInt()
			}
		}
	}
	t.Fatalf("the export carries no %s", name)
	return 0
}

func receive(t *testing.T, srv *otlpServer) *collectormetricspb.ExportMetricsServiceRequest {
	t.Helper()
	select {
	case req := <-srv.requests:
		return req
	case <-time.After(5 * time.Second):
		t.Fatal("no export reached the collector")
		return nil
	}
}
