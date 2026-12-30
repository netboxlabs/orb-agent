package metrics

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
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
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
				Name: "gnmi.cpu",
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

// ownCounters is what one collection holds once a policy runs and nothing of
// its is due: the policy's scope with the backend's own counters about it and
// no value of the policy's.
func ownCounters(policy string) *metricdata.ResourceMetrics {
	sum := metricdata.Sum[int64]{DataPoints: []metricdata.DataPoint[int64]{{Value: 0}}, IsMonotonic: true, Temporality: metricdata.CumulativeTemporality}
	var held []metricdata.Metrics
	for name := range policyCounters {
		held = append(held, metricdata.Metrics{Name: name, Data: sum})
	}
	return &metricdata.ResourceMetrics{ScopeMetrics: []metricdata.ScopeMetrics{{
		Scope:   instrumentation.Scope{Name: scopeName, Attributes: attribute.NewSet(attribute.String(PolicyNameAttribute, policy))},
		Metrics: held,
	}}}
}

// A policy's scope carries the backend's own counters about it at every
// collection. Alone they are no update, so they wait for the idle bound as the
// process's own series do; beside a value of the policy's they leave with it.
func TestPollExporter_HoldsBackAPolicysOwnCountersUntilTheIdleInterval(t *testing.T) {
	e, next, now := clockedPollExporter()
	ctx := context.Background()

	require.NoError(t, e.Export(ctx, collection(false, "core")))
	require.Equal(t, 1, next.exports)
	*now = now.Add(10 * time.Second)
	require.NoError(t, e.Export(ctx, ownCounters("core")))
	assert.Equal(t, 1, next.exports, "the policy's own counters alone are held back")

	with := ownCounters("core")
	with.ScopeMetrics[0].Metrics = append(with.ScopeMetrics[0].Metrics, collection(false, "core").ScopeMetrics[0].Metrics...)
	require.NoError(t, e.Export(ctx, with))
	assert.Equal(t, 2, next.exports, "a value of the policy's beside them is sent")

	*now = now.Add(IdleExportInterval)
	require.NoError(t, e.Export(ctx, ownCounters("core")))
	assert.Equal(t, 3, next.exports, "and alone they leave once the idle interval has passed")
}

// The five counters the collector registers on a policy's meter are the ones
// held back, under the names the exporter writes.
func TestPolicyCountersAreTheFiveTheCollectorRegisters(t *testing.T) {
	want := map[string]struct{}{}
	for _, name := range []string{Reconnects, UpdatesDropped, ModeFallbacks, ProfileFallbacks, ExportsFailed} {
		want["gnmi."+name] = struct{}{}
	}
	assert.Equal(t, want, policyCounters)
}

// Every collection that carries a policy's series holds an update, so it is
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
// process between updates sends one small export a minute rather than six.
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

// The process's series leave with every update's export, so an update
// restarts the idle interval: a device sampling every minute makes one
// export a minute.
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
	assert.Equal(t, 4, next.exports, "the first collection, then the updates at 30s, 90s and 150s")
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

// otlpServer is an OTLP metrics collector on loopback that keeps every
// request it receives, but for the first refusals ones, which it refuses for
// good. Before any of that, it answers an export with each partial success
// queued in partials, keeping nothing.
type otlpServer struct {
	collectormetricspb.UnimplementedMetricsServiceServer
	requests chan *collectormetricspb.ExportMetricsServiceRequest
	refusals atomic.Int32
	partials chan *collectormetricspb.ExportMetricsPartialSuccess
}

func (s *otlpServer) Export(_ context.Context, req *collectormetricspb.ExportMetricsServiceRequest) (*collectormetricspb.ExportMetricsServiceResponse, error) {
	select {
	case partial := <-s.partials:
		return &collectormetricspb.ExportMetricsServiceResponse{PartialSuccess: partial}, nil
	default:
	}
	if s.refusals.Add(-1) >= 0 {
		return nil, status.Error(codes.InvalidArgument, "refused")
	}
	s.requests <- req
	return &collectormetricspb.ExportMetricsServiceResponse{}, nil
}

func startOTLPServer(t *testing.T) (string, *otlpServer) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &otlpServer{
		requests: make(chan *collectormetricspb.ExportMetricsServiceRequest, 16),
		partials: make(chan *collectormetricspb.ExportMetricsPartialSuccess, 4),
	}
	gs := grpc.NewServer()
	collectormetricspb.RegisterMetricsServiceServer(gs, srv)
	go func() { _ = gs.Serve(ln) }()
	t.Cleanup(gs.Stop)
	return ln.Addr().String(), srv
}

// Through the exporter SetupMetricsExport builds, a collection with none of a
// policy's series is held back once the process has sent one, and the next
// that carries a policy's is sent, the process's series with it.
func TestSetupMetricsExport_HoldsBackAnExportWithNoPolicysSeries(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	addr, srv := startOTLPServer(t)
	require.NoError(t, SetupMetricsExport(context.Background(), testLogger(), addr, 3600))
	t.Cleanup(func() { _ = Shutdown(context.Background()) })
	ctx := context.Background()

	processCounter := GetCounter("gnmi.test.process", "a series of the process's own")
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

	g, err := PolicyMeter("core").Float64Gauge("gnmi.cpu")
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
	assert.Equal(t, map[string]bool{"": true, "core": true}, scopes, "the update's export carries the process's series too")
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

	processCounter := GetCounter("gnmi.test.final", "a series of the process's own")
	require.NotNil(t, processCounter)
	processCounter.Add(ctx, 1)
	require.NoError(t, meterProvider.ForceFlush(ctx))
	assert.Equal(t, int64(1), sumOf(t, receive(t, srv), "gnmi.test.final"))

	processCounter.Add(ctx, 1)
	require.NoError(t, Shutdown(ctx))
	assert.Equal(t, int64(2), sumOf(t, receive(t, srv), "gnmi.test.final"), "the final total left with the shutdown")
}

// An export the collector refuses for good is counted for each policy whose
// values it carried: the updates it carried are lost, and this is where that
// shows. A policy whose scope held only the backend's own counters about it
// lost nothing, and neither did the process's scope.
func TestSetupMetricsExport_CountsAnExportThatFailedForEachPolicyItCarried(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	addr, srv := startOTLPServer(t)
	srv.refusals.Store(1)
	require.NoError(t, SetupMetricsExport(context.Background(), testLogger(), addr, 3600))
	t.Cleanup(func() { _ = Shutdown(context.Background()) })
	ctx := context.Background()

	gauge := func(policy string) metric.Float64Gauge {
		g, err := PolicyMeter(policy).Float64Gauge("gnmi.cpu")
		require.NoError(t, err)
		return g
	}
	core, edge := gauge("core"), gauge("edge")
	own, err := PolicyMeter("idle").Int64Counter("gnmi." + Reconnects)
	require.NoError(t, err)
	GetNotifications().Add(ctx, 1)
	core.Record(ctx, 7)
	edge.Record(ctx, 7)
	own.Add(ctx, 1)
	require.Error(t, meterProvider.ForceFlush(ctx), "the collector refused the updates' export")
	assert.Equal(t, int64(1), Counted("core", ExportsFailed))
	assert.Equal(t, int64(1), Counted("edge", ExportsFailed), "the export carried both policies, so it counts for each")
	assert.Zero(t, Counted("idle", ExportsFailed), "a scope with only the policy's own counters carried none of its values")
	assert.Zero(t, Counted("", ExportsFailed), "the process's scope is no policy's")

	core.Record(ctx, 8)
	require.NoError(t, meterProvider.ForceFlush(ctx))
	assert.Equal(t, int64(1), Counted("core", ExportsFailed), "an export that got through adds nothing")
	assert.Equal(t, int64(1), Counted("edge", ExportsFailed))
}

// An export the collector takes in part, an OTLP partial success, is not a
// failed export, though the exporter returns an error for it: whether the
// collector only warns or rejects some of its points, it got the export.
func TestSetupMetricsExport_DoesNotCountAPartialSuccess(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	addr, srv := startOTLPServer(t)
	srv.partials <- &collectormetricspb.ExportMetricsPartialSuccess{ErrorMessage: "a warning"}
	srv.partials <- &collectormetricspb.ExportMetricsPartialSuccess{RejectedDataPoints: 1, ErrorMessage: "one point rejected"}
	srv.refusals.Store(1)
	require.NoError(t, SetupMetricsExport(context.Background(), testLogger(), addr, 3600))
	t.Cleanup(func() { _ = Shutdown(context.Background()) })
	ctx := context.Background()

	g, err := PolicyMeter("core").Float64Gauge("gnmi.cpu")
	require.NoError(t, err)
	g.Record(ctx, 7)
	require.Error(t, meterProvider.ForceFlush(ctx), "the exporter returns the warning as an error")
	g.Record(ctx, 8)
	require.Error(t, meterProvider.ForceFlush(ctx), "the exporter returns the rejected point as an error")
	g.Record(ctx, 9)
	require.Error(t, meterProvider.ForceFlush(ctx), "the collector refused the update's export")

	g.Record(ctx, 10)
	require.NoError(t, meterProvider.ForceFlush(ctx))
	assert.Equal(t, int64(1), Counted("core", ExportsFailed), "only the refused export")
}

// Only an error made of partial-success answers alone is one: wrapped or
// joined, as the exporter returns them, but not beside another failure.
func TestOnlyPartialSuccess(t *testing.T) {
	partial := errors.New("OTLP partial success: a warning (0 metric data points rejected)")
	refused := status.Error(codes.InvalidArgument, "refused")

	assert.True(t, onlyPartialSuccess(partial))
	assert.True(t, onlyPartialSuccess(fmt.Errorf("failed to upload metrics: %w", errors.Join(partial))))
	assert.False(t, onlyPartialSuccess(nil))
	assert.False(t, onlyPartialSuccess(refused))
	assert.False(t, onlyPartialSuccess(fmt.Errorf("failed to upload metrics: %w", errors.Join(partial, refused))))
	assert.False(t, onlyPartialSuccess(fmt.Errorf("failed to upload incomplete metrics (%w): %w", errors.New("unknown aggregation"), partial)))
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
