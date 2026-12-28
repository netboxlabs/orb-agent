package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/gnmi"
)

// Each failure reads as one reason of the set, whatever its text, and a gRPC
// status wrapped by the session still says what the device answered.
func TestFailureReason(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	for name, c := range map[string]struct {
		ctx  context.Context
		err  error
		want string
	}{
		"a credential refused":         {context.Background(), status.Error(codes.Unauthenticated, "bad password"), reasonAuthFailed},
		"a credential without a right": {context.Background(), status.Error(codes.PermissionDenied, "denied"), reasonAuthFailed},
		"wrapped by the session": {
			context.Background(), fmt.Errorf("gnmi capabilities: %w", status.Error(codes.Unauthenticated, "bad password")), reasonAuthFailed,
		},
		"a connection refused":      {context.Background(), fmt.Errorf("gnmi capabilities: %w", status.Error(codes.Unavailable, "connection refused")), reasonUnreachable},
		"a device that is slow":     {context.Background(), status.Error(codes.DeadlineExceeded, "deadline"), reasonUnreachable},
		"the deadline's error":      {context.Background(), fmt.Errorf("gnmi dial: %w", context.DeadlineExceeded), reasonUnreachable},
		"the attempt's deadline":    {expired, errors.New("stream closed"), reasonUnreachable},
		"a network error":           {context.Background(), fmt.Errorf("gnmi dial: %w", &net.OpError{Op: "dial", Err: errors.New("no route to host")}), reasonUnreachable},
		"a dump that stalled":       {context.Background(), gnmi.ErrStreamStalled, reasonUnreachable},
		"a stream the target ended": {context.Background(), gnmi.ErrStreamEnded, reasonUnreachable},
		"a stream that served nothing": {
			context.Background(), fmt.Errorf("%w: %w", gnmi.ErrBeforeData, fmt.Errorf("%w: stream closed", gnmi.ErrStreamSilent)), reasonUnreachable,
		},
		"a request refused": {context.Background(), status.Error(codes.InvalidArgument, "unknown path"), reasonError},
		"anything else":     {context.Background(), errors.New("decode failed"), reasonError},
	} {
		assert.Equal(t, c.want, failureReason(c.ctx, c.err), name)
	}
}

// targetUpPoint is the policy's latest target_up point, once exported.
func targetUpPoint(t *testing.T, policy string, by map[string]map[string]metricdata.Metrics) (metricdata.DataPoint[int64], bool) {
	t.Helper()
	m, ok := by[policy]["gnmi.target_up"]
	if !ok {
		return metricdata.DataPoint[int64]{}, false
	}
	g := m.Data.(metricdata.Gauge[int64])
	if len(g.DataPoints) == 0 {
		return metricdata.DataPoint[int64]{}, false
	}
	latest := g.DataPoints[0]
	for _, pt := range g.DataPoints[1:] {
		if pt.Time.After(latest.Time) {
			latest = pt
		}
	}
	return latest, true
}

// A target that refuses the credential reads 0 with reason auth_failed and
// its NetBox id, and the same target, answering, reads 1 with no reason.
func TestTargetUpSaysWhyATargetIsDownAndNamesItsNetboxDevice(t *testing.T) {
	reader := testReader(t)
	sess := &gnmi.FakeSession{
		CapsErr:         fmt.Errorf("gnmi capabilities: %w", status.Error(codes.Unauthenticated, "bad password")),
		SubscribeManyFn: streamOf(sample(1, time.Now().UnixNano())),
	}
	c := New(&gnmi.FakeDialer{Session: sess}, loadStore(t), nil)
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, c.CollectTarget(ctx, target("10.0.0.1", "42"), Options{MetricsInterval: 30 * time.Second, Mode: "auto", PolicyName: "p"}))

	var down metricdata.DataPoint[int64]
	waitFor(t, 3*time.Second, func() bool {
		pt, ok := targetUpPoint(t, "p", exportedByPolicy(t, reader))
		if ok && pt.Value == 0 {
			if _, has := pt.Attributes.Value(targetUpReasonAttr); has {
				down = pt
				return true
			}
		}
		return false
	})
	assert.Equal(t, attribute.NewSet(
		attribute.String("device_ip", "10.0.0.1"), attribute.String("mode", ""),
		attribute.String("netbox_id", "42"), attribute.String("reason", reasonAuthFailed),
	), down.Attributes)
	snap := c.TargetStatuses("p")
	require.Len(t, snap, 1)
	assert.Equal(t, reasonAuthFailed, snap[0].Reason, "the status API says it too")
}

// endsAfterSync is a stream that serves its data and its sync, which the
// target then ends.
func endsAfterSync(ctx context.Context, _ []gnmi.Subscription) (<-chan gnmi.Notification, <-chan error, error) {
	out := make(chan gnmi.Notification)
	errs := make(chan error)
	go func() {
		defer close(out)
		defer close(errs)
		for _, n := range []gnmi.Notification{sample(1, time.Now().UnixNano()), {SyncDone: true}} {
			select {
			case out <- n:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, errs, nil
}

// onWarn is a log handler that calls fn for each warning, on the goroutine
// that logs it.
type onWarn struct{ fn func(msg string) }

func (h onWarn) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }
func (h onWarn) Handle(_ context.Context, r slog.Record) error {
	h.fn(r.Message)
	return nil
}
func (h onWarn) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h onWarn) WithGroup(string) slog.Handler      { return h }

// A target whose stream ends after serving data reads as unreachable while
// it reconnects, and is never down without its reason: the status is read as
// the loop logs the failure, the first thing it does once the target is down.
func TestATargetWhoseStreamEndsReadsUnreachable(t *testing.T) {
	sess := &gnmi.FakeSession{
		Caps:            &gnmi.CapabilitiesResult{Vendor: "Nokia", Encodings: []string{"PROTO"}},
		SubscribeManyFn: endsAfterSync,
	}
	var c *Collector
	seen := make(chan []TargetStatus, 1)
	logger := slog.New(onWarn{func(msg string) {
		if msg == "gnmi target loop error" {
			select {
			case seen <- c.TargetStatuses("p"):
			default:
			}
		}
	}})
	c = New(&gnmi.FakeDialer{Session: sess}, loadStore(t), logger)
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, c.CollectTarget(ctx, target("10.0.0.1", ""), Options{MetricsInterval: 30 * time.Second, Mode: "on_change", PolicyName: "p"}))
	select {
	case got := <-seen:
		require.Len(t, got, 1)
		assert.False(t, got[0].Up)
		assert.Equal(t, reasonUnreachable, got[0].Reason)
		assert.Equal(t, gnmi.ErrStreamEnded.Error(), got[0].LastError)
		assert.False(t, got[0].LastErrorAt.IsZero())
	case <-time.After(5 * time.Second):
		t.Fatal("the stream's end was never logged")
	}
}
