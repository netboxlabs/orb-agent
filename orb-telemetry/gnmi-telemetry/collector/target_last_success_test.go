package collector

import (
	"context"
	"sync/atomic"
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

const lastSuccessName = "gnmi.target_last_success_timestamp_seconds"

// lastSuccessPoints is every last-success point of the policy in by, oldest
// first.
func lastSuccessPoints(policy string, by map[string]map[string]metricdata.Metrics) []metricdata.DataPoint[int64] {
	m, ok := by[policy][lastSuccessName]
	if !ok {
		return nil
	}
	pts := append([]metricdata.DataPoint[int64](nil), m.Data.(metricdata.Gauge[int64]).DataPoints...)
	for i := 1; i < len(pts); i++ {
		for j := i; j > 0 && pts[j].Time.Before(pts[j-1].Time); j-- {
			pts[j], pts[j-1] = pts[j-1], pts[j]
		}
	}
	return pts
}

// A target's last success is the time it is read at while the target is
// collecting, and the time it stopped once it is down, for as long as it is
// down. A stream or poll the target accepted and has not answered is not
// collecting, and a sync alone is an answer.
func TestALoopsLastSuccessMovesWhileItCollectsAndHoldsOnceItIsDown(t *testing.T) {
	l := &loop{}
	at := time.Unix(1_700_000_000, 0)
	read := func(now time.Time) time.Time {
		_, success := l.snapshotAt(now)
		return success
	}
	assert.True(t, read(at).IsZero(), "before the first attempt")

	l.attempt()
	l.update(func(s *TargetStatus) { s.Up = true })
	assert.True(t, read(at).IsZero(), "accepted, and nothing served yet")
	l.down(nil)
	assert.True(t, read(at).IsZero(), "an attempt that served nothing is no success")

	l.attempt()
	l.update(func(s *TargetStatus) { s.Up = true; s.LastNotification = at })
	assert.Equal(t, at, read(at), "collecting: as of the read")
	assert.Equal(t, at.Add(30*time.Second), read(at.Add(30*time.Second)), "and it moves with it")

	before := time.Now()
	l.down(func(s *TargetStatus) { s.Reason = reasonUnreachable })
	held := read(at.Add(time.Hour))
	assert.False(t, held.Before(before) || held.After(time.Now()), "when it stopped: %s", held)
	assert.False(t, l.snapshot().Up)
	assert.Equal(t, reasonUnreachable, l.snapshot().Reason, "with the rest of the update")

	l.attempt()
	l.update(func(s *TargetStatus) { s.Up = true })
	assert.Equal(t, held, read(at.Add(2*time.Hour)), "an attempt that has not served leaves it")
	l.down(nil)
	assert.Equal(t, held, read(at.Add(3*time.Hour)), "and so does its failure")

	l.attempt()
	l.update(func(s *TargetStatus) { s.Up = true; s.LastSync = at.Add(time.Minute) })
	assert.Equal(t, at.Add(4*time.Hour), read(at.Add(4*time.Hour)), "a sync alone is an answer")
}

// The gauge is exported beside target_up, named by the target alone: it moves
// while the target streams, and holds the time the stream ended once the
// target is down, while target_up reads 0 with its reason.
func TestTargetLastSuccessIsExportedAndHoldsWhileTheTargetIsDown(t *testing.T) {
	reader := testReader(t)
	var dropped atomic.Bool
	drop := make(chan struct{})
	refused := status.Error(codes.Unavailable, "connection refused")
	sess := &gnmi.FakeSession{
		Caps:   &gnmi.CapabilitiesResult{Vendor: "Nokia", Encodings: []string{"PROTO"}},
		GetErr: refused,
		SubscribeManyFn: func(ctx context.Context, _ []gnmi.Subscription) (<-chan gnmi.Notification, <-chan error, error) {
			if dropped.Load() {
				return nil, nil, refused
			}
			out := make(chan gnmi.Notification)
			errs := make(chan error, 1)
			go func() {
				defer close(out)
				defer close(errs)
				select {
				case out <- sample(1, time.Now().UnixNano()):
				case <-ctx.Done():
					return
				}
				select {
				case <-drop:
					errs <- refused
				case <-ctx.Done():
				}
			}()
			return out, errs, nil
		},
	}
	c := New(&gnmi.FakeDialer{Session: sess}, loadStore(t), nil)
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := time.Now().Unix()
	require.NoError(t, c.CollectTarget(ctx, target("10.0.0.1", "42"), Options{MetricsInterval: 20 * time.Millisecond, Mode: "auto", PolicyName: "p"}))

	var first metricdata.DataPoint[int64]
	waitFor(t, 3*time.Second, func() bool {
		pts := lastSuccessPoints("p", exportedByPolicy(t, reader))
		if len(pts) == 0 {
			return false
		}
		first = pts[0]
		return true
	})
	assert.Equal(t, attribute.NewSet(attribute.String("device_ip", "10.0.0.1"), attribute.String("netbox_id", "42")),
		first.Attributes, "the target, and neither mode nor reason")
	assert.GreaterOrEqual(t, first.Value, started)
	assert.LessOrEqual(t, first.Value, time.Now().Unix())

	// While the stream is live the time moves, an interval at a time.
	waitFor(t, 3*time.Second, func() bool {
		pts := lastSuccessPoints("p", exportedByPolicy(t, reader))
		return pts[len(pts)-1].Value > first.Value
	})

	dropped.Store(true)
	close(drop)
	waitFor(t, 3*time.Second, func() bool {
		pt, ok := targetUpPoint(t, "p", exportedByPolicy(t, reader))
		_, has := pt.Attributes.Value(targetUpReasonAttr)
		return ok && pt.Value == 0 && has
	})
	ended := time.Now().Unix()
	// Past the second the stream ended in, so a gauge still following the
	// clock would show.
	waitFor(t, 3*time.Second, func() bool { return time.Now().Unix() > ended })
	pts := lastSuccessPoints("p", exportedWithin(t, reader, 200*time.Millisecond))
	require.NotEmpty(t, pts, "it is still written, once per interval")
	for _, pt := range pts {
		assert.GreaterOrEqual(t, pt.Value, first.Value)
		assert.LessOrEqual(t, pt.Value, ended, "held at when the stream ended")
		assert.Equal(t, pts[0].Value, pt.Value, "and the same on every export")
	}
}

// A target's two points are charged to the series budget together, and given
// back together.
func TestATargetsTwoPointsAreChargedTogether(t *testing.T) {
	budget := newBudget(1)
	c := NewWithShared(&gnmi.FakeDialer{}, loadStore(t), nil, budget, nil)
	defer c.Close()
	used := func(name string) int {
		budget.mu.Lock()
		defer budget.mu.Unlock()
		return budget.perName[name]
	}

	require.True(t, c.takeUpSlot())
	assert.False(t, c.takeUpSlot(), "the allowance is one")
	assert.Equal(t, []int{1, 1}, []int{used(targetUpSeries), used(lastSuccessSeries)})
	c.releaseUpSlot(&loop{upSlot: true})
	assert.Equal(t, []int{0, 0}, []int{used(targetUpSeries), used(lastSuccessSeries)})

	require.True(t, budget.take(lastSuccessSeries))
	assert.False(t, c.takeUpSlot(), "no room for the second point")
	assert.Zero(t, used(targetUpSeries), "so the first is not charged either")
}
