package otlpbridge

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metricsv1 "go.opentelemetry.io/proto/otlp/metrics/v1"

	"github.com/netboxlabs/orb-agent/agent/backend"
	"github.com/netboxlabs/orb-agent/agent/policies"
)

// backendStates is a fixed answer to what state the agent's backends are in.
type backendStates map[string]*backend.State

func (b backendStates) Get() map[string]*backend.State { return b }

type blockingHealthRepo struct {
	policies.PolicyRepo
	entered chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (r *blockingHealthRepo) GetAll() ([]policies.PolicyData, error) {
	r.once.Do(func() {
		close(r.entered)
		<-r.resume
	})
	return r.PolicyRepo.GetAll()
}

// healthBridge is a bridge reporting the agent's health, not connected yet.
func healthBridge(t *testing.T, cfg BridgeConfig, repo policies.PolicyRepo) *BridgeServer {
	t.Helper()
	cfg.Encoding, cfg.MetricsEncoding = "json", "protobuf"
	bridge, err := NewBridgeServer(cfg, repo, quietLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = bridge.Stop(context.Background()) })
	go bridge.reportHealth()
	return bridge
}

// withoutHealth is pub without the agent's own series, for the tests of what
// a started bridge publishes for others: it publishes its health on its own,
// a first sample as soon as it is connected.
func withoutHealth(pub Publisher) Publisher { return healthFilter{pub} }

type healthFilter struct{ Publisher }

func (f healthFilter) Publish(ctx context.Context, topic string, payload []byte, contentType string) error {
	if bytes.Contains(payload, []byte(upMetricName)) {
		return nil
	}
	return f.Publisher.Publish(ctx, topic, payload, contentType)
}

// connect binds pub to bridge as a connection that comes up does.
func connect(bridge *BridgeServer, pub Publisher) {
	bridge.SetPublisher(pub)
	bridge.SetIngestTopic("ingest")
	bridge.SetTelemetryTopic("telemetry")
}

// healthScopes are the scopes of a published sample, which is one resource,
// the agent's own.
func healthScopes(t *testing.T, msg publishedMsg) []*metricsv1.ScopeMetrics {
	t.Helper()
	assert.Equal(t, "telemetry", msg.topic)
	rms := decodeProto(msg.payload).GetResourceMetrics()
	require.Len(t, rms, 1)
	assert.Equal(t, map[string]string{"service.name": "orb-agent"}, attrMap(rms[0].GetResource().GetAttributes()))
	return rms[0].GetScopeMetrics()
}

// healthMetric is the metric called name in scopes, which must hold it once.
func healthMetric(t *testing.T, scopes []*metricsv1.ScopeMetrics, name string) (*metricsv1.ScopeMetrics, *metricsv1.Metric) {
	t.Helper()
	var scope *metricsv1.ScopeMetrics
	var metric *metricsv1.Metric
	for _, sm := range scopes {
		for _, m := range sm.GetMetrics() {
			if m.GetName() == name {
				require.Nil(t, metric, "%s is in the sample twice", name)
				scope, metric = sm, m
			}
		}
	}
	require.NotNil(t, metric, "%s is not in the sample", name)
	return scope, metric
}

// The agent-wide series leave every minute, whatever the backends send, as
// the platform tells the agent's own series from a policy's: a scope that
// names no policy, and every name starting orb_agent_.
func TestHealth_TheAgentWideSeriesLeaveEveryMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		pub := &scriptedPublisher{}
		connect(healthBridge(t, BridgeConfig{AgentVersion: "2.18.0"}, nil), pub)
		time.Sleep(3*healthInterval + time.Second)
		synctest.Wait()

		msgs := pub.published()
		require.Len(t, msgs, 4, "one sample as it connects, then one a minute")
		for i, msg := range msgs {
			at := uint64(started.Add(time.Duration(i) * healthInterval).UnixNano())
			scopes := healthScopes(t, msg)
			for _, sm := range scopes {
				assert.Empty(t, sm.GetScope().GetAttributes())
				for _, m := range sm.GetMetrics() {
					assert.True(t, strings.HasPrefix(m.GetName(), "orb_agent_"), m.GetName())
				}
			}

			_, up := healthMetric(t, scopes, "orb_agent_up")
			assert.Empty(t, up.GetUnit(), "a gauge of unit 1 becomes orb_agent_up_ratio in Prometheus")
			require.Len(t, up.GetGauge().GetDataPoints(), 1)
			p := up.GetGauge().GetDataPoints()[0]
			assert.Equal(t, int64(1), p.GetAsInt())
			assert.Equal(t, at, p.GetTimeUnixNano())
			assert.Equal(t, map[string]string{"version": "2.18.0"}, attrMap(p.GetAttributes()))
		}
	})
}

// Every drop the bridge can make is counted from 0, before there is any, so
// the first one shows as an increase.
func TestHealth_TheDropCountIsSentFromZero(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := uint64(time.Now().UnixNano())
		pub := &scriptedPublisher{}
		bridge := healthBridge(t, BridgeConfig{}, nil)
		connect(bridge, pub)
		synctest.Wait()
		bridge.dropped.add(signalMetrics, reasonTooLarge, 2)
		time.Sleep(healthInterval)
		synctest.Wait()

		msgs := pub.published()
		require.Len(t, msgs, 2)
		for i, dropped := range []int64{0, 2} {
			_, metric := healthMetric(t, healthScopes(t, msgs[i]), "orb_agent_otlp_bridge_dropped_total")
			sum := metric.GetSum()
			assert.True(t, sum.GetIsMonotonic())
			assert.Equal(t, metricsv1.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE, sum.GetAggregationTemporality())
			got := map[string]int64{}
			for _, p := range sum.GetDataPoints() {
				assert.Equal(t, started, p.GetStartTimeUnixNano())
				attrs := attrMap(p.GetAttributes())
				got[attrs["signal"]+" "+attrs["reason"]] = p.GetAsInt()
			}
			assert.Equal(t, map[string]int64{
				"metrics too_large": dropped, "metrics publish_failed": 0,
				"logs too_large": 0, "logs publish_failed": 0, "logs no_pipeline": 0,
				"traces no_pipeline": 0,
			}, got)
		}
	})
}

// Each telemetry policy gets the state and the restarts of the backend that
// runs it, in a scope that claims the policy. A discovery policy gets none.
func TestHealth_APolicyGetsItsBackendsStateAndRestarts(t *testing.T) {
	repo := repoWith(t,
		policies.PolicyData{ID: "1", Name: "core", Backend: "snmp_telemetry"},
		policies.PolicyData{ID: "2", Name: "edge", Backend: "snmp_telemetry"},
		policies.PolicyData{ID: "3", Name: "flows", Backend: "pktvisor"},
		policies.PolicyData{ID: "4", Name: "spine", Backend: "gnmi_telemetry"},
		policies.PolicyData{ID: "5", Name: "scan", Backend: "network_discovery"},
	)
	for name, tt := range map[string]struct {
		state    *backend.State
		up       []int64
		restarts int64
	}{
		"running":                      {state: &backend.State{Status: backend.Running, RestartCount: 2}, up: []int64{1}, restarts: 2},
		"process gone":                 {state: &backend.State{Status: backend.Offline, Ended: true, RestartCount: 1}, up: []int64{0}, restarts: 1},
		"not answering":                {state: &backend.State{Status: backend.BackendError}, up: []int64{0}},
		"never came up":                {up: []int64{0}},
		"up, and not checked just yet": {state: &backend.State{Status: backend.Unknown}},
	} {
		t.Run(name, func(t *testing.T) {
			states := backendStates{"pktvisor": {Status: backend.Running}, "network_discovery": {Status: backend.Running}}
			if tt.state != nil {
				states["snmp_telemetry"] = tt.state
			}
			bridge, err := NewBridgeServer(BridgeConfig{BackendState: states}, repo, quietLogger())
			require.NoError(t, err)
			t.Cleanup(func() { _ = bridge.Stop(context.Background()) })

			claims := map[string]*metricsv1.ScopeMetrics{}
			for _, sm := range bridge.policyHealth(time.Now()) {
				claims[attrMap(sm.GetScope().GetAttributes())["orb.policy_id"]] = sm
			}
			require.Len(t, claims, 4, "one scope for each telemetry policy")
			require.NotContains(t, claims, "5")

			for id, policy := range map[string]string{"1": "core", "2": "edge"} {
				sm := claims[id]
				assert.Equal(t, map[string]string{"orb.policy.name": policy, "orb.policy_id": id, "orb.backend": "snmp_telemetry"},
					attrMap(sm.GetScope().GetAttributes()))
				var up []int64
				for _, m := range sm.GetMetrics() {
					assert.NotEqual(t, m.GetGauge() != nil, m.GetUnit() != "", "a gauge has no unit, a counter has one")
					for _, p := range append(m.GetGauge().GetDataPoints(), m.GetSum().GetDataPoints()...) {
						assert.Equal(t, map[string]string{"backend": "snmp_telemetry"}, attrMap(p.GetAttributes()))
					}
					if m.GetName() == "orb_agent_backend_up" {
						for _, p := range m.GetGauge().GetDataPoints() {
							up = append(up, p.GetAsInt())
						}
					}
				}
				assert.Equal(t, tt.up, up)
				_, restarts := healthMetric(t, []*metricsv1.ScopeMetrics{sm}, "orb_agent_backend_restarts_total")
				assert.True(t, restarts.GetSum().GetIsMonotonic())
				require.Len(t, restarts.GetSum().GetDataPoints(), 1)
				assert.Equal(t, tt.restarts, restarts.GetSum().GetDataPoints()[0].GetAsInt())
			}
		})
	}
}

// The restart count is the one the agent keeps of its restarts.
func TestHealth_ARestartRaisesTheCount(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		repo := repoWith(t, policies.PolicyData{ID: "1", Name: "core", Backend: "snmp_telemetry"})
		states := backend.NewStateManager("fleet", quietLogger(), make(chan string, 1), repo)
		pub := &scriptedPublisher{}
		connect(healthBridge(t, BridgeConfig{BackendState: states}, repo), pub)
		synctest.Wait()
		states.RegisterRestart("snmp_telemetry", "test")
		states.RestartFinished("snmp_telemetry")
		time.Sleep(healthInterval)
		synctest.Wait()

		msgs := pub.published()
		require.Len(t, msgs, 2)
		for i, want := range []int64{0, 1} {
			scope, metric := healthMetric(t, healthScopes(t, msgs[i]), "orb_agent_backend_restarts_total")
			assert.Equal(t, "1", attrMap(scope.GetScope().GetAttributes())["orb.policy_id"])
			assert.Equal(t, want, metric.GetSum().GetDataPoints()[0].GetAsInt())
		}
	})
}

// With no connection no sample is queued. One that comes back after a sample
// was missed gets one at once; one that comes back sooner waits for the next.
func TestHealth_NothingIsQueuedWithoutAConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pub := &scriptedPublisher{}
		bridge := healthBridge(t, BridgeConfig{}, nil)
		queued := func() int {
			bridge.queueMu.Lock()
			defer bridge.queueMu.Unlock()
			return bridge.pending
		}
		time.Sleep(10 * healthInterval)
		synctest.Wait()
		assert.Zero(t, queued(), "before the first connection")

		connect(bridge, pub)
		synctest.Wait()
		require.Len(t, pub.published(), 1, "the first connection gets a sample at once")

		time.Sleep(healthInterval / 2)
		bridge.ClearPublisher()
		connect(bridge, pub)
		synctest.Wait()
		assert.Len(t, pub.published(), 1, "the last sample is half an interval old")
		time.Sleep(healthInterval / 2)
		synctest.Wait()
		assert.Len(t, pub.published(), 2, "the next one leaves on time")

		bridge.ClearPublisher()
		time.Sleep(5*healthInterval + healthInterval/2)
		synctest.Wait()
		assert.Zero(t, queued(), "while the connection is down")
		connect(bridge, pub)
		synctest.Wait()
		assert.Len(t, pub.published(), 3, "the connection that comes back gets a sample at once")
		time.Sleep(healthInterval - time.Second)
		synctest.Wait()
		assert.Len(t, pub.published(), 3, "the next one is a whole interval away")
		time.Sleep(time.Second)
		synctest.Wait()
		assert.Len(t, pub.published(), 4)
	})
}

func TestHealth_DisconnectDuringSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		repo := &blockingHealthRepo{
			PolicyRepo: repoWith(t),
			entered:    make(chan struct{}),
			resume:     make(chan struct{}),
		}
		bridge := healthBridge(t, BridgeConfig{BackendState: backendStates{}}, repo)
		oldPub, newPub := &scriptedPublisher{}, &scriptedPublisher{}
		connect(bridge, oldPub)
		<-repo.entered
		time.Sleep(time.Second)
		bridge.ClearPublisher()
		connect(bridge, newPub)
		close(repo.resume)
		synctest.Wait()
		assert.Empty(t, oldPub.published())
		require.Len(t, newPub.published(), 1, "only a fresh snapshot is sent after reconnect")
		_, up := healthMetric(t, healthScopes(t, newPub.published()[0]), upMetricName)
		assert.Equal(t, uint64(time.Now().UnixNano()), up.GetGauge().GetDataPoints()[0].GetTimeUnixNano())
		assert.Empty(t, bridge.healthCh)
	})
}

func TestHealth_DisconnectDiscardsPendingSample(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bridge := healthBridge(t, BridgeConfig{}, nil)
		oldPub := &gatedPublisher{entered: make(chan struct{}, 1), open: make(chan struct{})}
		newPub := &scriptedPublisher{}
		require.NoError(t, bridge.Enqueue(context.Background(), false, []byte("first"), ContentTypeProtobuf))
		synctest.Wait()
		connect(bridge, oldPub)
		<-oldPub.entered
		synctest.Wait()
		require.Len(t, bridge.healthCh, 1)

		bridge.ClearPublisher()
		assert.Empty(t, bridge.healthCh)
		require.NoError(t, bridge.Enqueue(context.Background(), false, []byte("second"), ContentTypeProtobuf))
		connect(bridge, newPub)
		close(oldPub.open)
		synctest.Wait()
		require.Len(t, oldPub.published(), 1)
		msgs := newPub.published()
		require.Len(t, msgs, 1)
		assert.Equal(t, []byte("second"), msgs[0].payload)
	})
}

func TestHealth_DisconnectCancelsPublishInProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bridge := healthBridge(t, BridgeConfig{}, nil)
		oldPub := &gatedPublisher{entered: make(chan struct{}, 1), open: make(chan struct{})}
		newPub := &scriptedPublisher{}
		connect(bridge, oldPub)
		<-oldPub.entered
		bridge.ClearPublisher()
		connect(bridge, newPub)
		require.NoError(t, bridge.Enqueue(context.Background(), false, []byte("backend"), ContentTypeProtobuf))
		synctest.Wait()
		assert.Empty(t, oldPub.published())
		msgs := newPub.published()
		require.Len(t, msgs, 1)
		assert.Equal(t, []byte("backend"), msgs[0].payload)
	})
}

func TestHealth_DisconnectDiscardsRemainingSplitMessages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bridge, err := NewBridgeServer(BridgeConfig{}, nil, quietLogger())
		require.NoError(t, err)
		t.Cleanup(func() { _ = bridge.Stop(context.Background()) })
		oldPub := &gatedPublisher{entered: make(chan struct{}, 1), open: make(chan struct{})}
		newPub := &scriptedPublisher{}
		connect(bridge, oldPub)
		require.NoError(t, bridge.enqueueHealth(bridge.healthCtx, [][]byte{[]byte("first"), []byte("second")}, ContentTypeProtobuf))
		<-oldPub.entered
		bridge.ClearPublisher()
		connect(bridge, newPub)
		require.NoError(t, bridge.Enqueue(context.Background(), false, []byte("backend"), ContentTypeProtobuf))
		synctest.Wait()
		assert.Empty(t, oldPub.published())
		msgs := newPub.published()
		require.Len(t, msgs, 1)
		assert.Equal(t, []byte("backend"), msgs[0].payload)
	})
}

// A bridge that is started reports the agent's health.
func TestHealth_StartReportsIt(t *testing.T) {
	pub := &scriptedPublisher{}
	bridge, err := NewBridgeServer(BridgeConfig{ListenAddr: "127.0.0.1:0", MetricsEncoding: "protobuf"}, nil, quietLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = bridge.Stop(context.Background()) })
	require.NoError(t, bridge.Start(context.Background()))
	connect(bridge, pub)
	require.Eventually(t, func() bool { return len(pub.published()) == 1 }, 5*time.Second, 5*time.Millisecond)
	healthMetric(t, healthScopes(t, pub.published()[0]), "orb_agent_up")
}
