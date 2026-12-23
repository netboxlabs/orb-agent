package otlpbridge

import (
	"cmp"
	"context"
	"slices"
	"time"

	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	metricsv1 "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netboxlabs/orb-agent/agent/backend"
	"github.com/netboxlabs/orb-agent/agent/policies"
)

// The agent's own series, which the bridge publishes every healthInterval on
// the telemetry topic, under a resource of the agent's own, service.name
// orb-agent. The agent-wide ones are in scopes that name no policy: the
// platform keeps such series as the agent's rather than attributing them to
// an organisation's policy, and the metric names' prefix, orb_agent_, is what
// it files them under. The ones about a policy's backend are in a scope that
// names the policy, stamped as the scopes of the policy's own metrics are.
//
// The gauges have no unit: a Prometheus translation of a gauge whose unit is
// "1" adds _ratio to its name.
const (
	selfServiceName       = "orb-agent"
	agentScopeName        = "orb-agent"
	policyHealthScopeName = "orb-agent/backends"

	upMetricName              = "orb_agent_up"
	backendUpMetricName       = "orb_agent_backend_up"
	backendRestartsMetricName = "orb_agent_backend_restarts_total"

	// healthInterval is how often the agent's own series are published.
	healthInterval = time.Minute
)

// telemetryBackends are the backends whose policies get the series about
// their backend: the ones that export metrics under a scope per policy. A
// discovery backend's policies produce no metrics, so nothing reads theirs.
var telemetryBackends = []string{"pktvisor", "snmp_telemetry", "gnmi_telemetry"}

// reportHealth publishes the agent's own series every healthInterval until
// the bridge stops, and once when a connection comes up if the last sample is
// that old, so an agent that starts or reconnects is seen up at once. While
// there is no connection it publishes none: queued, they would take room
// from the backends' data, and an agent that cannot reach the platform does
// not count as up.
func (s *BridgeServer) reportHealth() {
	ticker := time.NewTicker(healthInterval)
	defer ticker.Stop()
	var last time.Time
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-s.connected:
			if !last.IsZero() && time.Since(last) < healthInterval {
				continue
			}
			ticker.Reset(healthInterval)
		case <-ticker.C:
		}
		s.mu.RLock()
		healthCtx := s.healthCtx
		s.mu.RUnlock()
		if healthCtx == nil {
			continue
		}
		now := time.Now()
		if err := s.publishMetrics(s.ctx, s.healthMetrics(now), false, healthCtx); err != nil {
			// The next sample is healthInterval away; this one is not kept.
			s.logger.Debug("the agent's own metrics were not published", "error", err)
		} else {
			last = now
		}
	}
}

func (s *BridgeServer) enqueueHealth(ctx context.Context, payloads [][]byte, contentType string) error {
	var bytes int64
	for _, payload := range payloads {
		bytes += int64(len(payload))
	}
	if len(payloads) > cap(s.msgCh) || bytes > s.maxPendingBytes {
		return status.Error(codes.ResourceExhausted, "health sample exceeds the pending queue limits")
	}
	if len(payloads) == 0 {
		return nil
	}
	batch := make([]pendingPublish, 0, len(payloads))
	for _, payload := range payloads {
		batch = append(batch, pendingPublish{signal: signalMetrics, payload: payload, contentType: contentType, healthCtx: ctx})
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.healthCtx != ctx || ctx.Err() != nil {
		return context.Canceled
	}
	select {
	case s.healthCh <- batch:
		return nil
	default:
		return status.Error(codes.ResourceExhausted, "health sample already pending")
	}
}

// healthMetrics is one sample of the agent's own series, taken at now.
func (s *BridgeServer) healthMetrics(now time.Time) *collectormetrics.ExportMetricsServiceRequest {
	scopes := []*metricsv1.ScopeMetrics{
		{
			Scope: &commonv1.InstrumentationScope{Name: agentScopeName},
			Metrics: []*metricsv1.Metric{
				gauge(upMetricName, "1 while the agent runs and is connected, with its version. It is never 0: an agent that is down sends nothing.",
					point(now, 1, "version", s.cfg.AgentVersion)),
			},
		},
		s.dropped.scopeMetrics(now),
	}
	return &collectormetrics.ExportMetricsServiceRequest{ResourceMetrics: []*metricsv1.ResourceMetrics{{
		Resource:     &resourcev1.Resource{Attributes: []*commonv1.KeyValue{stringAttr("service.name", selfServiceName)}},
		ScopeMetrics: append(scopes, s.policyHealth(now)...),
	}}}
}

// policyHealth is, for each policy of a telemetry backend, a scope that names
// the policy with the state of the backend that runs it and how many times
// the agent restarted that backend.
func (s *BridgeServer) policyHealth(now time.Time) []*metricsv1.ScopeMetrics {
	repo := s.GetPolicyRepo()
	if repo == nil || s.cfg.BackendState == nil {
		return nil
	}
	all, err := repo.GetAll()
	if err != nil {
		s.logger.Debug("policy repository unavailable, backend health not published", "error", err)
		return nil
	}
	all = slices.DeleteFunc(all, func(p policies.PolicyData) bool {
		return p.ID == "" || !slices.Contains(telemetryBackends, p.Backend)
	})
	slices.SortFunc(all, func(a, b policies.PolicyData) int { return cmp.Compare(a.ID, b.ID) })

	states := s.cfg.BackendState.Get()
	scopes := make([]*metricsv1.ScopeMetrics, 0, len(all))
	for _, p := range all {
		// A backend with no state has not come up.
		state := states[p.Backend]
		if state == nil {
			state = &backend.State{Status: backend.Offline}
		}
		var metrics []*metricsv1.Metric
		// Unknown is a backend that came up and that the health monitor has
		// not checked yet, which it does within seconds: neither up nor down.
		if state.Status != backend.Unknown {
			var up int64
			if state.Status == backend.Running {
				up = 1
			}
			metrics = append(metrics, gauge(backendUpMetricName, "Whether the backend that runs the policy is running: 1 when it is, 0 when it is not.",
				point(now, up, "backend", p.Backend)))
		}
		metrics = append(metrics, counter(backendRestartsMetricName, "Times the agent restarted the backend that runs the policy, since the agent started.",
			s.started, point(now, state.RestartCount, "backend", p.Backend)))
		scopes = append(scopes, &metricsv1.ScopeMetrics{
			Scope: &commonv1.InstrumentationScope{
				Name: policyHealthScopeName,
				Attributes: []*commonv1.KeyValue{
					stringAttr(orbPolicyNameScopeAttributeKey, p.Name),
					stringAttr(orbPolicyIDAttributeKey, p.ID),
					stringAttr(orbBackendAttributeKey, p.Backend),
				},
			},
			Metrics: metrics,
		})
	}
	return scopes
}

// gauge is a gauge with no unit.
func gauge(name, description string, points ...*metricsv1.NumberDataPoint) *metricsv1.Metric {
	return &metricsv1.Metric{
		Name:        name,
		Description: description,
		Data:        &metricsv1.Metric_Gauge{Gauge: &metricsv1.Gauge{DataPoints: points}},
	}
}

// counter is a cumulative sum counted since start.
func counter(name, description string, start time.Time, points ...*metricsv1.NumberDataPoint) *metricsv1.Metric {
	for _, p := range points {
		p.StartTimeUnixNano = uint64(start.UnixNano())
	}
	return &metricsv1.Metric{
		Name:        name,
		Description: description,
		Unit:        "1",
		Data: &metricsv1.Metric_Sum{Sum: &metricsv1.Sum{
			AggregationTemporality: metricsv1.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE,
			IsMonotonic:            true,
			DataPoints:             points,
		}},
	}
}

// point is a datapoint of value at now, with attributes given as key and
// value in turn.
func point(now time.Time, value int64, attributes ...string) *metricsv1.NumberDataPoint {
	p := &metricsv1.NumberDataPoint{
		TimeUnixNano: uint64(now.UnixNano()),
		Value:        &metricsv1.NumberDataPoint_AsInt{AsInt: value},
	}
	for i := 0; i+1 < len(attributes); i += 2 {
		p.Attributes = append(p.Attributes, stringAttr(attributes[i], attributes[i+1]))
	}
	return p
}

func stringAttr(key, value string) *commonv1.KeyValue {
	return &commonv1.KeyValue{Key: key, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{StringValue: value}}}
}
