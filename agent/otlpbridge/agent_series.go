package otlpbridge

import (
	"strings"

	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	metricsv1 "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
)

// agentSeriesPrefix starts the name of every series that is the agent's own
// rather than a policy's: the bridge's (upMetricName, droppedMetricName),
// and the ones a telemetry backend sends about what no policy of its own
// can count, such as a trap from a source no policy names.
const agentSeriesPrefix = "orb_agent_"

// claimAgentSeries moves the series a telemetry backend sends about the
// agent as a whole under the agent's own resource, service.name orb-agent,
// and returns how many metrics it moved.
//
// A backend exports under a resource of its own, and the platform keeps a
// series as the agent's only under the agent's resource, in a scope that
// names no policy and holds nothing but series with the agent's prefix. A
// backend has one resource for everything it sends, so it marks such a
// series by name alone, in its scope that names no policy, and the bridge,
// which is the agent, vouches for it here: no backend has to send under a
// second resource, or claim to be the agent.
//
// Only a known backend's scope is read (backendForScope), and only one that
// names no policy: a policy's scope keeps everything in it, whatever its
// name. The metrics moved go to one scope per scope they came from, under
// one resource added to req; the scope they left keeps its other metrics,
// and is removed when it has none, as is a resource that is left with no
// scope: an entry with nothing in it is not published. One that arrived
// with none is not this function's to remove, and a resource that is the
// agent's already is left as it is.
func claimAgentSeries(req *collectormetrics.ExportMetricsServiceRequest) int {
	if req == nil {
		return 0
	}
	var claimed []*metricsv1.ScopeMetrics
	moved := 0
	resources := req.ResourceMetrics[:0]
	for _, rm := range req.ResourceMetrics {
		if rm == nil || stringAttribute(rm.GetResource().GetAttributes(), "service.name") == selfServiceName {
			resources = append(resources, rm)
			continue
		}
		arrived := len(rm.ScopeMetrics)
		kept := rm.ScopeMetrics[:0]
		for _, sm := range rm.ScopeMetrics {
			if sm == nil || backendForScope(sm.GetScope().GetName()) == "" || scopePolicyName(sm.GetScope().GetAttributes()) != "" {
				kept = append(kept, sm)
				continue
			}
			var agents, others []*metricsv1.Metric
			for _, m := range sm.Metrics {
				if m != nil && strings.HasPrefix(m.GetName(), agentSeriesPrefix) {
					agents = append(agents, m)
				} else {
					others = append(others, m)
				}
			}
			if len(agents) == 0 {
				kept = append(kept, sm)
				continue
			}
			moved += len(agents)
			claimed = append(claimed, &metricsv1.ScopeMetrics{
				Scope:     &commonv1.InstrumentationScope{Name: sm.GetScope().GetName(), Version: sm.GetScope().GetVersion()},
				Metrics:   agents,
				SchemaUrl: sm.GetSchemaUrl(),
			})
			if len(others) > 0 {
				sm.Metrics = others
				kept = append(kept, sm)
			}
		}
		clear(rm.ScopeMetrics[len(kept):])
		rm.ScopeMetrics = kept
		if len(kept) > 0 || arrived == 0 {
			resources = append(resources, rm)
		}
	}
	clear(req.ResourceMetrics[len(resources):])
	req.ResourceMetrics = resources
	if len(claimed) > 0 {
		req.ResourceMetrics = append(req.ResourceMetrics, &metricsv1.ResourceMetrics{
			Resource:     &resourcev1.Resource{Attributes: []*commonv1.KeyValue{stringAttr("service.name", selfServiceName)}},
			ScopeMetrics: claimed,
		})
	}
	return moved
}
