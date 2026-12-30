package otlpbridge

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	metricsv1 "go.opentelemetry.io/proto/otlp/metrics/v1"
	resourcev1 "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"

	"github.com/netboxlabs/orb-agent/agent/policies"
)

const agentTrapDrops = "orb_agent_snmp_traps_dropped_total"

// scopeHolding is a scope of scopeName, with scopeAttrs, holding one metric
// for each of names.
func scopeHolding(scopeName string, scopeAttrs []*commonv1.KeyValue, names ...string) *metricsv1.ScopeMetrics {
	sm := &metricsv1.ScopeMetrics{Scope: &commonv1.InstrumentationScope{Name: scopeName, Version: "1.2.3", Attributes: scopeAttrs}}
	for _, name := range names {
		sm.Metrics = append(sm.Metrics, &metricsv1.Metric{Name: name})
	}
	return sm
}

// snmpBackendsResource is a resource as a backend's SDK names itself.
func snmpBackendsResource() *resourcev1.Resource {
	return &resourcev1.Resource{Attributes: []*commonv1.KeyValue{strAttr("service.name", "unknown_service:snmp-telemetry")}}
}

// metricsByScope is the metric names each scope of rm holds, by scope name and the
// policy the scope names ("" for none), as "scope|policy".
func metricsByScope(rm *metricsv1.ResourceMetrics) map[string][]string {
	out := map[string][]string{}
	for _, sm := range rm.GetScopeMetrics() {
		key := sm.GetScope().GetName() + "|" + scopePolicyName(sm.GetScope().GetAttributes())
		for _, m := range sm.GetMetrics() {
			out[key] = append(out[key], m.GetName())
		}
	}
	return out
}

// What a backend sends about the agent as a whole, named with the agent's
// prefix in its scope that names no policy, leaves under the agent's own
// resource, in a scope of the same name that holds nothing else and names
// no policy: what the platform keeps as the agent's. The backend's other
// series stay where they were.
func TestClaimAgentSeries_MovesABackendsAgentSeriesUnderTheAgentsResource(t *testing.T) {
	req := &collectormetrics.ExportMetricsServiceRequest{ResourceMetrics: []*metricsv1.ResourceMetrics{{
		Resource: snmpBackendsResource(),
		ScopeMetrics: []*metricsv1.ScopeMetrics{
			scopeHolding("snmp-telemetry", []*commonv1.KeyValue{strAttr("orb.policy.name", "core")}, "snmp.cpuutil", "snmp.exports_failed"),
			scopeHolding("snmp-telemetry", nil, "snmp.traps_datagrams", agentTrapDrops, "snmp.invalid_utf8_repaired"),
		},
	}}}

	assert.Equal(t, 1, claimAgentSeries(req))
	require.Len(t, req.ResourceMetrics, 2)
	assert.Equal(t, map[string][]string{
		"snmp-telemetry|core": {"snmp.cpuutil", "snmp.exports_failed"},
		"snmp-telemetry|":     {"snmp.traps_datagrams", "snmp.invalid_utf8_repaired"},
	}, metricsByScope(req.ResourceMetrics[0]), "the backend's own series stay")
	assert.Equal(t, "unknown_service:snmp-telemetry", attrMap(req.ResourceMetrics[0].GetResource().GetAttributes())["service.name"])

	agents := req.ResourceMetrics[1]
	assert.Equal(t, map[string]string{"service.name": selfServiceName}, attrMap(agents.GetResource().GetAttributes()))
	assert.Equal(t, map[string][]string{"snmp-telemetry|": {agentTrapDrops}}, metricsByScope(agents))
	scope := agents.GetScopeMetrics()[0].GetScope()
	assert.Equal(t, "1.2.3", scope.GetVersion())
	assert.Empty(t, scope.GetAttributes(), "a scope that names no policy")
}

// A scope left with nothing is removed, and so is a resource left with no
// scope, so no empty entry is published. Several backends' agent series
// leave under one resource, each in its backend's scope.
func TestClaimAgentSeries_RemovesWhatItEmptiesAndKeepsOneResource(t *testing.T) {
	req := &collectormetrics.ExportMetricsServiceRequest{ResourceMetrics: []*metricsv1.ResourceMetrics{
		{Resource: snmpBackendsResource(), ScopeMetrics: []*metricsv1.ScopeMetrics{scopeHolding("snmp-telemetry", nil, agentTrapDrops)}},
		{ScopeMetrics: []*metricsv1.ScopeMetrics{scopeHolding("gnmi-telemetry", nil, "orb_agent_gnmi_something_total", "gnmi.targets_active")}},
	}}

	assert.Equal(t, 2, claimAgentSeries(req))
	require.Len(t, req.ResourceMetrics, 2, "the resource whose one scope held nothing else is gone")
	assert.Equal(t, map[string][]string{"gnmi-telemetry|": {"gnmi.targets_active"}}, metricsByScope(req.ResourceMetrics[0]))
	assert.Equal(t, map[string][]string{
		"snmp-telemetry|": {agentTrapDrops},
		"gnmi-telemetry|": {"orb_agent_gnmi_something_total"},
	}, metricsByScope(req.ResourceMetrics[1]))
	for _, rm := range req.ResourceMetrics {
		assert.NotEmpty(t, rm.GetScopeMetrics(), "no resource is left with no scope")
	}

	// An export that held nothing but agent series leaves as the agent's
	// resource alone.
	only := &collectormetrics.ExportMetricsServiceRequest{ResourceMetrics: []*metricsv1.ResourceMetrics{
		{Resource: snmpBackendsResource(), ScopeMetrics: []*metricsv1.ScopeMetrics{scopeHolding("snmp-telemetry", nil, agentTrapDrops)}},
	}}
	assert.Equal(t, 1, claimAgentSeries(only))
	require.Len(t, only.ResourceMetrics, 1)
	assert.Equal(t, selfServiceName, attrMap(only.ResourceMetrics[0].GetResource().GetAttributes())["service.name"])
}

// Nothing else is the agent's: a series so named in a policy's scope, which
// keeps everything in it; one in a scope no known backend exports under; a
// name that only holds the prefix; and what is under the agent's resource
// already. Such a request is left exactly as it arrived.
func TestClaimAgentSeries_LeavesEverythingElseAsItArrived(t *testing.T) {
	for name, rm := range map[string]*metricsv1.ResourceMetrics{
		"a policy's scope":          {Resource: snmpBackendsResource(), ScopeMetrics: []*metricsv1.ScopeMetrics{scopeHolding("snmp-telemetry", []*commonv1.KeyValue{strAttr("orb.policy.name", "core")}, agentTrapDrops)}},
		"an earlier policy key":     {Resource: snmpBackendsResource(), ScopeMetrics: []*metricsv1.ScopeMetrics{scopeHolding("snmp-telemetry", []*commonv1.KeyValue{strAttr("policy_name", "core")}, agentTrapDrops)}},
		"a scope of no backend":     {Resource: snmpBackendsResource(), ScopeMetrics: []*metricsv1.ScopeMetrics{scopeHolding("someone-else", nil, agentTrapDrops)}},
		"a name holding the prefix": {Resource: snmpBackendsResource(), ScopeMetrics: []*metricsv1.ScopeMetrics{scopeHolding("snmp-telemetry", nil, "snmp.orb_agent_up", "my_orb_agent_total")}},
		"the agent's own resource":  {Resource: &resourcev1.Resource{Attributes: []*commonv1.KeyValue{strAttr("service.name", selfServiceName)}}, ScopeMetrics: []*metricsv1.ScopeMetrics{scopeHolding("snmp-telemetry", nil, agentTrapDrops)}},
		"a resource with no scope":  {Resource: snmpBackendsResource()},
	} {
		req := &collectormetrics.ExportMetricsServiceRequest{ResourceMetrics: []*metricsv1.ResourceMetrics{rm, nil}}
		before := proto.Clone(req)
		assert.Zero(t, claimAgentSeries(req), name)
		assert.True(t, proto.Equal(before, req), "%s: left as it arrived", name)
	}
	assert.Zero(t, claimAgentSeries(nil))
	assert.Zero(t, claimAgentSeries(&collectormetrics.ExportMetricsServiceRequest{}))
}

// Through the bridge's metrics handler: an agent with policies publishes a
// backend's agent series under its own resource, and the policy's scope,
// stamped, beside it. Without a policy repository, outside fleet mode, the
// request is published as it arrived.
func TestMetricsExport_PublishesABackendsAgentSeriesAsTheAgents(t *testing.T) {
	export := func(t *testing.T, repo policies.PolicyRepo) *collectormetrics.ExportMetricsServiceRequest {
		t.Helper()
		fp := &fakePublisher{}
		bridge, err := NewBridgeServer(BridgeConfig{Encoding: "json", MetricsEncoding: "protobuf"}, repo, quietLogger())
		require.NoError(t, err)
		bridge.initialBackoff = 5 * time.Millisecond
		bridge.SetPublisher(fp)
		bridge.SetTelemetryTopic("telemetry")
		t.Cleanup(func() { _ = bridge.Stop(context.Background()) })
		req := &collectormetrics.ExportMetricsServiceRequest{ResourceMetrics: []*metricsv1.ResourceMetrics{{
			Resource: snmpBackendsResource(),
			ScopeMetrics: []*metricsv1.ScopeMetrics{
				scopeFor(strAttr("orb.policy.name", "core")),
				{
					Scope: &commonv1.InstrumentationScope{Name: "snmp-telemetry"},
					Metrics: []*metricsv1.Metric{{
						Name: agentTrapDrops,
						Data: &metricsv1.Metric_Sum{Sum: &metricsv1.Sum{IsMonotonic: true, DataPoints: []*metricsv1.NumberDataPoint{{
							Attributes: []*commonv1.KeyValue{strAttr("reason", "unknown_source")},
							Value:      &metricsv1.NumberDataPoint_AsInt{AsInt: 4},
						}}}},
					}},
				},
			},
		}}}
		_, err = (&metricsServer{bridge: bridge}).Export(context.Background(), req)
		require.NoError(t, err)
		awaitPublish(t, fp, "telemetry")
		var got collectormetrics.ExportMetricsServiceRequest
		require.NoError(t, proto.Unmarshal(fp.getPayload(), &got))
		return &got
	}

	got := export(t, repoWith(t, policies.PolicyData{ID: "id-core", Name: "core", Backend: "snmp_telemetry"}))
	byService := map[string]*metricsv1.ResourceMetrics{}
	for _, rm := range got.GetResourceMetrics() {
		byService[attrMap(rm.GetResource().GetAttributes())["service.name"]] = rm
	}
	require.Len(t, byService, 2)
	agents := byService[selfServiceName]
	require.NotNil(t, agents)
	assert.Equal(t, map[string][]string{"snmp-telemetry|": {agentTrapDrops}}, metricsByScope(agents))
	point := agents.GetScopeMetrics()[0].GetMetrics()[0].GetSum().GetDataPoints()[0]
	assert.Equal(t, int64(4), point.GetAsInt(), "with its points as they came")
	assert.Equal(t, map[string]string{"reason": "unknown_source"}, attrMap(point.GetAttributes()))
	backend := byService["unknown_service:snmp-telemetry"]
	require.NotNil(t, backend)
	require.Len(t, backend.GetScopeMetrics(), 1)
	assert.Equal(t, "id-core", attrMap(backend.GetScopeMetrics()[0].GetScope().GetAttributes())[orbPolicyIDAttributeKey])

	alone := export(t, nil)
	require.Len(t, alone.GetResourceMetrics(), 1, "outside fleet mode the request goes as it arrived")
	assert.Len(t, alone.GetResourceMetrics()[0].GetScopeMetrics(), 2)
}
