package otlpbridge

import (
	"maps"
	"slices"
	"sync"
	"time"

	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	metricsv1 "go.opentelemetry.io/proto/otlp/metrics/v1"
)

// The bridge's count of what it dropped, one of the agent's own series
// (healthMetrics), so a drop is seen where the data was expected.
const (
	droppedScopeName  = "orb-agent/otlpbridge"
	droppedMetricName = "orb_agent_otlp_bridge_dropped_total"

	// Signals, the signal attribute of a drop.
	signalMetrics = "metrics"
	signalLogs    = "logs"
	signalTraces  = "traces"

	// Reasons, the reason attribute of a drop.
	//
	// reasonTooLarge: the payload, or a single data point, cannot fit under
	// the message cap or the broker's maximum packet size.
	reasonTooLarge = "too_large"
	// reasonPublishFailed: the broker refused the publish for good, or the
	// retries ran out.
	reasonPublishFailed = "publish_failed"
	// reasonNoPipeline: a logs export that is not Diode data (unless
	// BridgeConfig.ForwardLogs), or any traces export, which the platform
	// keeps none of, so the bridge does not publish it.
	reasonNoPipeline = "no_pipeline"
)

// possibleDrops are the signal and reason of every drop the bridge can make.
// Each is counted from 0, so the first drop shows as an increase.
var possibleDrops = [][2]string{
	{signalMetrics, reasonTooLarge},
	{signalMetrics, reasonPublishFailed},
	{signalLogs, reasonTooLarge},
	{signalLogs, reasonPublishFailed},
	{signalLogs, reasonNoPipeline},
	{signalTraces, reasonNoPipeline},
}

// droppedCounter counts what the bridge dropped, by signal and reason, as a
// cumulative sum from the bridge's start. A dropped export is counted once
// however many points it held, a dropped data point once.
type droppedCounter struct {
	start time.Time

	mu     sync.Mutex
	counts map[[2]string]int64
}

func newDroppedCounter(start time.Time) *droppedCounter {
	d := &droppedCounter{start: start, counts: make(map[[2]string]int64, len(possibleDrops))}
	for _, k := range possibleDrops {
		d.counts[k] = 0
	}
	return d
}

// add counts n drops of signal for reason.
func (d *droppedCounter) add(signal, reason string, n int64) {
	if signal == "" {
		signal = "unknown"
	}
	d.mu.Lock()
	d.counts[[2]string{signal, reason}] += n
	d.mu.Unlock()
}

// total is the count for signal and reason.
func (d *droppedCounter) total(signal, reason string) int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.counts[[2]string{signal, reason}]
}

// scopeMetrics is the counter at now as OTLP.
func (d *droppedCounter) scopeMetrics(now time.Time) *metricsv1.ScopeMetrics {
	d.mu.Lock()
	counts := maps.Clone(d.counts)
	d.mu.Unlock()
	keys := slices.SortedFunc(maps.Keys(counts), func(a, b [2]string) int { return slices.Compare(a[:], b[:]) })
	points := make([]*metricsv1.NumberDataPoint, 0, len(keys))
	for _, k := range keys {
		points = append(points, point(now, counts[k], "signal", k[0], "reason", k[1]))
	}
	return &metricsv1.ScopeMetrics{
		Scope: &commonv1.InstrumentationScope{Name: droppedScopeName},
		Metrics: []*metricsv1.Metric{
			counter(droppedMetricName, "Exports and data points the OTLP bridge dropped, by signal and reason.", d.start, points...),
		},
	}
}
