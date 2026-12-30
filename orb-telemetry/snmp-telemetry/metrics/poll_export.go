package metrics

import (
	"context"
	"sync"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// IdleExportInterval bounds how often an export carrying none of a policy's
// series is sent.
const IdleExportInterval = time.Minute

// ExportsFailedName counts, for a policy, the exports carrying its values
// that still failed after the OTLP exporter's own retries. Each poll's
// values are sent once, so the polls such an export carried are lost, and
// this is where that shows: the count leaves with the next export that gets
// through. It is written under the policy's scope, from 0, so the platform
// files it with the policy's other series; an export that carried several
// policies counts for each of them.
const ExportsFailedName = "snmp.exports_failed"

// TrapsDroppedName counts, for a policy, the trap datagrams from its devices
// that produced no count, by reason. The trap tally writes it under the
// policy's scope, from 0 (traps.Tally).
const TrapsDroppedName = "snmp.traps_dropped"

// healthNames are the counters a policy's scope carries about the backend
// itself. They are cumulative and written at every collection, so a scope
// that holds only them carries none of a poll's values: such an export
// waits for the idle bound like one of the process's own series, and a
// failed one lost nothing of the policy's.
var healthNames = map[string]struct{}{ExportsFailedName: {}, TrapsDroppedName: {}}

// exportsFailed is how many exports carrying each policy's values failed,
// by policy name, from the process's start. A policy's count is kept when
// the policy stops: a counter that began again at 0 for a policy applied
// again under its name would read as a decrease. So it grows with the
// distinct policy names ever seen, as the provider's own cache of meters
// does (PolicyMeter).
var exportsFailed = struct {
	sync.Mutex
	byPolicy map[string]int64
}{byPolicy: map[string]int64{}}

// ExportsFailed is how many exports carrying policyName's values have
// failed since the process started: what ExportsFailedName reports for it.
func ExportsFailed(policyName string) int64 {
	exportsFailed.Lock()
	defer exportsFailed.Unlock()
	return exportsFailed.byPolicy[policyName]
}

// noteExportFailed counts a failed export of rm for each policy whose
// values it carried.
func noteExportFailed(rm *metricdata.ResourceMetrics) {
	exportsFailed.Lock()
	defer exportsFailed.Unlock()
	for _, sm := range rm.ScopeMetrics {
		if policy, ok := policyOf(sm); ok && carriesValues(sm) {
			exportsFailed.byPolicy[policy]++
		}
	}
}

// policyOf is the policy sm's scope names, when it names one.
func policyOf(sm metricdata.ScopeMetrics) (string, bool) {
	v, ok := sm.Scope.Attributes.Value(PolicyNameAttribute)
	if !ok {
		return "", false
	}
	return v.AsString(), true
}

// carriesValues reports whether sm holds a series that is not one of the
// backend's own counters about the policy (healthNames). The SDK leaves out
// an instrument with no datapoint, so one that is there has data.
func carriesValues(sm metricdata.ScopeMetrics) bool {
	for _, m := range sm.Metrics {
		if _, health := healthNames[m.Name]; !health {
			return true
		}
	}
	return false
}

// pollExporter sends an export that carries a policy's values as it comes,
// and one carrying only the backend's own series (the trap receiver's datagram
// and drop counts, the UTF-8 repairs, and each policy's counters about the
// backend, healthNames) at most once per IdleExportInterval.
//
// The collector exports each poll's values once, by the first collection
// after the poll, so the collections between two polls carry none of them.
// Sending those anyway would still be one export, and one message to the
// broker, per otel_export_period, which is most of what exporting once per
// poll saves. The backend's own series are cumulative counters, so an export
// skipped here loses nothing: the next one carries the totals. They leave
// with every poll's export, and the idle bound keeps them current while no
// poll is due.
type pollExporter struct {
	sdkmetric.Exporter

	now  func() time.Time
	mu   sync.Mutex
	last time.Time // when an export was last sent; zero before the first
	// all has every export sent whatever it carries. Shutdown sets it before
	// the provider's own shutdown, whose last collection is the process's
	// final totals: held back, they would wait for an idle interval that
	// never comes.
	all bool
}

func newPollExporter(next sdkmetric.Exporter) *pollExporter {
	return &pollExporter{Exporter: next, now: time.Now}
}

// Export hands rm on when it carries a policy's values, when no export has
// been sent for IdleExportInterval, or after sendAll, and otherwise drops it.
// An export that fails is counted for each policy whose values it carried
// (ExportsFailedName).
func (e *pollExporter) Export(ctx context.Context, rm *metricdata.ResourceMetrics) error {
	if !e.sends(rm) {
		return nil
	}
	err := e.Exporter.Export(ctx, rm)
	if err != nil {
		noteExportFailed(rm)
	}
	return err
}

// sendAll lifts the idle bound: every export from here on is sent.
func (e *pollExporter) sendAll() {
	e.mu.Lock()
	e.all = true
	e.mu.Unlock()
}

func (e *pollExporter) sends(rm *metricdata.ResourceMetrics) bool {
	if rm == nil || len(rm.ScopeMetrics) == 0 {
		return false
	}
	now := e.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.all && !carriesPolicySeries(rm) && !e.last.IsZero() && now.Sub(e.last) < IdleExportInterval {
		return false
	}
	e.last = now
	return true
}

// carriesPolicySeries reports whether rm holds a policy's values: a scope
// of a policy's with a series beside the backend's own counters about it
// (carriesValues).
func carriesPolicySeries(rm *metricdata.ResourceMetrics) bool {
	for _, sm := range rm.ScopeMetrics {
		if _, ok := policyOf(sm); ok && carriesValues(sm) {
			return true
		}
	}
	return false
}
