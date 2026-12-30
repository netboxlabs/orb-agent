package metrics

import (
	"context"
	"strings"
	"sync"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// IdleExportInterval bounds how often an export carrying none of a policy's
// series is sent.
const IdleExportInterval = time.Minute

// pollExporter sends an export that carries a policy's values as it comes,
// and one carrying only the backend's own counters (the process's
// notifications and active targets, and each policy's drops, reconnects,
// fallbacks and failed exports) at most once per IdleExportInterval.
//
// The collector exports each update once, by the first collection after it,
// and a value the device streams on change, and target_up, once per
// metrics_interval while they hold, so the collections between those carry
// none of a policy's values. Sending them anyway would still be one export,
// and one message to the broker, per otel_export_period, which is most of what
// exporting once per update saves. The backend's own counters are cumulative
// sums, so an export skipped here loses nothing: the next one carries the
// totals. They leave with every export that carries a policy's values, and
// the idle bound keeps them current while none is due.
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
// An export that fails is counted in gnmi.exports_failed_total for each
// policy whose values it carried; one the receiver took in part, an OTLP
// partial success, is not.
func (e *pollExporter) Export(ctx context.Context, rm *metricdata.ResourceMetrics) error {
	if !e.sends(rm) {
		return nil
	}
	err := e.Exporter.Export(ctx, rm)
	if err != nil && !onlyPartialSuccess(err) {
		noteExportFailed(rm)
	}
	return err
}

// partialSuccessPrefix starts the error the OTLP exporter returns for a
// receiver's partial-success answer. The error's type is internal to the
// exporter, so it is told by its text; should the text change, such an export
// is counted as failed, never missed.
const partialSuccessPrefix = "OTLP partial success:"

// onlyPartialSuccess reports whether err holds nothing but partial-success
// answers: the receiver got the export, and only warned or rejected some of
// its points, yet the exporter returns an error.
func onlyPartialSuccess(err error) bool {
	switch e := err.(type) {
	case nil:
		return false
	case interface{ Unwrap() []error }:
		errs := e.Unwrap()
		for _, inner := range errs {
			if !onlyPartialSuccess(inner) {
				return false
			}
		}
		return len(errs) > 0
	case interface{ Unwrap() error }:
		return onlyPartialSuccess(e.Unwrap())
	default:
		return strings.HasPrefix(err.Error(), partialSuccessPrefix)
	}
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

// noteExportFailed counts a failed export of rm for each policy whose
// values it carried.
func noteExportFailed(rm *metricdata.ResourceMetrics) {
	for _, sm := range rm.ScopeMetrics {
		if policy, ok := policyOf(sm); ok && carriesValues(sm) {
			Count(policy, ExportsFailed)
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
// backend's own counters about the policy (policyCounters). The SDK leaves
// out an instrument with no datapoint, so one that is there has data.
func carriesValues(sm metricdata.ScopeMetrics) bool {
	for _, m := range sm.Metrics {
		if _, own := policyCounters[m.Name]; !own {
			return true
		}
	}
	return false
}
