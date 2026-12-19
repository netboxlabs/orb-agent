package policy

import (
	"context"
	"errors"

	"github.com/Ullaakut/nmap/v3"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/netboxlabs/orb-agent/orb-discovery/network-discovery/metrics"
)

// scanReasons maps the errors nmap names to the value discovery_failure
// records them under, so the metric keeps a fixed set of values whatever text
// an error carries. The full text stays in the log and the run's status.
var scanReasons = []struct {
	err    error
	reason string
}{
	{nmap.ErrScanTimeout, "timeout"},
	{nmap.ErrRequiresRoot, "requires_root"},
	{nmap.ErrNmapNotInstalled, "nmap_not_installed"},
	{nmap.ErrResolveName, "resolve_name"},
	{nmap.ErrParseOutput, "parse_output"},
	{nmap.ErrMallocFailed, "out_of_memory"},
}

// scanFailureReason names why a scan failed. A scan that outlived its
// deadline is a timeout however nmap reported it.
func scanFailureReason(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	for _, r := range scanReasons {
		if errors.Is(err, r.err) {
			return r.reason
		}
	}
	return "scan_failed"
}

// setupFailureReason names why the scanner could not be created.
func setupFailureReason(err error) string {
	if errors.Is(err, nmap.ErrNmapNotInstalled) {
		return "nmap_not_installed"
	}
	return "scanner_setup"
}

// countFailure records a run that failed, and why. Call it before the run's
// status changes, so whoever sees the status sees the count.
func (r *Runner) countFailure(policyName, reason string) {
	if rMetric := metrics.GetDiscoveryFailure(); rMetric != nil {
		rMetric.Add(r.ctx, 1, metric.WithAttributes(
			attribute.String("policy", policyName),
			attribute.String("error", reason),
		))
	}
}

// countSuccess records a run that completed: it found no hosts, or its ingest
// succeeded. Like countFailure, call it before the status changes.
func (r *Runner) countSuccess(policyName string) {
	if rMetric := metrics.GetDiscoverySuccess(); rMetric != nil {
		rMetric.Add(r.ctx, 1, metric.WithAttributes(
			attribute.String("policy", policyName),
		))
	}
}
