package metrics

import (
	"go.opentelemetry.io/otel/metric"
	noopmetric "go.opentelemetry.io/otel/metric/noop"
)

var noopMeter = noopmetric.NewMeterProvider().Meter("gnmi-telemetry-noop")

// The names of the instruments the backend registers for its own health,
// without the "gnmi." prefix the exporter puts in front of every metric it
// writes. Each accessor below is built from its constant, and healthNames
// lists them all, so an instrument added here is reserved by the same edit
// that registers it.
//
// TargetUp and TargetLastSuccess are exported because the collector registers
// those gauges itself, over its own target loops, and names them from here
// rather than from literals of its own.
const (
	targetsActive = "targets_active"
	// TargetUp is the name, without the prefix, of the gauge the collector
	// registers for a target's liveness.
	TargetUp = "target_up"
	// TargetLastSuccess is the name, without the prefix, of the gauge the
	// collector registers for when a target last collected, in Unix seconds.
	// The name carries the unit, as a timestamp's does downstream, so it reads
	// the same whether or not the receiver adds unit suffixes.
	TargetLastSuccess = "target_last_success_timestamp_seconds"
	reconnects        = "subscription_reconnects_total"
	notifications     = "notifications_total"
	updatesDropped    = "updates_dropped_total"
	modeFallbacks     = "mode_fallback_total"
	profileFallbacks  = "profile_fallback_total"
	exportsFailed     = "exports_failed_total"
)

// healthNames is every health metric name, the list HealthNames hands out.
var healthNames = []string{
	targetsActive,
	TargetUp,
	TargetLastSuccess,
	reconnects,
	notifications,
	updatesDropped,
	modeFallbacks,
	profileFallbacks,
	exportsFailed,
}

// HealthNames returns the metric names the backend owns for its own health,
// without the "gnmi." prefix. Profile validation reserves them: the backend
// owns these names on every scope they could appear under, so a profile
// metric named after one of these would stand a second instrument, of
// whatever kind the profile declared, beside the backend's own on the
// policy's scope.
func HealthNames() []string {
	return append([]string(nil), healthNames...)
}

// prefixed is a health metric name as the exporter writes it.
func prefixed(suffix string) string { return "gnmi." + suffix }

func counter(name, desc string) metric.Int64Counter {
	if c := GetCounter(name, desc); c != nil {
		return c
	}
	c, _ := noopMeter.Int64Counter(name)
	return c
}

func upDown(name, desc string) metric.Int64UpDownCounter {
	if c := GetUpDownCounter(name, desc); c != nil {
		return c
	}
	c, _ := noopMeter.Int64UpDownCounter(name)
	return c
}

// GetTargetsActive counts targets with a running loop.
func GetTargetsActive() metric.Int64UpDownCounter {
	return upDown(prefixed(targetsActive), "Number of active gNMI targets")
}

// GetReconnects counts stream reconnects.
func GetReconnects() metric.Int64Counter {
	return counter(prefixed(reconnects), "Total gNMI subscription reconnects")
}

// GetNotifications counts notifications received.
func GetNotifications() metric.Int64Counter {
	return counter(prefixed(notifications), "Total gNMI notifications received")
}

// GetUpdatesDropped counts updates that produced no series, by reason.
func GetUpdatesDropped() metric.Int64Counter {
	return counter(prefixed(updatesDropped), "Total gNMI updates dropped before export, by reason")
}

// GetModeFallbacks counts delivery-mode downgrades.
func GetModeFallbacks() metric.Int64Counter {
	return counter(prefixed(modeFallbacks), "Total delivery-mode fallbacks")
}

// GetExportsFailed counts the exports that still failed after the OTLP
// exporter's own retries. Each update is sent once, so the updates such an
// export carried are lost, and this is where that shows: the count leaves with
// the next export that gets through.
func GetExportsFailed() metric.Int64Counter {
	return counter(prefixed(exportsFailed), "Exports that failed after the OTLP exporter's retries, so the updates they carried were lost")
}

// GetProfileFallbacks counts targets that used the _base profile.
func GetProfileFallbacks() metric.Int64Counter {
	return counter(prefixed(profileFallbacks), "Times the _base profile was used")
}
