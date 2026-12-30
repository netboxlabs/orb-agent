package metrics

import (
	"sync"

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
// rather than from literals of its own. So are the five counters after them,
// which the collector registers on each policy's meter (policyCounters).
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
	notifications     = "notifications_total"
	// Reconnects counts, for a policy, the times a target of its was dialled
	// again after an attempt of its own ended.
	Reconnects = "subscription_reconnects_total"
	// UpdatesDropped counts, for a policy, the updates that produced no
	// series, by reason.
	UpdatesDropped = "updates_dropped_total"
	// ModeFallbacks counts, for a policy, the steps its targets took down the
	// delivery-mode ladder.
	ModeFallbacks = "mode_fallback_total"
	// ProfileFallbacks counts, for a policy, the attempts of its targets that
	// matched no overlay and used the _base profile.
	ProfileFallbacks = "profile_fallback_total"
	// ExportsFailed counts, for a policy, the exports carrying its values
	// that still failed after the OTLP exporter's own retries. Each update is
	// sent once, so the updates such an export carried are lost, and this is
	// where that shows: the count leaves with the next export that gets
	// through. An export that carried several policies counts for each of
	// them.
	ExportsFailed = "exports_failed_total"
)

// policyCounters are the counters about the backend itself that a policy's
// scope carries, as the exporter writes them. The collector registers them
// on the policy's meter, from 0, so they are filed with the policy's other
// series. They are cumulative and written at every collection, so a scope
// that holds only them carries none of an update's values: such an export
// waits for the idle bound like one of the process's own series, and a
// failed one lost nothing of the policy's.
var policyCounters = map[string]struct{}{
	prefixed(Reconnects):       {},
	prefixed(UpdatesDropped):   {},
	prefixed(ModeFallbacks):    {},
	prefixed(ProfileFallbacks): {},
	prefixed(ExportsFailed):    {},
}

// policyCount names one count: a counter of a policy's, and the reason for
// the one counter that has reasons.
type policyCount struct{ policy, name, reason string }

// policyCounts is every policy's counts, from the process's start. A policy's
// counts are kept when the policy stops: a counter that began again at 0 for
// a policy applied again under its name would read as a decrease. So they
// grow with the distinct policy names ever seen, as the provider's own cache
// of meters does (PolicyMeter).
var policyCounts = struct {
	sync.Mutex
	n map[policyCount]int64
}{n: map[policyCount]int64{}}

// Count adds one to policyName's counter name, one of Reconnects,
// ModeFallbacks, ProfileFallbacks and ExportsFailed.
func Count(policyName, name string) {
	policyCounts.Lock()
	policyCounts.n[policyCount{policy: policyName, name: name}]++
	policyCounts.Unlock()
}

// Counted is what Count has added up for policyName's counter name since the
// process started: what the counter reports for the policy.
func Counted(policyName, name string) int64 {
	policyCounts.Lock()
	defer policyCounts.Unlock()
	return policyCounts.n[policyCount{policy: policyName, name: name}]
}

// CountDropped adds one update of policyName's that produced no series, for
// reason. The reason is one of the collector's fixed set and never an
// error's text: a label value is a series.
func CountDropped(policyName, reason string) {
	policyCounts.Lock()
	policyCounts.n[policyCount{policy: policyName, name: UpdatesDropped, reason: reason}]++
	policyCounts.Unlock()
}

// Dropped is what CountDropped has added up for policyName and reason since
// the process started.
func Dropped(policyName, reason string) int64 {
	policyCounts.Lock()
	defer policyCounts.Unlock()
	return policyCounts.n[policyCount{policy: policyName, name: UpdatesDropped, reason: reason}]
}

// healthNames is every health metric name, the list HealthNames hands out.
var healthNames = []string{
	targetsActive,
	TargetUp,
	TargetLastSuccess,
	Reconnects,
	notifications,
	UpdatesDropped,
	ModeFallbacks,
	ProfileFallbacks,
	ExportsFailed,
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

// GetNotifications counts notifications received.
func GetNotifications() metric.Int64Counter {
	return counter(prefixed(notifications), "Total gNMI notifications received")
}
