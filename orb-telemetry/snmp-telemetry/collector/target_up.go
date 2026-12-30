package collector

import (
	"context"
	"errors"
	"slices"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/config"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/metrics"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/snmp"
)

// targetUpName is the gauge the collector writes for every target of a policy
// at every poll, under the policy's scope: 1 when the poll collected from the
// target, 0 when it failed. A failed poll exports nothing else, so without it
// a device that stopped answering and a policy that collects nothing look the
// same downstream.
//
// No profile can export under this name: unusableSymbolReason refuses a
// symbol that would.
const targetUpName = "snmp.target_up"

// targetLastSuccessName is the gauge the collector writes beside target_up,
// for every target that has collected: when its last poll that collected
// ended, in Unix seconds. A poll that fails writes it again with the time it
// had, so it holds while the target fails, and says since when. The name
// carries the unit, as a timestamp's does downstream, so it reads the same
// whether or not the receiver adds unit suffixes.
//
// No profile can export under this name either (unusableSymbolReason).
const targetLastSuccessName = "snmp.target_last_success_timestamp_seconds"

// targetUpReasonAttr says why a poll failed, on a point that is 0. It is one
// of the reasons below and never the error's text: a label value is a series,
// and an error's text is unbounded.
const targetUpReasonAttr = "reason"

// Why a poll failed, as targetUpReasonAttr carries it.
const (
	// reasonTimeout is a device that did not answer in time, which is also how
	// a wrong SNMPv1 or v2c community reads, since a device drops such a
	// request without an answer; and a poll that ran past the policy's
	// metrics_interval, whatever error its deadline left it with.
	reasonTimeout = "timeout"
	// reasonAuthFailed is an SNMPv3 credential the device reported it does
	// not accept (see snmp.CredentialRefused). A wrong privacy passphrase gets
	// no such report, only silence, and is a reasonTimeout.
	reasonAuthFailed = "auth_failed"
	// reasonNoProfile is a device that answered and that no profile of the
	// set matches, so nothing is collected from it.
	reasonNoProfile = "no_profile"
	// reasonError is every other failure.
	reasonError = "error"
)

// maxTargetUpPerExport is how many of a policy's target_up points one
// collection observes. The SDK folds the attribute sets past its cardinality
// limit into one overflow point, which says nothing about any target, and
// keeps its last slot for that point. A policy can name more targets than
// the limit, every one of them exporting a point per poll whether or not it
// answers, so a collection takes at most this many and leaves the rest
// pending for the next.
const maxTargetUpPerExport = metrics.CardinalityLimit - 1

// errNoProfile is collect's result for a device that answered and that no
// profile matches. CollectTarget reports it as reasonNoProfile and returns
// nil for it: an address with no profile is not a failed collection.
var errNoProfile = errors.New("no SNMP profile matched")

// upPoint is one poll's target_up point, not yet exported, with the target's
// last success as of that poll: lastSuccess in Unix seconds, 0 for a target
// that has not collected yet, under own, the point's attributes without the
// reason. The two are slices of their own: an observation may reorder what
// it is given.
type upPoint struct {
	value       int64
	attrs       []attribute.KeyValue
	lastSuccess int64
	own         []attribute.KeyValue
}

// failureReason is the targetUpReasonAttr value for a poll that failed with
// err, under ctx.
//
// What the device said comes first: a sysObjectID no profile matches, or a
// credential it reported it refuses. After that the context decides with the
// error, as it does in CollectTarget: a poll its deadline ended is a timeout
// whatever its error says, since creating the client, connecting and reading
// sysObjectID do not all carry the deadline when it is what ended them.
func failureReason(ctx context.Context, err error) string {
	switch {
	case errors.Is(err, errNoProfile):
		return reasonNoProfile
	case snmp.CredentialRefused(err):
		return reasonAuthFailed
	case snmp.TimedOut(err), errors.Is(ctx.Err(), context.DeadlineExceeded):
		return reasonTimeout
	default:
		return reasonError
	}
}

// noteTargetUp records the target_up point of the poll that just ended with
// err, for the next collection to export once, as the poll's other values
// leave. It carries the attributes every series of the target carries
// whatever the device answers: the target's own, and its identity. The
// profile's device tags are left out, since they are read from the device,
// and a device that does not answer has none.
//
// A poll that replaces one not yet exported replaces its point: a gauge
// reports its latest value. A poll ended by its policy stopping records
// nothing: it says nothing about the device, and the policy's series are
// about to be withdrawn.
//
// The point takes the target's last success with it (targetLastSuccessName):
// now for a poll that collected, and what the target's last such poll left
// for one that failed, a device no profile matches included. It is kept for
// as long as the policy is, so a policy applied again starts without it.
func (c *MetricsCollector) noteTargetUp(ctx context.Context, key deviceKey, target config.Target, err error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	own := appendIdentityAttrs(slices.Clip(target.AttributeKeyValues()), key)
	pt := upPoint{value: 1, attrs: slices.Clone(own), own: own}
	if err != nil {
		pt.value = 0
		pt.attrs = append(pt.attrs, attribute.String(targetUpReasonAttr, failureReason(ctx, err)))
	}
	c.upMu.Lock()
	if err == nil {
		last := c.upLast[key.policy]
		if last == nil {
			last = make(map[deviceKey]int64)
			c.upLast[key.policy] = last
		}
		last[key] = c.now().Unix()
	}
	pt.lastSuccess = c.upLast[key.policy][key]
	pending := c.upPending[key.policy]
	if pending == nil {
		pending = make(map[deviceKey]upPoint)
		c.upPending[key.policy] = pending
	}
	pending[key] = pt
	c.upMu.Unlock()
	c.ensureTargetUp(key.policy)
}

// ensureTargetUp registers policyName's target_up gauge once, on the
// policy's meter, with the policy's other instruments: ForgetPolicy and Close
// give its callback back with theirs. The callback observes the points the
// policy's polls left since the last collection, each once, and each
// target's last success beside its point, on a gauge of its own.
//
// The policy's count of failed exports (metrics.ExportsFailedName) is
// registered as the policy starts (RegisterPolicy), on its own: one that
// could not be then is tried again here, at each of the policy's polls, and
// does not keep target_up from being written.
func (c *MetricsCollector) ensureTargetUp(policyName string) {
	c.gaugeMu.Lock()
	defer c.gaugeMu.Unlock()
	if c.closed {
		return
	}
	upKey := instrumentKey{policy: policyName, name: targetUpName}
	failedKey := instrumentKey{policy: policyName, name: metrics.ExportsFailedName}
	_, hasUp := c.instruments[upKey]
	_, hasFailed := c.instruments[failedKey]
	if hasUp && hasFailed {
		return
	}
	m := metrics.PolicyMeter(policyName)
	if m == nil {
		return
	}
	if !hasUp {
		c.registerTargetUp(m, upKey)
	}
	if !hasFailed {
		c.registerExportsFailed(m, failedKey)
	}
}

// RegisterPolicy registers policyName's count of failed exports
// (metrics.ExportsFailedName) on the policy's meter, with the policy's other
// instruments: ForgetPolicy and Close give its callback back with theirs. A
// runner calls it as its policy starts, whether or not the policy polls. A
// policy that only receives traps is never polled, so no poll would
// register the counter for it (ensureTargetUp): the exports that carried
// its trap counts and failed would be counted for it and never written.
//
// The counter is observed at every collection, from 0: a policy none of
// whose exports failed has the series all the same, and an increase shows
// as one. Called again for a policy that has it, it registers nothing.
func (c *MetricsCollector) RegisterPolicy(policyName string) {
	c.gaugeMu.Lock()
	defer c.gaugeMu.Unlock()
	if c.closed {
		return
	}
	key := instrumentKey{policy: policyName, name: metrics.ExportsFailedName}
	if _, has := c.instruments[key]; has {
		return
	}
	if m := metrics.PolicyMeter(policyName); m != nil {
		c.registerExportsFailed(m, key)
	}
}

// registerTargetUp registers key's target_up and last success gauges on m,
// the policy's meter, and records key once their callback is registered. It
// needs gaugeMu.
func (c *MetricsCollector) registerTargetUp(m metric.Meter, key instrumentKey) {
	policyName := key.policy
	g, err := m.Int64ObservableGauge(targetUpName,
		metric.WithDescription("Whether the target's last poll collected from it: 1, or 0 with the reason it failed"))
	if err != nil {
		c.logger.Error("Failed to create observable gauge", "name", targetUpName, "policy", policyName, "error", err)
		return
	}
	last, err := m.Int64ObservableGauge(targetLastSuccessName,
		metric.WithDescription("When the target's last poll that collected from it ended, in Unix seconds; held while its polls fail"))
	if err != nil {
		c.logger.Error("Failed to create observable gauge", "name", targetLastSuccessName, "policy", policyName, "error", err)
		return
	}
	reg, err := m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		c.upMu.Lock()
		defer c.upMu.Unlock()
		pending := c.upPending[policyName]
		observed := 0
		for device, pt := range pending {
			if observed == maxTargetUpPerExport {
				break
			}
			o.ObserveInt64(g, pt.value, metric.WithAttributes(pt.attrs...))
			if pt.lastSuccess != 0 {
				o.ObserveInt64(last, pt.lastSuccess, metric.WithAttributes(pt.own...))
			}
			delete(pending, device)
			observed++
		}
		if len(pending) == 0 {
			delete(c.upPending, policyName)
		}
		return nil
	}, g, last)
	if err != nil {
		c.logger.Error("Failed to register observable gauge callback", "name", targetUpName, "policy", policyName, "error", err)
		return
	}
	c.instruments[key] = g
	c.registrations[policyName] = append(c.registrations[policyName], reg)
}

// registerExportsFailed registers key's count of failed exports on m, the
// policy's meter, and records key once its callback is registered: a key
// not recorded is tried again at the policy's next poll, when it polls. The instrument is
// a counter, so it is recorded with no gauge. It needs gaugeMu.
func (c *MetricsCollector) registerExportsFailed(m metric.Meter, key instrumentKey) {
	policyName := key.policy
	failed, err := m.Int64ObservableCounter(metrics.ExportsFailedName,
		metric.WithDescription("Exports carrying the policy's values that failed after the OTLP exporter's retries, so the polls they carried were lost"))
	if err != nil {
		c.logger.Error("Failed to create observable counter", "name", metrics.ExportsFailedName, "policy", policyName, "error", err)
		return
	}
	reg, err := m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		o.ObserveInt64(failed, metrics.ExportsFailed(policyName))
		return nil
	}, failed)
	if err != nil {
		c.logger.Error("Failed to register observable counter callback", "name", metrics.ExportsFailedName, "policy", policyName, "error", err)
		return
	}
	c.instruments[key] = nil
	c.registrations[policyName] = append(c.registrations[policyName], reg)
}
