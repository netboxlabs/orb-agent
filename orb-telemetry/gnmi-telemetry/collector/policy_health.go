package collector

import (
	"context"
	"fmt"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/metrics"
)

// dropReasonAttr says why an update produced no series, on
// gnmi.updates_dropped_total. It is one of dropReasons and never an error's
// text: a label value is a series, and an error's text is unbounded.
const dropReasonAttr = "reason"

// dropReasons is every reason gnmi.updates_dropped_total carries. A policy's
// counter is written for each of them from 0, so a reason added to the
// collector is added here too, or its count never leaves.
var dropReasons = []string{dropUnmatchedPath, dropUnconvertibleValue, dropSeriesLimit, dropSchemaConflict}

// policyHealthRegs is the process's registrations of the counters a policy's
// scope carries about the backend itself, by the policy's meter, with how
// many collectors hold each. They are the process's and not a collector's,
// because the counts are (metrics.Count): two collectors serving one policy
// name, each with a callback of its own, would observe every count twice, and
// the SDK adds up what one collection observes for a series.
//
// Its lock is held across the meter's RegisterCallback and Unregister, which
// wait for a running collection, so that a policy let go and taken again
// never has two callbacks at once. The counters' callback takes no lock of
// the collector, so that wait ends; a caller holds no loopsMu, as for
// target_up.
var policyHealthRegs = struct {
	sync.Mutex
	byMeter map[metric.Meter]*policyHealthReg
}{byMeter: map[metric.Meter]*policyHealthReg{}}

type policyHealthReg struct {
	reg  metric.Registration
	refs int
}

// holdPolicyHealth takes one hold on the counters of policyName on its meter
// m, registering them when it is the first.
func holdPolicyHealth(m metric.Meter, policyName string) error {
	policyHealthRegs.Lock()
	defer policyHealthRegs.Unlock()
	if r, ok := policyHealthRegs.byMeter[m]; ok {
		r.refs++
		return nil
	}
	reg, err := registerPolicyHealth(m, policyName)
	if err != nil {
		return err
	}
	policyHealthRegs.byMeter[m] = &policyHealthReg{reg: reg, refs: 1}
	return nil
}

// releasePolicyHealth gives one hold on m's counters back, and the callback
// back to the meter with the last.
func releasePolicyHealth(m metric.Meter) error {
	policyHealthRegs.Lock()
	defer policyHealthRegs.Unlock()
	r, ok := policyHealthRegs.byMeter[m]
	if !ok {
		return nil
	}
	if r.refs--; r.refs > 0 {
		return nil
	}
	delete(policyHealthRegs.byMeter, m)
	return r.reg.Unregister()
}

// registerPolicyHealth creates the counters about the backend itself that
// policyName's scope carries, on its meter m, with the callback that writes
// them at every collection, from 0: its targets' reconnects, their mode and
// profile fallbacks, the exports carrying the policy's values that failed,
// and the updates of theirs that produced no series, one series for each of
// dropReasons.
func registerPolicyHealth(m metric.Meter, policyName string) (metric.Registration, error) {
	counters := []struct{ name, description string }{
		{metrics.Reconnects, "Times a target of the policy was dialled again after an attempt of its own ended"},
		{metrics.ModeFallbacks, "Steps the policy's targets took down the delivery-mode ladder"},
		{metrics.ProfileFallbacks, "Attempts of the policy's targets that used the _base profile"},
		{metrics.ExportsFailed, "Exports carrying the policy's values that failed after the OTLP exporter's retries, so the updates they carried were lost"},
		{metrics.UpdatesDropped, "Updates of the policy's targets that produced no series, by reason"},
	}
	insts := make([]metric.Int64ObservableCounter, 0, len(counters))
	observed := make([]metric.Observable, 0, len(counters))
	for _, counter := range counters {
		inst, err := m.Int64ObservableCounter("gnmi."+counter.name, metric.WithDescription(counter.description))
		if err != nil {
			return nil, fmt.Errorf("creating %s: %w", counter.name, err)
		}
		insts = append(insts, inst)
		observed = append(observed, inst)
	}
	// The drops are the last of the counters, and the only one with reasons.
	plain, dropped := insts[:len(insts)-1], insts[len(insts)-1]
	return m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		for i, inst := range plain {
			o.ObserveInt64(inst, metrics.Counted(policyName, counters[i].name))
		}
		for _, reason := range dropReasons {
			o.ObserveInt64(dropped, metrics.Dropped(policyName, reason), metric.WithAttributes(attribute.String(dropReasonAttr, reason)))
		}
		return nil
	}, observed...)
}

// StartPolicy registers the policy's health counters before any targets are admitted.
func (c *Collector) StartPolicy(policyName string) {
	c.ensurePolicyHealth(policyName)
}

// ensurePolicyHealth has the counters about the backend itself that
// policyName's scope carries registered while this collector serves the
// policy (registerPolicyHealth). They are on the policy's meter, so the
// platform files them with the policy's other series, and each is written at
// every collection from 0, so a policy with nothing to report still has its
// series. A collector built before the meter exists holds nothing, so the
// next target that arrives with a meter takes the hold.
//
// The counts are the metrics package's, by policy name, and outlive the
// registration: a policy applied again under its name goes on from where it
// stopped (metrics.Count). They draw nothing from the series budget, which
// bounds what devices and profiles can ask for: a policy has one series per
// counter, and one per reason for the drops.
//
// The hold is apart from target_up's registration (ensureTargetUp): one that
// failed is tried again by the policy's next target, whatever became of the
// other. A collector that is closed takes none, since nothing would give it
// back.
func (c *Collector) ensurePolicyHealth(policyName string) {
	m := metrics.PolicyMeter(policyName)
	if m == nil {
		return
	}
	c.upMu.Lock()
	defer c.upMu.Unlock()
	if _, held := c.healthHeld[policyName]; held || c.healthClosed {
		return
	}
	if err := holdPolicyHealth(m, policyName); err != nil {
		c.logger.Error("failed to register a policy's health counters", "policy", policyName, "error", err)
		return
	}
	c.healthHeld[policyName] = m
}

// releasePolicyHealth gives back the hold this collector has on policyName's
// counters, when it has one. It runs with no lock of the collector held: the
// meter's Unregister waits for a running collection.
func (c *Collector) releasePolicyHealth(policyName string) {
	c.upMu.Lock()
	m, held := c.healthHeld[policyName]
	delete(c.healthHeld, policyName)
	c.upMu.Unlock()
	if !held {
		return
	}
	if err := releasePolicyHealth(m); err != nil {
		c.logger.Warn("failed to unregister a policy's health counters", "policy", policyName, "error", err)
	}
}

// closePolicyHealth gives back every hold this collector has, and has it take
// no more.
func (c *Collector) closePolicyHealth() {
	c.upMu.Lock()
	held := c.healthHeld
	c.healthHeld = map[string]metric.Meter{}
	c.healthClosed = true
	c.upMu.Unlock()
	for policyName, m := range held {
		if err := releasePolicyHealth(m); err != nil {
			c.logger.Warn("failed to unregister a policy's health counters", "policy", policyName, "error", err)
		}
	}
}
