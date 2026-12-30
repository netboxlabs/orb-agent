package collector

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/metrics"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/profiles"
)

// A policy's count of failed exports is written under the policy's own scope
// once the policy has polled, whether or not the poll collected, and at every
// collection after that, at 0 while no export of its values has failed: a
// policy that lost nothing has the series all the same. It stops with the
// policy, and another policy's goes on.
func TestExportsFailed_IsWrittenForAPolicyFromItsFirstPollAtZero(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())
	assert.Empty(t, exportedAll(t, reader)[metrics.ExportsFailedName], "no policy has polled yet")

	pollValue(t, c, "p", upTarget(), 5)
	_ = pollFailing(t, c, "q", upTarget(), errNoReply)
	zero := []exportedPoint{{value: 0, attrs: map[string]string{}}}
	for collection := range 3 {
		got := exportedAll(t, reader)[metrics.ExportsFailedName]
		assert.Equal(t, zero, got["p"], "collection %d: a policy that collected", collection+1)
		assert.Equal(t, zero, got["q"], "collection %d: a policy whose poll failed", collection+1)
	}

	c.ForgetPolicy("p")
	got := exportedAll(t, reader)[metrics.ExportsFailedName]
	assert.Empty(t, got["p"], "a policy that stopped exports nothing")
	assert.Equal(t, zero, got["q"], "the other goes on")

	c.Close()
	assert.Empty(t, exportedAll(t, reader)[metrics.ExportsFailedName])
}

// refusingMeter is a policy's meter that refuses to create the counter of
// failed exports while refusals is positive.
type refusingMeter struct {
	metric.Meter
	refusals *int
}

func (m refusingMeter) Int64ObservableCounter(name string, opts ...metric.Int64ObservableCounterOption) (metric.Int64ObservableCounter, error) {
	if name == metrics.ExportsFailedName && *m.refusals > 0 {
		*m.refusals--
		return nil, errors.New("the meter refused the counter")
	}
	return m.Meter.Int64ObservableCounter(name, opts...)
}

// refusingProvider hands out refusingMeters over the provider it wraps.
type refusingProvider struct {
	metric.MeterProvider
	refusals *int
}

func (p refusingProvider) Meter(name string, opts ...metric.MeterOption) metric.Meter {
	return refusingMeter{Meter: p.MeterProvider.Meter(name, opts...), refusals: p.refusals}
}

// A count of failed exports that could not be registered is tried again at
// the policy's next poll, and does not keep the policy's target_up from
// being written meanwhile.
func TestExportsFailed_ARegistrationThatFailedIsTriedAgainAtTheNextPoll(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	refusals := 1
	metrics.SetMeterProviderForTest(refusingProvider{MeterProvider: provider, refusals: &refusals})
	t.Cleanup(func() {
		metrics.ResetMeter()
		_ = provider.Shutdown(context.Background())
	})
	c := newCollector(nil, onceProfile())

	pollValue(t, c, "p", upTarget(), 5)
	got := exportedAll(t, reader)
	assert.Len(t, got[upSeries]["p"], 1, "target_up is written though the counter was refused")
	assert.Empty(t, got[metrics.ExportsFailedName], "the counter could not be registered")

	pollValue(t, c, "p", upTarget(), 5)
	got = exportedAll(t, reader)
	assert.Len(t, got[upSeries]["p"], 1, "one target_up point, from one callback")
	assert.Equal(t, []exportedPoint{{value: 0, attrs: map[string]string{}}}, got[metrics.ExportsFailedName]["p"], "registered at the next poll")

	pollValue(t, c, "p", upTarget(), 5)
	assert.Len(t, exportedAll(t, reader)[metrics.ExportsFailedName]["p"], 1, "and once only")
	c.ForgetPolicy("p")
	assert.Empty(t, exportedAll(t, reader))
}

// A policy that only receives traps is never polled, so its count of failed
// exports is registered as the policy starts: it is written from then on, at
// 0 while none of its exports failed, with no poll and no target_up. It is
// registered once, however often the policy is registered and whether or not
// it polls later, and stops with the policy. A collector that is closed
// registers nothing.
func TestRegisterPolicy_WritesTheCountOfFailedExportsForAPolicyThatNeverPolls(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())
	zero := []exportedPoint{{value: 0, attrs: map[string]string{}}}

	c.RegisterPolicy("traps")
	for collection := range 3 {
		got := exportedAll(t, reader)
		assert.Equal(t, zero, got[metrics.ExportsFailedName]["traps"], "collection %d", collection+1)
		assert.Empty(t, got[upSeries], "nothing was polled")
	}

	c.RegisterPolicy("traps")
	assert.Len(t, c.registrations["traps"], 1, "registered again, it adds no second callback")
	pollValue(t, c, "traps", upTarget(), 5)
	pollValue(t, c, "polled", upTarget(), 5)
	assert.Len(t, c.registrations["traps"], len(c.registrations["polled"]),
		"a poll adds what it adds for a policy that was never registered, and no second callback for the count")
	got := exportedAll(t, reader)
	assert.Equal(t, zero, got[metrics.ExportsFailedName]["traps"])
	assert.Len(t, got[upSeries]["traps"], 1)

	c.RegisterPolicy("other")
	c.ForgetPolicy("traps")
	c.ForgetPolicy("polled")
	got = exportedAll(t, reader)
	assert.Empty(t, got[metrics.ExportsFailedName]["traps"], "a policy that stopped exports nothing")
	assert.Equal(t, zero, got[metrics.ExportsFailedName]["other"], "the other goes on")

	c.Close()
	c.RegisterPolicy("late")
	assert.Empty(t, exportedAll(t, reader), "a closed collector registers nothing")
}

// A count that could not be registered as the policy started is registered
// by the policy's first poll.
func TestRegisterPolicy_ARegistrationThatFailedIsTriedAgainByThePolicysPoll(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	refusals := 1
	metrics.SetMeterProviderForTest(refusingProvider{MeterProvider: provider, refusals: &refusals})
	t.Cleanup(func() {
		metrics.ResetMeter()
		_ = provider.Shutdown(context.Background())
	})
	c := newCollector(nil, onceProfile())

	c.RegisterPolicy("p")
	assert.Empty(t, exportedAll(t, reader), "the counter could not be registered")

	pollValue(t, c, "p", upTarget(), 5)
	assert.Equal(t, []exportedPoint{{value: 0, attrs: map[string]string{}}}, exportedAll(t, reader)[metrics.ExportsFailedName]["p"])
}

// No profile symbol exports under the names of the counters the backend
// writes about a policy, as none does under target_up's.
func TestExportsFailed_NoProfileSymbolExportsUnderTheBackendsCounters(t *testing.T) {
	for name, series := range map[string]string{"exports_failed": metrics.ExportsFailedName, "traps_dropped": metrics.TrapsDroppedName} {
		sym := &profiles.Symbol{Name: name, OID: "1.3.6.1.4.1.9999.154.1"}
		assert.Equal(t, "would export as "+series+", which the collector writes itself", unusableSymbolReason(sym), name)
	}
	assert.Empty(t, unusableSymbolReason(&profiles.Symbol{Name: "exports", OID: "1.3.6.1.4.1.9999.154.2"}), "only the names themselves are taken")
}
