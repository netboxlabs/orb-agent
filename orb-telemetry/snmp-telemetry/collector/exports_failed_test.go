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

// No profile symbol exports under the names of the counters the backend
// writes about a policy, as none does under target_up's.
func TestExportsFailed_NoProfileSymbolExportsUnderTheBackendsCounters(t *testing.T) {
	for name, series := range map[string]string{"exports_failed": metrics.ExportsFailedName, "traps_dropped": metrics.TrapsDroppedName} {
		sym := &profiles.Symbol{Name: name, OID: "1.3.6.1.4.1.9999.154.1"}
		assert.Equal(t, "would export as "+series+", which the collector writes itself", unusableSymbolReason(sym), name)
	}
	assert.Empty(t, unusableSymbolReason(&profiles.Symbol{Name: "exports", OID: "1.3.6.1.4.1.9999.154.2"}), "only the names themselves are taken")
}
