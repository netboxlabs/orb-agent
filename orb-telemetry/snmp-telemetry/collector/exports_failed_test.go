package collector

import (
	"testing"

	"github.com/stretchr/testify/assert"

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

// No profile symbol exports under the names of the counters the backend
// writes about a policy, as none does under target_up's.
func TestExportsFailed_NoProfileSymbolExportsUnderTheBackendsCounters(t *testing.T) {
	for name, series := range map[string]string{"exports_failed": metrics.ExportsFailedName, "traps_dropped": metrics.TrapsDroppedName} {
		sym := &profiles.Symbol{Name: name, OID: "1.3.6.1.4.1.9999.154.1"}
		assert.Equal(t, "would export as "+series+", which the collector writes itself", unusableSymbolReason(sym), name)
	}
	assert.Empty(t, unusableSymbolReason(&profiles.Symbol{Name: "exports", OID: "1.3.6.1.4.1.9999.154.2"}), "only the names themselves are taken")
}
