package collector

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/config"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/profiles"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/snmp"
)

// lastSuccessSeries is the gauge's name as a receiver sees it, written out so
// that a change to the constant fails here.
const lastSuccessSeries = "snmp.target_last_success_timestamp_seconds"

// clockAt gives c a clock the test sets, and returns its setter.
func clockAt(c *MetricsCollector, start time.Time) func(time.Time) {
	now := start
	c.now = func() time.Time { return now }
	return func(t time.Time) { now = t }
}

// The time moves on each poll that collects, and a poll that fails writes it
// again as it was: the target's series says since when it has been failing,
// beside the target_up that says why.
func TestTargetLastSuccess_MovesOnEachPollThatCollectsAndHoldsWhileTheTargetFails(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())
	start := time.Unix(1_700_000_000, 0)
	set := clockAt(c, start)
	own := map[string]string{"device_ip": "10.0.0.150", "device_port": "161"}

	for poll, step := range []struct {
		answers bool
		want    time.Time
	}{
		{true, start},
		{true, start.Add(time.Minute)},
		{false, start.Add(time.Minute)},
		{false, start.Add(time.Minute)},
		{true, start.Add(4 * time.Minute)},
	} {
		set(start.Add(time.Duration(poll) * time.Minute))
		if step.answers {
			pollValue(t, c, "p", upTarget(), 5)
		} else {
			_ = pollFailing(t, c, "p", upTarget(), errNoReply)
		}
		rm := exportedAll(t, reader)
		assert.Equal(t, []exportedPoint{{value: step.want.Unix(), attrs: own}}, rm[lastSuccessSeries]["p"], "poll %d", poll)
		require.Len(t, rm[upSeries]["p"], 1, "poll %d: beside its target_up", poll)
		assert.Equal(t, step.answers, rm[upSeries]["p"][0].value == 1, "poll %d", poll)
		assert.Empty(t, exportedValues(t, reader), "poll %d: exported once, as the poll's other values", poll)
	}
}

// A target that has not collected has no last success: neither one that does
// not answer, nor one that answers and that no profile matches.
func TestTargetLastSuccess_IsNotWrittenForATargetThatHasNotCollected(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())

	_ = pollFailing(t, c, "p", upTarget(), errNoReply)
	rm := exportedAll(t, reader)
	require.Len(t, rm[upSeries]["p"], 1)
	assert.Empty(t, rm[lastSuccessSeries])

	c.clientFactory = walkerFactory(&recordingWalker{responses: map[string]map[string]snmp.PDU{
		sysObjectIDOID: {sysObjectIDOID: oIDPDU("1.3.6.1.4.1.424242")},
	}})
	require.NoError(t, c.CollectTarget(context.Background(), upTarget(), mustAuth(), "p", DialOptions{}))
	rm = exportedAll(t, reader)
	require.Len(t, rm[upSeries]["p"], 1)
	assert.Equal(t, "no_profile", rm[upSeries]["p"][0].attrs["reason"])
	assert.Empty(t, rm[lastSuccessSeries], "nothing was collected from it")
}

// The series is named as target_up is, by the target's attributes and its
// identity, and never by the reason: a target is one series whether its polls
// collect or fail.
func TestTargetLastSuccess_CarriesTheTargetsAttributesAndIdentityAndNoReason(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())
	at := time.Unix(1_700_000_000, 0)
	clockAt(c, at)
	target := config.Target{Host: "10.0.0.151", Port: 1161, ID: "42", Attributes: config.Attributes{"site": "dc-west"}}
	want := []exportedPoint{{value: at.Unix(), attrs: map[string]string{
		"site": "dc-west", "device_ip": "10.0.0.151", "device_port": "1161", "netbox_id": "42",
	}}}

	pollValue(t, c, "p", target, 5)
	assert.Equal(t, want, exportedAll(t, reader)[lastSuccessSeries]["p"])

	_ = pollFailing(t, c, "p", target, errNoReply)
	rm := exportedAll(t, reader)
	assert.Equal(t, "timeout", rm[upSeries]["p"][0].attrs["reason"])
	assert.Equal(t, want, rm[lastSuccessSeries]["p"], "the same series, with no reason")
}

// Each policy keeps its own, and a policy that is forgotten takes its with
// it: applied again, it has none until a poll collects.
func TestTargetLastSuccess_IsPerPolicyAndForgottenWithIt(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())
	at := time.Unix(1_700_000_000, 0)
	set := clockAt(c, at)

	pollValue(t, c, "p", upTarget(), 5)
	set(at.Add(time.Minute))
	pollValue(t, c, "q", upTarget(), 5)
	rm := exportedAll(t, reader)
	assert.Equal(t, at.Unix(), rm[lastSuccessSeries]["p"][0].value)
	assert.Equal(t, at.Add(time.Minute).Unix(), rm[lastSuccessSeries]["q"][0].value)

	c.ForgetPolicy("p")
	_ = pollFailing(t, c, "p", upTarget(), errNoReply)
	_ = pollFailing(t, c, "q", upTarget(), errNoReply)
	rm = exportedAll(t, reader)
	assert.Empty(t, rm[lastSuccessSeries]["p"], "forgotten with the policy")
	require.Len(t, rm[upSeries]["p"], 1)
	assert.Equal(t, at.Add(time.Minute).Unix(), rm[lastSuccessSeries]["q"][0].value, "the other policy's is its own")

	c.Close()
	c.upMu.Lock()
	assert.Empty(t, c.upLast)
	c.upMu.Unlock()
}

// No profile symbol exports under the gauge's name, as none does under
// target_up's.
func TestTargetLastSuccess_NoProfileSymbolExportsUnderItsName(t *testing.T) {
	sym := &profiles.Symbol{Name: "target_last_success_timestamp_seconds", OID: "1.3.6.1.4.1.9999.153.1"}
	assert.Equal(t, "would export as "+lastSuccessSeries+", which the collector writes itself", unusableSymbolReason(sym))
	assert.Empty(t, unusableSymbolReason(&profiles.Symbol{Name: "target_last_success", OID: "1.3.6.1.4.1.9999.153.2"}), "only the name itself is taken")
}
