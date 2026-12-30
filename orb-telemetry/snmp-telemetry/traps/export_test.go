package traps

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/metrics"
)

var testLogger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

// exportedCounters runs one collection and indexes every counter datapoint
// as "<policy>|<metric>|k=v|...", policy being the scope's
// attribute or "" for the process scope. Trap counts join to poll metrics by
// scope, so the scope is part of what a test asserts.
func exportedCounters(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	got := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		policy := ""
		if v, ok := sm.Scope.Attributes.Value(attribute.Key(metrics.PolicyNameAttribute)); ok {
			policy = v.AsString()
		}
		for _, m := range sm.Metrics {
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok, "%s must be a sum", m.Name)
			assert.True(t, sum.IsMonotonic, "%s must be monotonic", m.Name)
			for _, dp := range sum.DataPoints {
				key := policy + "|" + m.Name
				for _, kv := range dp.Attributes.ToSlice() {
					key += "|" + string(kv.Key) + "=" + kv.Value.String()
				}
				got[key] = dp.Value
			}
		}
	}
	return got
}

// withProvider installs a provider the test collects from and returns its
// reader.
func withProvider(t *testing.T, opts ...sdkmetric.Option) *sdkmetric.ManualReader {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(append(opts, sdkmetric.WithReader(reader))...)
	metrics.SetMeterProviderForTest(provider)
	t.Cleanup(func() {
		metrics.ResetMeter()
		_ = provider.Shutdown(context.Background())
	})
	return reader
}

// F6: a synchronous counter cannot be forgotten. The tally is a map the
// package owns, so a withdrawn policy's series disappears, which is the
// contract every other metric in this backend honours.
func TestTally_WithdrawDropsAPolicysSeries(t *testing.T) {
	ta := NewTally(testLogger)
	ta.Received("10.0.0.5", "core", "linkDown", V2c)
	ta.Received("10.0.0.5", "edge", "linkDown", V2c)
	ta.Received("10.0.0.5", "core", "linkDown", V2c)

	assert.Equal(t, int64(2), ta.receivedCount("10.0.0.5", "core", "linkDown", V2c))
	ta.Withdraw("core")
	assert.Equal(t, int64(0), ta.receivedCount("10.0.0.5", "core", "linkDown", V2c))
	assert.Equal(t, int64(1), ta.receivedCount("10.0.0.5", "edge", "linkDown", V2c), "edge is untouched")
}

func TestTally_CountsDropsAndDatagrams(t *testing.T) {
	ta := NewTally(testLogger)
	ta.Datagram()
	ta.Datagram()
	ta.Dropped(DropUnknownSource)
	assert.Equal(t, int64(2), ta.datagramCount())
	assert.Equal(t, int64(1), ta.droppedCount(DropUnknownSource))
	assert.Equal(t, int64(0), ta.droppedCount(DropMalformed))
}

// F8: with no OTLP endpoint there is no meter. Registering must be a no-op,
// not a nil dereference in the receive goroutine.
func TestTally_RegisterWithoutAMeterIsSafe(t *testing.T) {
	metrics.ResetMeter()
	ta := NewTally(testLogger)
	assert.NotPanics(t, func() { ta.Register(); ta.Received("10.0.0.5", "p", "linkDown", V2c); ta.Close() })
}

// The observable counters report what the map holds. A policy's trap series
// export under that policy's scope with the device attributes the polled
// series use and no policy attribute of their own; the process-level drop
// and datagram counts stay on the plain scope.
func TestTally_ExportsThroughObservableCounters(t *testing.T) {
	reader := withProvider(t)

	ta := NewTally(testLogger)
	ta.Register()
	t.Cleanup(ta.Close)
	ta.Activate("core")
	ta.Datagram()
	ta.Received("10.0.0.5", "core", "linkDown", V2c)
	ta.Received("10.0.0.5", "core", "linkDown", V2c)
	ta.Dropped(DropUnknownSource)

	got := exportedCounters(t, reader)
	assert.Equal(t, int64(2), got["core|snmp.traps_received|device_ip=10.0.0.5|trap_name=linkDown|version=2c"])
	assert.Equal(t, int64(1), got["|snmp.traps_dropped|reason=unknown_source"])
	assert.Equal(t, int64(1), got["|snmp.traps_datagrams"])
	for key := range got {
		assert.NotContains(t, key, "|policy=", "the policy is the scope's, not the datapoint's: %s", key)
	}
}

// A policy's dropped series is written under its own scope for every reason
// a datagram from its devices can be dropped for, from 0, so a policy that
// dropped none has the series and the first drop shows as an increase. Each
// policy's count is its own, a datagram no policy names is none of theirs,
// and a policy withdrawn and activated again goes on from its total.
func TestTally_WritesEachPolicysDropsUnderItsScopeFromZero(t *testing.T) {
	reader := withProvider(t)
	ta := NewTally(testLogger)
	ta.Register()
	t.Cleanup(ta.Close)
	ta.Activate("core")
	ta.Activate("edge")

	got := exportedCounters(t, reader)
	for _, policy := range []string{"core", "edge"} {
		for _, r := range policyDropReasons {
			n, written := got[policy+"|snmp.traps_dropped|reason="+string(r)]
			assert.True(t, written, "%s: %s is written before any drop", policy, r)
			assert.Equal(t, int64(0), n, "%s: %s", policy, r)
		}
		_, written := got[policy+"|snmp.traps_dropped|reason="+string(DropUnknownSource)]
		assert.False(t, written, "%s: a source no policy names is no policy's drop", policy)
	}

	ta.Account(func(a *Account) {
		a.Datagram()
		a.Dropped(DropMalformed)
		a.DroppedFor(DropMalformed, "core", "edge")
	})
	ta.Account(func(a *Account) {
		a.Datagram()
		a.Dropped(DropSeriesLimit)
		a.DroppedFor(DropSeriesLimit, "core")
	})
	ta.Account(func(a *Account) { a.Datagram(); a.Dropped(DropUnknownSource) })
	got = exportedCounters(t, reader)
	assert.Equal(t, int64(1), got["core|snmp.traps_dropped|reason=malformed"])
	assert.Equal(t, int64(1), got["edge|snmp.traps_dropped|reason=malformed"], "a datagram two policies name counts for each")
	assert.Equal(t, int64(1), got["core|snmp.traps_dropped|reason=series_limit"])
	assert.Equal(t, int64(0), got["edge|snmp.traps_dropped|reason=series_limit"])
	assert.Equal(t, int64(1), got["|snmp.traps_dropped|reason=malformed"], "and once for the process, as one datagram")

	ta.Withdraw("core")
	got = exportedCounters(t, reader)
	_, written := got["core|snmp.traps_dropped|reason=malformed"]
	assert.False(t, written, "a withdrawn policy's scope exports nothing")
	ta.Activate("core")
	ta.Account(func(a *Account) { a.DroppedFor(DropMalformed, "core") })
	assert.Equal(t, int64(2), exportedCounters(t, reader)["core|snmp.traps_dropped|reason=malformed"], "a returning policy goes on from its total")
}

// A datagram from a source no policy names can be counted under no policy's
// scope, so it is counted for the agent: in the process's scope, which names
// no policy, under the name the agent's own series have, from 0. A drop of a
// policy's device is not among them.
func TestTally_CountsADatagramNoPolicyNamesForTheAgent(t *testing.T) {
	reader := withProvider(t)
	ta := NewTally(testLogger)
	ta.Register()
	t.Cleanup(ta.Close)
	const series = "|orb_agent_snmp_traps_dropped_total|reason=unknown_source"

	got := exportedCounters(t, reader)
	n, written := got[series]
	assert.True(t, written, "written before any such datagram")
	assert.Equal(t, int64(0), n)

	ta.Account(func(a *Account) { a.Datagram(); a.Dropped(DropUnknownSource) })
	ta.Account(func(a *Account) { a.Datagram(); a.Dropped(DropMalformed); a.DroppedFor(DropMalformed, "core") })
	got = exportedCounters(t, reader)
	assert.Equal(t, int64(1), got[series])
	for key := range got {
		if strings.Contains(key, "orb_agent_") {
			assert.Equal(t, series, key, "the agent's series has the one reason")
		}
	}
}

// The map is bounded from the network side. Real series stop at seriesLimit,
// below the SDK's cardinality limit by a reserve; past it, a series that does
// not exist yet is counted under its policy's overflow series, an existing
// series still counts, and a withdrawal frees room.
func TestTally_FoldsNewSeriesPastTheCap(t *testing.T) {
	tally := NewTally(testLogger)
	for i := range seriesLimit {
		tally.Received(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "core", "linkDown", V2c)
	}
	require.Equal(t, seriesLimit, tally.seriesCount())

	tally.Received("192.0.2.1", "core", "linkUp", V2c)
	assert.Equal(t, int64(0), tally.receivedCount("192.0.2.1", "core", "linkUp", V2c), "a new series past the cap is not inserted")
	assert.Equal(t, int64(1), tally.receivedCount(OtherName, "core", OtherName, V2c), "it is counted under the policy's overflow series")

	tally.Received("10.0.0.1", "core", "linkDown", V2c)
	assert.Equal(t, int64(2), tally.receivedCount("10.0.0.1", "core", "linkDown", V2c), "an existing series still counts")

	tally.Received("192.0.2.2", "edge", "linkUp", V3)
	assert.Equal(t, int64(1), tally.receivedCount(OtherName, "edge", OtherName, V3), "the overflow series is per policy and version")

	tally.Withdraw("core")
	tally.Activate("core")
	tally.Received("192.0.2.1", "core", "linkUp", V2c)
	assert.Equal(t, int64(1), tally.receivedCount("192.0.2.1", "core", "linkUp", V2c), "withdrawal frees room")
}

// The overflow series live in the reserve, and the reserve is bounded too:
// once it is used up, a policy whose overflow series does not exist yet has
// its trap counted as a drop under series_limit rather than under a series
// no policy owns. So the map never holds more than the SDK's limit, the SDK
// never folds a series the tally chose to keep, and every series carries the
// policy that can withdraw it.
func TestTally_NeverExceedsTheCardinalityLimit(t *testing.T) {
	tally := NewTally(testLogger)
	for i := range seriesLimit {
		tally.Received(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "core", "linkDown", V2c)
	}
	perPolicyRoom := maxSeries - seriesLimit
	extra := 10
	for i := range perPolicyRoom + extra {
		tally.Received("198.51.100.1", fmt.Sprintf("p%d", i), "linkUp", V2c)
	}
	assert.Equal(t, maxSeries, tally.seriesCount())
	assert.Equal(t, int64(1), tally.receivedCount(OtherName, "p0", OtherName, V2c), "the first overflowing policy got its own series")
	assert.Equal(t, int64(0), tally.receivedCount(OtherName, fmt.Sprintf("p%d", perPolicyRoom), OtherName, V2c), "the first past the reserve did not")
	assert.Equal(t, int64(0), tally.droppedCount(DropSeriesLimit), "the tally reports a refused count, the receiver decides whether the datagram is a drop")
	assert.False(t, tally.Received("198.51.100.1", "p-late", "linkUp", V2c), "refused: no room for the policy's overflow series")
	assert.True(t, tally.Received("198.51.100.1", "p0", "linkUp", V2c), "counted: this policy's overflow series exists")
	assert.Equal(t, int64(0), tally.receivedCount(OtherName, OtherName, OtherName, V2c), "no series without a policy")

	tally.Withdraw("p0")
	assert.Equal(t, int64(0), tally.receivedCount(OtherName, "p0", OtherName, V2c), "an overflow series is withdrawn with its policy")
}

// The counters are monotonic and the SDK reports a series from the provider's
// start time, so a withdrawn series that reappears under the same attributes
// must not start again at one. A withdrawn series stops being exported, keeps
// its total, and resumes from it.
func TestTally_ResumesATotalWhenAWithdrawnSeriesReappears(t *testing.T) {
	ta := NewTally(testLogger)
	for range 3 {
		ta.Received("10.0.0.5", "core", "linkDown", V2c)
	}
	ta.Withdraw("core")
	assert.Equal(t, int64(0), ta.receivedCount("10.0.0.5", "core", "linkDown", V2c), "not exported while withdrawn")
	ta.Activate("core")
	ta.Received("10.0.0.5", "core", "linkDown", V2c)
	assert.Equal(t, int64(4), ta.receivedCount("10.0.0.5", "core", "linkDown", V2c), "the counter never goes backwards")
}

// A datagram that was past its registry lookup when its policy was withdrawn
// still reaches the tally. It must not bring the series back: a count for a
// withdrawn policy stays dormant, total kept, until the policy is acquired
// again.
func TestTally_CountsForAWithdrawnPolicyStayDormantUntilActivated(t *testing.T) {
	ta := NewTally(testLogger)
	ta.Received("10.0.0.5", "core", "linkDown", V2c)
	ta.Withdraw("core")
	ta.Received("10.0.0.5", "core", "linkDown", V2c)
	assert.Equal(t, int64(0), ta.receivedCount("10.0.0.5", "core", "linkDown", V2c), "an in-flight count does not revive the series")
	ta.Received("10.0.0.6", "core", "linkUp", V2c)
	assert.Equal(t, int64(0), ta.receivedCount("10.0.0.6", "core", "linkUp", V2c), "nor create a live one")
	ta.Activate("core")
	ta.Received("10.0.0.5", "core", "linkDown", V2c)
	assert.Equal(t, int64(3), ta.receivedCount("10.0.0.5", "core", "linkDown", V2c), "every count was kept")
}

// A retained total is worth less than a live series: at the cap, a dormant
// entry is evicted to make room for a new live one rather than the new one
// being folded.
func TestTally_EvictsDormantSeriesBeforeFolding(t *testing.T) {
	ta := NewTally(testLogger)
	for i := range seriesLimit {
		ta.Received(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "core", "linkDown", V2c)
	}
	ta.Withdraw("core")
	ta.Received("192.0.2.1", "edge", "linkUp", V2c)
	assert.Equal(t, int64(1), ta.receivedCount("192.0.2.1", "edge", "linkUp", V2c), "inserted, not folded")
	assert.Equal(t, int64(0), ta.receivedCount(OtherName, "edge", OtherName, V2c))
	assert.Equal(t, seriesLimit, ta.seriesCount(), "one dormant entry made way")
}

// What the export sees: a withdrawn series is absent from the next
// collection, and when it reappears the exported value is the resumed total,
// never a smaller number than the SDK already reported for that series.
func TestTally_DormantSeriesAreNotExportedAndResumeOnReturn(t *testing.T) {
	reader := withProvider(t)

	ta := NewTally(testLogger)
	ta.Register()
	t.Cleanup(ta.Close)
	ta.Activate("core")
	const key = "core|snmp.traps_received|device_ip=10.0.0.5|trap_name=linkDown|version=2c"
	export := func() (int64, bool) {
		v, ok := exportedCounters(t, reader)[key]
		return v, ok
	}

	for range 3 {
		ta.Received("10.0.0.5", "core", "linkDown", V2c)
	}
	v, ok := export()
	require.True(t, ok)
	assert.Equal(t, int64(3), v)

	ta.Withdraw("core")
	_, ok = export()
	assert.False(t, ok, "a withdrawn series is not exported")

	ta.Activate("core")
	ta.Received("10.0.0.5", "core", "linkDown", V2c)
	v, ok = export()
	require.True(t, ok)
	assert.Equal(t, int64(4), v, "the series resumes from its total")
}

// Dormant series are tracked in a set of their own, so the overflow path
// with nothing dormant costs a length check and an eviction costs one pop,
// never a scan of the map. The set follows every transition: withdrawal
// fills it, a revived series leaves it, an eviction takes from it, and a
// count for a still-withdrawn policy leaves it in place.
func TestTally_TracksDormantSeriesInASet(t *testing.T) {
	ta := NewTally(testLogger)
	for i := range seriesLimit {
		ta.Received(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "core", "linkDown", V2c)
	}
	assert.Equal(t, 0, ta.dormantCount())
	ta.Withdraw("core")
	assert.Equal(t, seriesLimit, ta.dormantCount(), "withdrawal makes every series dormant")

	ta.Received("10.0.0.1", "core", "linkDown", V2c)
	assert.Equal(t, seriesLimit, ta.dormantCount(), "a count for a still-withdrawn policy stays dormant")
	ta.Activate("core")
	ta.Received("10.0.0.1", "core", "linkDown", V2c)
	assert.Equal(t, seriesLimit-1, ta.dormantCount(), "a revived series leaves the set")

	ta.Received("192.0.2.1", "edge", "linkUp", V2c)
	assert.Equal(t, seriesLimit-2, ta.dormantCount(), "an eviction takes one from the set")
	assert.Equal(t, seriesLimit, ta.seriesCount())
	assert.Equal(t, int64(1), ta.receivedCount("192.0.2.1", "edge", "linkUp", V2c))
}

// An evicted dormant series keeps its total in a baseline tier, so a series
// that comes back after eviction resumes rather than restarts, and the
// monotonic counter never reads lower than it did.
func TestTally_EvictedSeriesResumeFromTheirBaseline(t *testing.T) {
	ta := NewTally(testLogger)
	for i := range seriesLimit {
		ta.Received(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "core", "linkDown", V2c)
	}
	ta.Received("10.0.0.1", "core", "linkDown", V2c)
	require.Equal(t, int64(2), ta.receivedCount("10.0.0.1", "core", "linkDown", V2c))
	ta.Withdraw("core")
	for i := range seriesLimit {
		ta.Received(fmt.Sprintf("192.%d.%d.%d", i>>16&255, i>>8&255, i&255), "edge", "linkUp", V2c)
	}
	require.Equal(t, seriesLimit, ta.seriesCount(), "every dormant core series was evicted for a live edge one")
	assert.Equal(t, seriesLimit, ta.baselineCount(), "and each left its total behind")

	ta.Withdraw("edge")
	ta.Activate("core")
	ta.Received("10.0.0.1", "core", "linkDown", V2c)
	assert.Equal(t, int64(3), ta.receivedCount("10.0.0.1", "core", "linkDown", V2c), "resumed from the evicted total")
	assert.Equal(t, seriesLimit, ta.baselineCount(), "core's baseline was consumed and the edge series evicted for it left one")
	ta.Received("10.0.0.1", "core", "linkDown", V2c)
	assert.Equal(t, int64(4), ta.receivedCount("10.0.0.1", "core", "linkDown", V2c))
}

// The baseline tier is bounded at the series limit, evicting its oldest
// entry, so the tally's memory is bounded at twice the cap whatever a sender
// or an operator's policy churn does.
func TestTally_BaselinesAreBounded(t *testing.T) {
	ta := NewTally(testLogger)
	fill := func(prefix, policy string) {
		for i := range seriesLimit {
			ta.Received(fmt.Sprintf("%s.%d.%d.%d", prefix, i>>16&255, i>>8&255, i&255), policy, "linkDown", V2c)
		}
		ta.Withdraw(policy)
	}
	fill("10", "a")
	fill("172", "b")
	fill("192", "c")
	assert.Equal(t, maxBaselines, ta.baselineCount())
	assert.LessOrEqual(t, ta.seriesCount()+ta.baselineCount(), 2*maxSeries)
}

// Each policy's traps_received counter is its own instrument on its own
// meter now, so a single policy's series no longer approach the SDK's
// cardinality limit the way they did when every policy shared one
// instrument: "core" here sits at seriesLimit, and every other policy holds
// exactly one. A single policy's own instrument tops out at seriesLimit live
// entries plus its own overflow series, which stays below the SDK's
// CardinalityLimit. What the test still proves is that no live series is
// folded across any of these per-policy instruments: a provider configured
// exactly as this process configures its own exports every one of them,
// "core"'s seriesLimit and every overflowing policy's one, with its
// attributes intact, so a policy pushed to the tally's own cap never loses
// a series to the SDK's fold.
func TestTally_LiveSeriesNeverReachTheSDKFold(t *testing.T) {
	reader := withProvider(t, sdkmetric.WithCardinalityLimit(metrics.CardinalityLimit))

	ta := NewTally(testLogger)
	ta.Register()
	t.Cleanup(ta.Close)
	ta.Activate("core")
	for i := range seriesLimit {
		ta.Received(fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), "core", "linkDown", V2c)
	}
	for i := range maxSeries - seriesLimit {
		ta.Activate(fmt.Sprintf("p%d", i))
		ta.Received("198.51.100.1", fmt.Sprintf("p%d", i), "linkUp", V2c)
	}
	require.Equal(t, maxSeries, ta.seriesCount())

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	points := 0
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != receivedName {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				points++
				for _, kv := range dp.Attributes.ToSlice() {
					assert.NotEqual(t, "otel.metric.overflow", string(kv.Key), "no live series was folded")
				}
			}
		}
	}
	assert.Equal(t, maxSeries, points, "every live series exported with its attributes")
}

// A datagram and its outcome land under one tally lock, so an export taken
// while a datagram is being accounted sees both or neither.
func TestTally_AccountLandsADatagramAndItsOutcomeTogether(t *testing.T) {
	ta := NewTally(testLogger)
	entered := make(chan struct{})
	release := make(chan struct{})
	go ta.Account(func(a *Account) {
		a.Datagram()
		close(entered)
		<-release
		a.Dropped(DropMalformed)
	})
	<-entered
	seen := make(chan [2]int64, 1)
	go func() { seen <- [2]int64{ta.datagramCount(), ta.droppedCount(DropMalformed)} }()
	select {
	case got := <-seen:
		t.Fatalf("an export read the tally mid-transaction: %v", got)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	assert.Equal(t, [2]int64{1, 1}, <-seen, "both landed before anything could read")
}

// The withdrawn set is bounded by retained state, not by history. A policy
// that received nothing leaves no marker when withdrawn, and a policy whose
// series were all evicted and whose baselines were all dropped loses its
// marker too, so a long-running agent creating and deleting uniquely named
// trap policies does not accumulate markers.
func TestTally_WithdrawnSetIsBoundedByRetainedState(t *testing.T) {
	ta := NewTally(testLogger)
	for i := range 1000 {
		ta.Withdraw(fmt.Sprintf("never-received-%d", i))
	}
	assert.Equal(t, 0, ta.withdrawnCount(), "a policy that received nothing leaves no marker")

	ta.Received("10.0.0.1", "had-one", "linkDown", V2c)
	ta.Withdraw("had-one")
	assert.Equal(t, 1, ta.withdrawnCount(), "a policy with a retained series keeps its marker")
	ta.Activate("had-one")
	assert.Equal(t, 0, ta.withdrawnCount(), "acquiring it again clears the marker")
	ta.Withdraw("had-one")

	// Every one of these received one trap and was withdrawn under a unique
	// name, far more than the retained tiers can hold. The withdrawn set is
	// bounded by that retained state, not by how many were ever deleted.
	const churn = 5 * maxSeries
	for i := range churn {
		name := fmt.Sprintf("churn-%d", i)
		ta.Received(fmt.Sprintf("198.%d.%d.%d", i>>16&255, i>>8&255, i&255), name, "linkUp", V2c)
		ta.Withdraw(name)
	}
	assert.GreaterOrEqual(t, ta.withdrawnCount(), 1, "policies with retained series keep their markers")
	assert.LessOrEqual(t, ta.withdrawnCount(), maxSeries+maxBaselines, "markers are bounded by retained state")
	assert.Less(t, ta.withdrawnCount(), churn/2, "and far below the number of policies deleted")
}

// Activate attaches the policy's counter to its own scope and Withdraw
// detaches it, so a deleted policy's scope exports nothing while its totals
// are kept for a return.
func TestTally_ActivateAttachesAPolicyScopeAndWithdrawDetachesIt(t *testing.T) {
	reader := withProvider(t)
	ta := NewTally(testLogger)
	ta.Register()
	t.Cleanup(ta.Close)

	ta.Activate("core")
	ta.Activate("edge")
	ta.Received("10.0.0.5", "core", "linkDown", V2c)
	ta.Received("10.0.0.6", "edge", "linkUp", V2c)

	got := exportedCounters(t, reader)
	assert.Equal(t, int64(1), got["core|snmp.traps_received|device_ip=10.0.0.5|trap_name=linkDown|version=2c"])
	assert.Equal(t, int64(1), got["edge|snmp.traps_received|device_ip=10.0.0.6|trap_name=linkUp|version=2c"])

	ta.Withdraw("core")
	got = exportedCounters(t, reader)
	_, coreExported := got["core|snmp.traps_received|device_ip=10.0.0.5|trap_name=linkDown|version=2c"]
	assert.False(t, coreExported, "a withdrawn policy's scope exports nothing")
	assert.Equal(t, int64(1), got["edge|snmp.traps_received|device_ip=10.0.0.6|trap_name=linkUp|version=2c"], "another policy is untouched")

	ta.Activate("core")
	ta.Received("10.0.0.5", "core", "linkDown", V2c)
	got = exportedCounters(t, reader)
	assert.Equal(t, int64(2), got["core|snmp.traps_received|device_ip=10.0.0.5|trap_name=linkDown|version=2c"], "a returning policy resumes its total under its scope")
}

// A policy activated before the meter exists is attached when Register
// runs, so nothing counted in between is lost to the export.
func TestTally_RegisterAttachesPoliciesActivatedBeforeIt(t *testing.T) {
	reader := withProvider(t)
	ta := NewTally(testLogger)
	t.Cleanup(ta.Close)

	ta.Activate("core")
	ta.Received("10.0.0.5", "core", "linkDown", V2c)
	ta.Register()

	got := exportedCounters(t, reader)
	assert.Equal(t, int64(1), got["core|snmp.traps_received|device_ip=10.0.0.5|trap_name=linkDown|version=2c"])
}

// Activating a policy twice registers once, and Withdraw on a policy never
// activated does nothing.
func TestTally_PolicyRegistrationIsIdempotent(t *testing.T) {
	withProvider(t)
	ta := NewTally(testLogger)
	ta.Register()
	t.Cleanup(ta.Close)

	ta.Activate("core")
	ta.Activate("core")
	ta.regMu.Lock()
	assert.Len(t, ta.policyRegs, 1)
	ta.regMu.Unlock()

	assert.NotPanics(t, func() { ta.Withdraw("never-activated") })
	ta.Withdraw("core")
	ta.regMu.Lock()
	assert.Empty(t, ta.policyRegs)
	ta.regMu.Unlock()
}

// Close gives every policy's counter back along with the process counters,
// and a later Activate on a closed tally registers again: the tally is
// reused across a Register/Close cycle only in tests, but it must not
// strand a registration either way.
func TestTally_CloseGivesEveryPolicyCounterBack(t *testing.T) {
	withProvider(t)
	ta := NewTally(testLogger)
	ta.Register()
	ta.Activate("core")
	ta.Activate("edge")

	ta.Close()

	ta.regMu.Lock()
	assert.Empty(t, ta.policyRegs)
	assert.Nil(t, ta.registration)
	ta.regMu.Unlock()

	ta.Activate("core")
	ta.regMu.Lock()
	assert.Len(t, ta.policyRegs, 1, "a policy activated after Close registers again")
	ta.regMu.Unlock()

	ta.Close()
	ta.regMu.Lock()
	assert.Empty(t, ta.policyRegs, "the registration Close reinstalled must go back too")
	ta.regMu.Unlock()
}

// Unregister waits for a running collection, whose callback takes mu, so
// calling it under mu would have the two wait on each other forever. regMu
// is different: no callback here takes it, and RegisterCallback takes the
// SDK's pipeline lock without holding mu, so unregistering under regMu only
// serialises a later Activate behind a slow Unregister on the same
// goroutine rather than deadlocking against the collecting goroutine. This
// test drives Activate/Received/Withdraw against a real provider while a
// second goroutine calls Collect in a loop, so a regression that moved
// unregisterPolicy's Unregister call under mu deadlocks against an
// in-flight collection instead of merely being exercised without one; it
// cannot catch a regression that moved it under regMu instead, since that
// never deadlocks here. The timeouts below turn a mu deadlock into a
// failure whose message names what happened, rather than a silent hang;
// they do not themselves end the run, since t.Cleanup(ta.Close) would then
// wait on the same stuck Unregister, so a hung run still depends on go
// test's own -timeout to terminate, as it did when this was verified
// against a deliberately reintroduced regression.
func TestTally_ActivateReceivedWithdrawDoNotDeadlockAgainstCollect(t *testing.T) {
	reader := withProvider(t)
	ta := NewTally(testLogger)
	ta.Register()
	t.Cleanup(ta.Close)

	stopCollecting := make(chan struct{})
	collectingStopped := make(chan struct{})
	go func() {
		defer close(collectingStopped)
		var rm metricdata.ResourceMetrics
		for {
			select {
			case <-stopCollecting:
				return
			default:
			}
			_ = reader.Collect(context.Background(), &rm)
		}
	}()

	churning := make(chan struct{})
	go func() {
		defer close(churning)
		for i := range 300 {
			policy := fmt.Sprintf("race-%d", i%10)
			ta.Activate(policy)
			ta.Received("10.0.0.1", policy, "linkDown", V2c)
			ta.Withdraw(policy)
		}
	}()

	select {
	case <-churning:
	case <-time.After(20 * time.Second):
		t.Fatal("Activate/Received/Withdraw did not finish against a running collection: a lock-ordering regression likely deadlocked")
	}

	close(stopCollecting)
	select {
	case <-collectingStopped:
	case <-time.After(20 * time.Second):
		t.Fatal("the collecting goroutine did not stop: Collect is likely deadlocked on a tally lock")
	}
}
