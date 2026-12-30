package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/config"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/metrics"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/profiles"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/snmp"
)

// upSeries is the gauge's name as a receiver sees it, written out so that a
// change to the constant fails here.
const upSeries = "snmp.target_up"

// upPoints runs one collection and returns the target_up points it exported
// under policy's scope.
func upPoints(t *testing.T, reader *sdkmetric.ManualReader, policy string) []exportedPoint {
	t.Helper()
	return exportedByPolicy(t, reader, upSeries)[policy]
}

// exportedAll runs one collection and indexes every point of it by metric
// name, then by the orb.policy.name of the scope it was exported under: a
// gauge's, and those of the counters the backend writes about a policy
// (metrics.ExportsFailedName). A poll's points leave once, so what one
// collection carried of two metrics has to be read from that one collection.
func exportedAll(t *testing.T, reader *sdkmetric.ManualReader) map[string]map[string][]exportedPoint {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	out := map[string]map[string][]exportedPoint{}
	for _, sm := range rm.ScopeMetrics {
		policy, ok := sm.Scope.Attributes.Value(attribute.Key(metrics.PolicyNameAttribute))
		require.True(t, ok, "scope %q exported without an orb.policy.name", sm.Scope.Name)
		for _, m := range sm.Metrics {
			var points []metricdata.DataPoint[int64]
			switch data := m.Data.(type) {
			case metricdata.Gauge[int64]:
				points = data.DataPoints
			case metricdata.Sum[int64]:
				require.Equal(t, metrics.ExportsFailedName, m.Name, "the one counter the collector writes")
				require.True(t, data.IsMonotonic, "%s must be a counter", m.Name)
				points = data.DataPoints
			default:
				require.Failf(t, "an unexpected kind of metric", "%s is a %T", m.Name, m.Data)
			}
			for _, dp := range points {
				attrs := map[string]string{}
				for _, kv := range dp.Attributes.ToSlice() {
					attrs[string(kv.Key)] = kv.Value.String()
				}
				if out[m.Name] == nil {
					out[m.Name] = map[string][]exportedPoint{}
				}
				out[m.Name][policy.AsString()] = append(out[m.Name][policy.AsString()], exportedPoint{value: dp.Value, attrs: attrs})
			}
		}
	}
	return out
}

// exportedValues is exportedAll without the counter the collector writes
// about a policy at every collection: what a collection carried of the
// policies' polls. With nothing left to carry, it is empty.
func exportedValues(t *testing.T, reader *sdkmetric.ManualReader) map[string]map[string][]exportedPoint {
	t.Helper()
	all := exportedAll(t, reader)
	delete(all, metrics.ExportsFailedName)
	return all
}

// pollFailing polls target for policy once, the device failing the request
// for its sysObjectID with walkErr, and returns the collection's error.
func pollFailing(t *testing.T, c *MetricsCollector, policy string, target config.Target, walkErr error) error {
	t.Helper()
	c.clientFactory = walkerFactory(&recordingWalker{walkErrs: map[string]error{sysObjectIDOID: walkErr}})
	err := c.CollectTarget(context.Background(), target, mustAuth(), policy, DialOptions{})
	require.Error(t, err)
	return err
}

// errNoReply is the error of a request no reply came to, as gosnmp words it.
var errNoReply = errors.New("request timeout (after 2 retries)")

func upTarget() config.Target { return config.Target{Host: "10.0.0.150", Port: 161} }

// A target whose poll collected from it exports 1, with the target's identity
// and no reason.
func TestTargetUp_IsOneForATargetThatAnswers(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())

	pollValue(t, c, "p", upTarget(), 5)

	assert.Equal(t, []exportedPoint{{value: 1, attrs: map[string]string{
		"device_ip": "10.0.0.150", "device_port": "161",
	}}}, upPoints(t, reader, "p"))
}

// A device that does not answer exports 0 with the reason timeout, read here
// from a real client and a port that reads nothing. A device drops a request
// for a wrong SNMPv1 or v2c community the same way, so that reads as a timeout
// too. It is the target's first poll: a target that fails from the start has
// a series.
func TestTargetUp_IsZeroWithTimeoutForATargetThatDoesNotAnswer(t *testing.T) {
	reader := withManualReader(t)
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = silent.Close() }()
	udp, ok := silent.LocalAddr().(*net.UDPAddr)
	require.True(t, ok)
	require.GreaterOrEqual(t, udp.Port, 0)
	require.LessOrEqual(t, udp.Port, math.MaxUint16)
	target := config.Target{Host: "127.0.0.1", Port: uint16(udp.Port)}
	c := newCollector(snmp.NewClient, onceProfile())

	err = c.CollectTarget(context.Background(), target, mustAuth(), "p", DialOptions{Timeout: 50 * time.Millisecond, Retries: 1})

	require.Error(t, err)
	assert.Equal(t, []exportedPoint{{value: 0, attrs: map[string]string{
		"device_ip": "127.0.0.1", "device_port": strconv.Itoa(udp.Port), "reason": "timeout",
	}}}, upPoints(t, reader, "p"))
}

// A poll that runs past the policy's metrics_interval is ended by its
// deadline and collected nothing: 0, and a timeout.
func TestTargetUp_IsZeroWithTimeoutForAPollThatRanPastItsDeadline(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(walkerFactory(&recordingWalker{responses: map[string]map[string]snmp.PDU{
		sysObjectIDOID: {sysObjectIDOID: oIDPDU(onceSysObj)},
		onceCPUOID:     {onceCPUOID: intPDU(onceCPUOID, 5)},
	}}), onceProfile())
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	err := c.CollectTarget(ctx, upTarget(), mustAuth(), "p", DialOptions{})

	require.ErrorIs(t, err, context.DeadlineExceeded)
	got := upPoints(t, reader, "p")
	require.Len(t, got, 1)
	assert.Equal(t, int64(0), got[0].value)
	assert.Equal(t, "timeout", got[0].attrs["reason"])
}

// A device that reports it refuses an SNMPv3 credential exports 0 with the
// reason auth_failed, for each report the client reads (the snmp package's
// tests read them off a device). One that answers engine discovery and then
// goes silent, as for a wrong privacy passphrase, refused nothing it said,
// and is a timeout.
func TestTargetUp_IsZeroWithAuthFailedForARefusedSNMPv3Credential(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"unknown user":                  {gosnmp.ErrUnknownUsername, "auth_failed"},
		"wrong digest":                  {gosnmp.ErrWrongDigest, "auth_failed"},
		"decryption":                    {gosnmp.ErrDecryption, "auth_failed"},
		"security level":                {gosnmp.ErrUnknownSecurityLevel, "auth_failed"},
		"silent after engine discovery": {&snmp.NoAnswerAfterDiscoveryError{Err: errNoReply}, "timeout"},
	} {
		t.Run(name, func(t *testing.T) {
			reader := withManualReader(t)
			c := newCollector(walkerFactory(&recordingWalker{walkErrs: map[string]error{sysObjectIDOID: tc.err}}), onceProfile())
			auth := &config.Authentication{ProtocolVersion: "SNMPv3", SecurityLevel: "authPriv", Username: "admin"}

			err := c.CollectTarget(context.Background(), upTarget(), auth, "p", DialOptions{})

			require.ErrorIs(t, err, tc.err)
			assert.Equal(t, []exportedPoint{{value: 0, attrs: map[string]string{
				"device_ip": "10.0.0.150", "device_port": "161", "reason": tc.want,
			}}}, upPoints(t, reader, "p"))
		})
	}
}

// A device that answers and that no profile matches is not a failed
// collection, and nothing is collected from it: 0, with the reason
// no_profile.
func TestTargetUp_IsZeroWithNoProfileForADeviceNoProfileMatches(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(walkerFactory(&recordingWalker{responses: map[string]map[string]snmp.PDU{
		sysObjectIDOID: {sysObjectIDOID: oIDPDU("1.3.6.1.4.1.424242")},
	}}), onceProfile())

	require.NoError(t, c.CollectTarget(context.Background(), upTarget(), mustAuth(), "p", DialOptions{}))

	assert.Equal(t, []exportedPoint{{value: 0, attrs: map[string]string{
		"device_ip": "10.0.0.150", "device_port": "161", "reason": "no_profile",
	}}}, upPoints(t, reader, "p"))
}

// Every other failure is the reason error, whatever it says: the error's
// text reaches no attribute, since each value of a label is a series.
func TestTargetUp_IsZeroWithErrorForAnyOtherFailure(t *testing.T) {
	const text = "read udp 10.0.0.1:40000->10.0.0.150:161: read: connection refused"
	refused := errors.New(text)
	for name, factory := range map[string]snmp.ClientFactory{
		"a request the device refuses": walkerFactory(&recordingWalker{walkErrs: map[string]error{sysObjectIDOID: refused}}),
		"a client that cannot be built": func(context.Context, string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
			return nil, refused
		},
	} {
		t.Run(name, func(t *testing.T) {
			reader := withManualReader(t)
			c := newCollector(factory, onceProfile())

			require.ErrorIs(t, c.CollectTarget(context.Background(), upTarget(), mustAuth(), "p", DialOptions{}), refused)

			got := upPoints(t, reader, "p")
			require.Len(t, got, 1)
			assert.Equal(t, int64(0), got[0].value)
			assert.Equal(t, "error", got[0].attrs["reason"])
			for key, value := range got[0].attrs {
				assert.NotContains(t, value, "refused", key)
			}
		})
	}
}

// refusingConnect is a walker whose connection fails.
type refusingConnect struct {
	recordingWalker
	err error
}

func (r *refusingConnect) Connect() error { return r.err }

// A poll its deadline ended is a timeout whatever its error says. Creating
// the client, connecting and reading sysObjectID can each fail with an error
// that carries neither the deadline nor gosnmp's timeout text when the
// deadline is what ended them, so the context decides, as it does for what
// CollectTarget keeps of the device. The same errors under a live context
// are the device's, and read as error.
func TestTargetUp_APollItsDeadlineEndedIsATimeoutWhateverItsErrorSays(t *testing.T) {
	plain := errors.New("use of closed network connection")
	for name, factory := range map[string]snmp.ClientFactory{
		"creating the client": func(context.Context, string, uint16, int, time.Duration, *config.Authentication, *slog.Logger) (snmp.Walker, error) {
			return nil, plain
		},
		"connecting":          walkerFactory(&refusingConnect{err: plain}),
		"reading sysObjectID": walkerFactory(&recordingWalker{walkErrs: map[string]error{sysObjectIDOID: plain}}),
	} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				ended bool
				want  string
			}{{true, "timeout"}, {false, "error"}} {
				reader := withManualReader(t)
				c := newCollector(factory, onceProfile())
				ctx := context.Background()
				if tc.ended {
					var cancel context.CancelFunc
					ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
					defer cancel()
				}

				require.ErrorIs(t, c.CollectTarget(ctx, upTarget(), mustAuth(), "p", DialOptions{}), plain)

				got := upPoints(t, reader, "p")
				require.Len(t, got, 1)
				assert.Equal(t, int64(0), got[0].value)
				assert.Equal(t, tc.want, got[0].attrs["reason"], "deadline ended the poll: %v", tc.ended)
			}
		})
	}
}

// What the device said outlasts the deadline: a refusal it reported, or a
// sysObjectID no profile matches, is still that when the deadline passes as
// the poll returns.
func TestTargetUp_ADeadlineDoesNotHideWhatTheDeviceSaid(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	assert.Equal(t, "auth_failed", failureReason(ctx, fmt.Errorf("getting sysObjectID from 10.0.0.1: %w", gosnmp.ErrWrongDigest)))
	assert.Equal(t, "no_profile", failureReason(ctx, errNoProfile))
}

// A run that observed nothing and failed its walks failed with the error of
// one of them, and is named by it.
func TestTargetUp_ReasonOfARunThatFailedItsWalksIsTheWalksOwn(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(walkerFactory(&recordingWalker{
		responses: map[string]map[string]snmp.PDU{sysObjectIDOID: {sysObjectIDOID: oIDPDU(onceSysObj)}},
		walkErrs:  map[string]error{onceCPUOID: errNoReply},
	}), onceProfile())

	require.ErrorIs(t, c.CollectTarget(context.Background(), upTarget(), mustAuth(), "p", DialOptions{}), errNoReply)

	got := upPoints(t, reader, "p")
	require.Len(t, got, 1)
	assert.Equal(t, int64(0), got[0].value)
	assert.Equal(t, "timeout", got[0].attrs["reason"])
}

// The point carries what every series of the target carries whatever the
// device answers: the target's attributes and its identity. A 0 carries the
// same and its reason, so the two differ in nothing but that. The profile's
// device tags are the device's to give, and are on neither.
func TestTargetUp_CarriesTheTargetsAttributesAndIdentity(t *testing.T) {
	const (
		sysObj  = "1.3.6.1.4.1.9999.151"
		cpuOID  = "1.3.6.1.4.1.9999.151.1"
		nameOID = "1.3.6.1.2.1.1.5.0"
	)
	reader := withManualReader(t)
	profile := profileWithOID(sysObj, "tagged.yml", []profiles.MetricEntry{
		{Symbol: &profiles.Symbol{Name: "cpuUtil", OID: cpuOID}},
	})
	profile.MetricTags = []profiles.MetricTag{{Tag: "snmp_host", Symbol: &profiles.TagColumn{OID: nameOID, Name: "sysName"}}}
	c := newCollector(walkerFactory(&recordingWalker{responses: map[string]map[string]snmp.PDU{
		sysObjectIDOID: {sysObjectIDOID: oIDPDU(sysObj)},
		nameOID:        {nameOID: stringPDU(nameOID, "core-1")},
		cpuOID:         {cpuOID: intPDU(cpuOID, 5)},
	}}), profile)
	target := config.Target{
		Host: "10.0.0.151", Port: 1161, ID: "42",
		Attributes: config.Attributes{"site": "dc-west", "tenant": "acme", "role": "edge"},
	}
	auth := &config.Authentication{ProtocolVersion: "SNMPv3", SecurityLevel: "noAuthNoPriv", Username: "admin", ContextName: "vrf-a"}
	want := map[string]string{
		"site": "dc-west", "tenant": "acme", "role": "edge",
		"device_ip": "10.0.0.151", "device_port": "1161", "netbox_id": "42", "snmp_context": "vrf-a",
	}

	require.NoError(t, c.CollectTarget(context.Background(), target, auth, "p", DialOptions{}))
	rm := exportedAll(t, reader)
	assert.Equal(t, []exportedPoint{{value: 1, attrs: want}}, rm[upSeries]["p"])
	data := rm["snmp.cpuutil"]["p"]
	require.Len(t, data, 1)
	assert.Equal(t, "core-1", data[0].attrs["snmp_host"], "the device's tag is on the series read from the device")
	for key, value := range want {
		assert.Equal(t, value, data[0].attrs[key], "the target's other series carry %s too", key)
	}

	c.clientFactory = walkerFactory(&recordingWalker{walkErrs: map[string]error{sysObjectIDOID: errNoReply}})
	require.Error(t, c.CollectTarget(context.Background(), target, auth, "p", DialOptions{}))
	want["reason"] = "timeout"
	assert.Equal(t, []exportedPoint{{value: 0, attrs: want}}, upPoints(t, reader, "p"))
}

// The runner renders an entry's attributes once and shares the slice between
// every device the entry expands to. Each point adds its identity to a copy,
// so two such targets do not write over each other's.
func TestTargetUp_TargetsSharingRenderedAttributesKeepTheirOwnIdentity(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())
	shared := make([]attribute.KeyValue, 1, 8)
	shared[0] = attribute.String("site", "dc-west")

	for _, host := range []string{"10.0.0.160", "10.0.0.161"} {
		pollValue(t, c, "p", config.Target{Host: host, Port: 161, RenderedAttributes: shared}, 5)
	}

	got := upPoints(t, reader, "p")
	require.Len(t, got, 2)
	assert.ElementsMatch(t, []string{"10.0.0.160", "10.0.0.161"}, []string{got[0].attrs["device_ip"], got[1].attrs["device_ip"]})
	assert.Equal(t, "dc-west", got[0].attrs["site"])
	assert.Equal(t, "dc-west", got[1].attrs["site"])
}

// Each poll's point leaves once, by the first collection after the poll, as
// the poll's values do: the collections between two polls carry nothing of
// the policy, and are not sent.
func TestTargetUp_APollIsExportedByOneCollectionNotEvery(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())

	for poll, answers := range []bool{true, false, false, true} {
		want := int64(0)
		if answers {
			want = 1
			pollValue(t, c, "p", upTarget(), 5)
		} else {
			_ = pollFailing(t, c, "p", upTarget(), errNoReply)
		}
		got := upPoints(t, reader, "p")
		require.Len(t, got, 1, "poll %d: the first collection after it exports its point", poll)
		assert.Equal(t, want, got[0].value, "poll %d", poll)
		c.upMu.Lock()
		assert.Empty(t, c.upPending, "poll %d: nothing is kept of a point that left", poll)
		c.upMu.Unlock()
		for tick := 1; tick < 60/defaultTick; tick++ {
			assert.Empty(t, exportedValues(t, reader), "poll %d, collection %d: the point already left, and the policy exports none of the poll's values", poll, tick+1)
		}
	}
}

// A device that answered and then stops exports none of its series, which is
// what a policy collecting nothing looks like too. Its target_up is what
// tells the two apart.
func TestTargetUp_IsWhatAFailedPollLeaves(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())
	pollValue(t, c, "p", upTarget(), 5)
	rm := exportedAll(t, reader)
	require.Len(t, rm[onceMetric]["p"], 1)
	require.Len(t, rm[upSeries]["p"], 1)

	_ = pollFailing(t, c, "p", upTarget(), errNoReply)

	rm = exportedAll(t, reader)
	assert.Empty(t, rm[onceMetric], "the failed poll exports no value")
	require.Len(t, rm[upSeries]["p"], 1)
	assert.Equal(t, int64(0), rm[upSeries]["p"][0].value)
}

// A poll that lands before the one before it was collected replaces its
// point: the collection takes the target's latest poll, and one point for the
// target, not one of each outcome.
func TestTargetUp_ALaterPollReplacesOneNotYetExported(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())

	_ = pollFailing(t, c, "p", upTarget(), errNoReply)
	pollValue(t, c, "p", upTarget(), 5)

	assert.Equal(t, []exportedPoint{{value: 1, attrs: map[string]string{
		"device_ip": "10.0.0.150", "device_port": "161",
	}}}, upPoints(t, reader, "p"))
}

// One device named by two policies has a point under each policy's scope,
// each with that policy's outcome.
func TestTargetUp_IsPerPolicy(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())

	pollValue(t, c, "answers", upTarget(), 5)
	_ = pollFailing(t, c, "fails", upTarget(), errNoReply)

	got := exportedByPolicy(t, reader, upSeries)
	require.Len(t, got["answers"], 1)
	require.Len(t, got["fails"], 1)
	assert.Equal(t, int64(1), got["answers"][0].value)
	assert.Equal(t, int64(0), got["fails"][0].value)
}

// A poll ended by its policy stopping says nothing about the device, and the
// policy's series are about to be withdrawn: it records nothing, and
// registers nothing for the stopped policy to leave behind.
func TestTargetUp_APollEndedByItsPolicyStoppingRecordsNothing(t *testing.T) {
	reader := withManualReader(t)
	w := &recordingWalker{responses: map[string]map[string]snmp.PDU{
		sysObjectIDOID: {sysObjectIDOID: oIDPDU(onceSysObj)},
		onceCPUOID:     {onceCPUOID: intPDU(onceCPUOID, 5)},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.onWalk = func(string) { cancel() }
	c := newCollector(walkerFactory(w), onceProfile())

	require.ErrorIs(t, c.CollectTarget(ctx, upTarget(), mustAuth(), "p", DialOptions{}), context.Canceled)

	assert.Empty(t, upPoints(t, reader, "p"))
	c.upMu.Lock()
	assert.Empty(t, c.upPending)
	c.upMu.Unlock()
	c.gaugeMu.Lock()
	assert.Empty(t, c.registrations)
	c.gaugeMu.Unlock()
}

// Forgetting a policy drops the points it has not exported and gives its
// gauge back, so the stopped policy exports no target_up; another policy's
// is untouched, and a policy of the same name arriving later exports again.
func TestTargetUp_ForgetPolicyStopsItForThatPolicyOnly(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())
	pollValue(t, c, "gone", upTarget(), 5)
	_ = pollFailing(t, c, "kept", upTarget(), errNoReply)

	c.ForgetPolicy("gone")

	got := exportedByPolicy(t, reader, upSeries)
	assert.Empty(t, got["gone"])
	require.Len(t, got["kept"], 1)
	c.upMu.Lock()
	assert.NotContains(t, c.upPending, "gone")
	c.upMu.Unlock()
	c.gaugeMu.Lock()
	assert.NotContains(t, c.instruments, instrumentKey{policy: "gone", name: upSeries})
	assert.Contains(t, c.instruments, instrumentKey{policy: "kept", name: upSeries})
	c.gaugeMu.Unlock()

	pollValue(t, c, "gone", upTarget(), 5)
	assert.Len(t, upPoints(t, reader, "gone"), 1, "a policy of that name registers afresh")
}

// Close drops every policy's points and gauge, and a poll that ends after it
// registers nothing.
func TestTargetUp_CloseStopsIt(t *testing.T) {
	reader := withManualReader(t)
	c := newCollector(nil, onceProfile())
	pollValue(t, c, "p", upTarget(), 5)

	c.Close()
	assert.Empty(t, upPoints(t, reader, "p"))
	c.upMu.Lock()
	assert.Empty(t, c.upPending)
	c.upMu.Unlock()

	c.noteTargetUp(context.Background(), testKey("p", "10.0.0.150"), upTarget(), nil)
	assert.Empty(t, upPoints(t, reader, "p"))
	c.gaugeMu.Lock()
	assert.Empty(t, c.instruments)
	c.gaugeMu.Unlock()
}

// A policy may name more targets than the SDK keeps attribute sets of one
// instrument per collection, and every one of them has a point per poll.
// Handed over at once, the ones past the limit would be folded into one
// overflow point that names no target. A collection takes as many as fit and
// the next takes the rest, so every target's point arrives, as itself.
func TestTargetUp_PointsPastTheCardinalityLimitWaitForTheNextCollection(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader), sdkmetric.WithCardinalityLimit(metrics.CardinalityLimit))
	metrics.SetMeterProviderForTest(provider)
	t.Cleanup(func() {
		metrics.ResetMeter()
		_ = provider.Shutdown(context.Background())
	})
	c := newCollector(nil, onceProfile())
	const targets = metrics.CardinalityLimit + 50
	for i := range targets {
		host := fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&0xff, i&0xff)
		c.noteTargetUp(context.Background(), testKey("p", host), config.Target{Host: host, Port: 161}, errNoReply)
	}

	seen := map[string]bool{}
	var sizes []int
	for range 3 {
		got := upPoints(t, reader, "p")
		sizes = append(sizes, len(got))
		for _, pt := range got {
			require.NotContains(t, pt.attrs, "otel.metric.overflow", "a point was folded into the overflow set")
			require.False(t, seen[pt.attrs["device_ip"]], "%s was exported twice", pt.attrs["device_ip"])
			seen[pt.attrs["device_ip"]] = true
		}
	}

	assert.Equal(t, []int{metrics.CardinalityLimit - 1, 51, 0}, sizes)
	assert.Len(t, seen, targets, "every target's point arrived")
}

// The name is the collector's on every policy's scope. A profile symbol that
// would export under it, by its name in any case or by its tag, scalar or
// column, is refused like any symbol the collector cannot collect, so the
// series holds the collector's 1 and nothing the device said.
func TestTargetUp_NoProfileSymbolExportsUnderItsName(t *testing.T) {
	const (
		sysObj   = "1.3.6.1.4.1.9999.152"
		scalar   = "1.3.6.1.4.1.9999.152.1"
		tagged   = "1.3.6.1.4.1.9999.152.2"
		table    = "1.3.6.1.4.1.9999.152.3"
		column   = "1.3.6.1.4.1.9999.152.3.1.1"
		honest   = "1.3.6.1.4.1.9999.152.4"
		deviceIs = 7
	)
	symbols := []*profiles.Symbol{
		{Name: "target_up", OID: scalar},
		{Name: "anything", Tag: "Target_Up", OID: tagged},
		{Name: "TARGET_UP", OID: column},
	}
	for _, sym := range symbols {
		assert.Equal(t, "would export as snmp.target_up, which the collector writes itself", unusableSymbolReason(sym), sym.Name)
	}
	assert.Empty(t, unusableSymbolReason(&profiles.Symbol{Name: "target_up_time", OID: honest}), "only the name itself is taken")

	reader := withManualReader(t)
	profile := profileWithOID(sysObj, "claims.yml", []profiles.MetricEntry{
		{Symbol: symbols[0]},
		{Symbol: symbols[1]},
		{Table: &profiles.Table{Name: "claimTable", OID: table}, Symbols: []profiles.Symbol{*symbols[2]}},
		{Symbol: &profiles.Symbol{Name: "honest", OID: honest}},
	})
	w := &recordingWalker{responses: map[string]map[string]snmp.PDU{
		sysObjectIDOID: {sysObjectIDOID: oIDPDU(sysObj)},
		scalar:         {scalar: intPDU(scalar, deviceIs)},
		tagged:         {tagged: intPDU(tagged, deviceIs)},
		column:         {column + ".1": intPDU(column+".1", deviceIs), column + ".2": intPDU(column+".2", deviceIs)},
		honest:         {honest: intPDU(honest, deviceIs)},
	}}
	c := newCollector(walkerFactory(w), profile)

	require.NoError(t, c.CollectTarget(context.Background(), upTarget(), mustAuth(), "p", DialOptions{}))

	rm := exportedAll(t, reader)
	assert.Equal(t, []exportedPoint{{value: 1, attrs: map[string]string{
		"device_ip": "10.0.0.150", "device_port": "161",
	}}}, rm[upSeries]["p"])
	require.Len(t, rm["snmp.honest"]["p"], 1, "the profile's other symbols are collected")
	for _, oid := range []string{scalar, tagged, column} {
		assert.NotContains(t, w.walkCalls, oid, "a refused symbol is not walked")
	}
}

// A policy attribute named reason would sit on target_up under the key the
// collector says why a poll failed in, and one of the two would be lost. A
// profile tag of that name meets nothing: target_up carries no profile tag.
func TestTargetUp_ReasonIsReservedFromPolicyAttributesOnly(t *testing.T) {
	assert.True(t, ReservedAttributeName("reason"))
	assert.False(t, reservedTagName("reason"))
}

// The reason is one of four values whatever the error says.
func TestFailureReason_IsOneOfAFixedSet(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{errNoProfile, "no_profile"},
		{fmt.Errorf("getting sysObjectID from 10.0.0.1: %w", gosnmp.ErrWrongDigest), "auth_failed"},
		{fmt.Errorf("getting sysObjectID from 10.0.0.1: %w", errNoReply), "timeout"},
		{context.DeadlineExceeded, "timeout"},
		{errors.New("read udp 10.0.0.1:40000->10.0.0.150:161: read: connection refused"), "error"},
		{net.ErrClosed, "error"},
	} {
		assert.Equal(t, tc.want, failureReason(context.Background(), tc.err), "%v", tc.err)
	}
}
