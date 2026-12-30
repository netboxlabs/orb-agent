package metrics

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	otlpmetric "go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	otelmetric "go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/config"
)

// http2ClientPreface opens every plaintext gRPC connection.
const http2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// tlsRecordHeader opens every TLS connection: a handshake record (0x16)
// carrying the legacy record version 3.1, then the ClientHello.
var tlsRecordHeader = []byte{0x16, 0x03, 0x01}

// testLogger returns a no-op slog logger for use in tests.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// firstBytes starts a listener on loopback, builds the exporter that
// SetupMetricsExport would build for the endpoint that endpointFor derives
// from that listener's address, and returns the first bytes the exporter puts
// on the wire. It returns nil when nothing connects.
//
// Nothing speaks gRPC on the listener, so the export always fails; what the
// exporter sends is the signal. Asserting on the export error text instead
// would depend on the resolver, which differs between a developer machine and
// CI.
//
// Those opening bytes are also what separates the two transports, since a TLS
// client and a plaintext client both open a TCP connection to a plaintext
// listener: a plaintext gRPC client writes the HTTP/2 client preface, a TLS
// client writes a handshake record.
func firstBytes(t *testing.T, endpointFor func(addr string) string) []byte {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()

	opened := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, len(http2ClientPreface))
		n, _ := io.ReadFull(conn, buf)
		opened <- buf[:n]
	}()

	opts, err := endpointOptions(endpointFor(ln.Addr().String()))
	require.NoError(t, err, "a well-formed endpoint is accepted")
	exp, err := otlpmetric.New(context.Background(), opts...)
	require.NoError(t, err, "exporter construction should never fail")
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_ = exp.Shutdown(ctx)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	exported := make(chan struct{})
	go func() {
		defer close(exported)
		_ = exp.Export(ctx, &metricdata.ResourceMetrics{})
	}()
	defer func() {
		cancel()
		<-exported
	}()

	select {
	case b := <-opened:
		return b
	case <-time.After(2 * time.Second):
		return nil
	}
}

// dialTarget reports whether the exporter built for endpointFor's endpoint
// reached the loopback listener at all, without regard to what it sent.
func dialTarget(t *testing.T, endpointFor func(addr string) string) bool {
	t.Helper()
	return len(firstBytes(t, endpointFor)) > 0
}

// TestEndpointOptions_BareHostPort verifies that a schemeless "host:port"
// endpoint dials the configured address. WithEndpointURL would treat the host
// as a URL scheme and leave the target empty, so nothing would connect.
func TestEndpointOptions_BareHostPort(t *testing.T) {
	assert.True(t, dialTarget(t, func(addr string) string {
		_, port, _ := net.SplitHostPort(addr)
		return "localhost:" + port
	}), "a bare host:port must reach the configured address")
}

// TestEndpointOptions_IPLiteral verifies that a schemeless IP:port endpoint
// dials the configured address. WithEndpointURL's url.Parse fails outright for
// an IP literal, the error is swallowed, and the exporter would silently fall
// back to the SDK default instead.
func TestEndpointOptions_IPLiteral(t *testing.T) {
	assert.True(t, dialTarget(t, func(addr string) string { return addr }),
		"a bare IP:port must reach the configured address, not the SDK default")
}

// TestEndpointOptions_GRPCSchemeURL verifies that a grpc:// endpoint, the form
// the docs use, dials the host from the URL.
func TestEndpointOptions_GRPCSchemeURL(t *testing.T) {
	assert.True(t, dialTarget(t, func(addr string) string { return "grpc://" + addr }),
		"a grpc:// URL must reach the address it names")
}

// TestEndpointOptions_HTTPSchemeURL verifies that an http:// endpoint also
// takes the WithEndpointURL path and dials the host and port from the URL.
func TestEndpointOptions_HTTPSchemeURL(t *testing.T) {
	assert.True(t, dialTarget(t, func(addr string) string { return "http://" + addr }),
		"an http:// URL must reach the address it names")
}

// TestEndpointOptions_BareHostPortIsPlaintext pins the meaning of a schemeless
// endpoint: no scheme means plaintext, so the exporter must open with the
// HTTP/2 preface and not a TLS handshake.
func TestEndpointOptions_BareHostPortIsPlaintext(t *testing.T) {
	assert.Equal(t, []byte(http2ClientPreface), firstBytes(t, func(addr string) string { return addr }),
		"a bare host:port must connect in plaintext")
}

// TestEndpointOptions_PlaintextSchemes verifies the schemes that name no TLS
// connect in plaintext rather than inheriting the SDK's TLS default.
func TestEndpointOptions_PlaintextSchemes(t *testing.T) {
	for _, scheme := range []string{"http", "grpc"} {
		t.Run(scheme, func(t *testing.T) {
			got := firstBytes(t, func(addr string) string { return scheme + "://" + addr })
			assert.Equal(t, []byte(http2ClientPreface), got, "%s:// must connect in plaintext", scheme)
		})
	}
}

// TestEndpointOptions_TLSSchemes is the regression guard: a scheme that names
// TLS must negotiate TLS. An unconditional insecure option overrides the
// scheme, and the collector then receives plaintext and rejects every export.
// The upper-case cases matter because the scheme is compared here, not by
// url.Parse, which lower-cases it.
func TestEndpointOptions_TLSSchemes(t *testing.T) {
	for _, scheme := range []string{"https", "HTTPS", "grpcs", "GRPCS"} {
		t.Run(scheme, func(t *testing.T) {
			got := firstBytes(t, func(addr string) string { return scheme + "://" + addr })
			assert.True(t, bytes.HasPrefix(got, tlsRecordHeader),
				"%s:// must open a TLS handshake, got %q", scheme, got)
		})
	}
}

// TestSetupMetricsExport_EmptyEndpoint verifies the early-return path when no
// A scheme-bearing endpoint that does not parse, or names no host, is refused
// before the exporter is built. The SDK's URL option swallows the parse error
// and falls back to its default endpoint, so accepting the value would export
// to localhost while the startup line reported the mistyped URL.
func TestEndpointOptions_MalformedURLRejected(t *testing.T) {
	for _, endpoint := range []string{"http://%zz", "http://", "http://:4317", "grpc:///path", "htps://collector.example:4317", "ftp://collector.example:4317", "http://collector.example:99999", "grpc://collector.example:0", "http://-collector:4317", "grpc://col_lector:4317"} {
		_, err := endpointOptions(endpoint)
		assert.Error(t, err, endpoint)
	}
	for _, endpoint := range []string{"http://c:4317", "https://c:4317", "grpc://c:4317", "grpcs://c:4317", "GRPCS://c:4317", "https://c", "grpc://[::1]:4317", "http://10.0.0.1:4317"} {
		_, err := endpointOptions(endpoint)
		assert.NoError(t, err, endpoint)
	}
	_, err := endpointOptions("http://collector.example:4317")
	assert.NoError(t, err)
	for _, endpoint := range []string{"localhost:notaport", "collector/path", "/", ":4317", "localhost:0", "localhost", "collector/path:4317", "col lector:4317", "collector?x=1:4317", "-collector:4317"} {
		_, err := endpointOptions(endpoint)
		assert.Error(t, err, endpoint)
	}
	for _, endpoint := range []string{"localhost:4317", "[::1]:4317", "localhost:4317/", "collector.example:4317", "10.0.0.1:4317", "otel-collector.monitoring.svc:4317"} {
		_, err := endpointOptions(endpoint)
		assert.NoError(t, err, endpoint)
	}
	err = SetupMetricsExport(context.Background(), slog.Default(), "http://%zz", 30)
	assert.Error(t, err, "setup refuses the endpoint rather than exporting to the default")
}

// A collector URL can carry a login, as user:password@host. One the exporter
// can dial is still accepted, and a refusal writes it with its login masked:
// url.Parse's and net.SplitHostPort's own errors quote the address whole, and
// the parts they read in it can be parts of the password.
func TestEndpointOptions_MasksTheLoginInARefusal(t *testing.T) {
	_, err := endpointOptions("grpc://canary-user:canary-pass@127.0.0.1:4317")
	require.NoError(t, err, "a URL carrying a login is still exported to")
	for endpoint, want := range map[string]string{
		"grpc://canary-user:canary-pass@[bad:4317":      `otel endpoint "grpc://********@[bad:4317" is not a valid URL: parse "grpc://********@[bad:4317": missing ']' in host`,
		"grpc://canary-user:canary/pass@collector:4317": `otel endpoint "grpc://********@collector:4317" is not a valid URL: parse "grpc://********@collector:4317": invalid user info`,
		"grpc://canary-user:canary-pass@":               `otel endpoint "grpc://********@" names no host`,
		"canary-user:canary-pass@127.0.0.1:4317":        `otel endpoint "********@127.0.0.1:4317" is neither host:port nor a URL with a scheme`,
		"canary-user:canary-pass@collector":             `otel endpoint "********@collector" is neither host:port nor a URL with a scheme`,
		"Canary-T0ken@collector:4317":                   `otel endpoint "********@collector:4317" is neither host:port nor a URL with a scheme`,
		"canary-user:canary://pass@h:4317":              `otel endpoint "********@h:4317" names no host`,
		"canary-user:canary//pass@collector:4317":       `otel endpoint "********@collector:4317" is neither host:port nor a URL with a scheme`,
	} {
		_, err := endpointOptions(endpoint)
		require.Error(t, err, endpoint)
		assert.Equal(t, want, err.Error(), endpoint)
		assert.NotContains(t, strings.ToLower(err.Error()), "canary", endpoint)
	}
}

// A URL without a port takes the OTLP gRPC default, whatever the scheme: the
// resolver would otherwise supply 443 to a plaintext URL.
func TestEndpointURLDefaultsThePort(t *testing.T) {
	for _, endpoint := range []string{"http://collector.example", "grpc://collector.example", "https://collector.example", "grpcs://collector.example"} {
		u, err := endpointURL(endpoint)
		require.NoError(t, err, endpoint)
		assert.Equal(t, "collector.example:4317", u.Host, endpoint)
	}
	u, err := endpointURL("http://collector.example:4318")
	require.NoError(t, err)
	assert.Equal(t, "collector.example:4318", u.Host, "a written port is kept")
}

// endpoint is supplied: the function should succeed and leave the meter nil.
func TestSetupMetricsExport_EmptyEndpoint(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)

	err := SetupMetricsExport(context.Background(), testLogger(), "", 60)
	require.NoError(t, err)
	assert.Nil(t, GetMeter())
}

// shutdownIgnoreFlushError shuts down the provider created by
// SetupMetricsExport with a short deadline and discards the flush error: with
// no real collector listening, the flush is expected to fail. This test only
// needs SetupMetricsExport's code path exercised, not a successful export.
func shutdownIgnoreFlushError(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = Shutdown(ctx)
	ResetMeter()
}

// TestSetupMetricsExport_WiresMeter verifies that SetupMetricsExport installs
// a usable meter for a bare host:port endpoint.
func TestSetupMetricsExport_WiresMeter(t *testing.T) {
	ResetMeter()
	t.Cleanup(func() { shutdownIgnoreFlushError(t) })

	err := SetupMetricsExport(context.Background(), testLogger(), "localhost:4317", 60)
	require.NoError(t, err)
	assert.NotNil(t, GetMeter())
}

// The SDK's periodic reader starts a ticker at the interval it is handed, and
// a ticker cannot run at zero or less: it panics on a goroutine nobody
// recovers, so the process dies instead of serving. A period that cannot run
// is refused here, while there is still a caller to report it to.
func TestSetupMetricsExport_NonPositivePeriodIsRefused(t *testing.T) {
	for _, period := range []int{0, -1, -60} {
		t.Run(strconv.Itoa(period), func(t *testing.T) {
			ResetMeter()
			t.Cleanup(ResetMeter)

			err := SetupMetricsExport(context.Background(), testLogger(), "localhost:4317", period)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "must be greater than 0")
			assert.Contains(t, err.Error(), strconv.Itoa(period), "the error must name the value it refused")
			assert.Nil(t, GetMeter(), "a refused period installs no meter")
		})
	}
}

// One second is the shortest interval a ticker runs at, so it is accepted
// rather than rounded up to the default.
func TestSetupMetricsExport_ShortestUsablePeriodIsAccepted(t *testing.T) {
	ResetMeter()
	t.Cleanup(func() { shutdownIgnoreFlushError(t) })

	err := SetupMetricsExport(context.Background(), testLogger(), "localhost:4317", 1)
	require.NoError(t, err)
	assert.NotNil(t, GetMeter())
}

// No endpoint disables metrics collection, so there is no reader to interval
// and nothing to refuse.
func TestSetupMetricsExport_NonPositivePeriodIsInertWithNoEndpoint(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)

	require.NoError(t, SetupMetricsExport(context.Background(), testLogger(), "", 0))
	assert.Nil(t, GetMeter())
}

// ---------------------------------------------------------------------------
// A period that cannot be represented as a Duration
// ---------------------------------------------------------------------------

// Multiplying seconds by time.Second wraps above the representable range, and
// the wrapped value is small: 40423014371506394 seconds becomes about a
// microsecond. The non-positive check above passes on the number the operator
// typed, so without a bound the reader is handed the wrapped duration and
// exports continuously under a startup line reporting the huge period.
func TestSetupMetricsExport_PeriodPastTheBoundIsRefused(t *testing.T) {
	// A variable, not a constant: the compiler refuses the same multiply on an
	// untyped constant, which is exactly the overflow under test.
	wrapping := 40423014371506394
	require.Positive(t, time.Duration(wrapping)*time.Second,
		"the value under test must be one the old non-positive check accepts")
	require.Less(t, time.Duration(wrapping)*time.Second, time.Second,
		"the value under test must be one the multiply wraps to a tight period")

	for _, period := range []int{config.MaxDurationSeconds + 1, wrapping, math.MaxInt} {
		t.Run(strconv.Itoa(period), func(t *testing.T) {
			ResetMeter()
			t.Cleanup(ResetMeter)

			err := SetupMetricsExport(context.Background(), testLogger(), "localhost:4317", period)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "at most")
			assert.Contains(t, err.Error(), strconv.Itoa(config.MaxDurationSeconds),
				"the error must name the bound it enforced")
			assert.Contains(t, err.Error(), strconv.Itoa(period), "the error must name the value it refused")
			assert.Nil(t, GetMeter(), "a refused period installs no meter")
		})
	}
}

// The bound is on the seconds, so what survives it converts faithfully rather
// than to a wrapped remainder, and the largest accepted period still installs a
// meter.
func TestSetupMetricsExport_PeriodAtTheBoundIsAccepted(t *testing.T) {
	ResetMeter()
	t.Cleanup(func() { shutdownIgnoreFlushError(t) })

	require.Equal(t, 365*24*time.Hour, time.Duration(config.MaxDurationSeconds)*time.Second,
		"the bound must convert to the year it names")
	require.NoError(t, SetupMetricsExport(context.Background(), testLogger(), "localhost:4317", config.MaxDurationSeconds))
	assert.NotNil(t, GetMeter())
}

// No endpoint disables metrics collection, so there is no reader to interval
// and an outsized period is as inert as a non-positive one.
func TestSetupMetricsExport_PeriodPastTheBoundIsInertWithNoEndpoint(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)

	require.NoError(t, SetupMetricsExport(context.Background(), testLogger(), "", config.MaxDurationSeconds+1))
	assert.Nil(t, GetMeter())
}

// ResetMeter is how a test unbinds the package from a previous test's
// provider, and an instrument is bound to the meter that created it. So the
// instrument caches go with the meter: a counter handed back from the cache
// after a reset would still write to the provider that is gone.
func TestResetMeterClearsInstrumentCaches(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)

	firstReader := sdkmetric.NewManualReader()
	firstProvider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(firstReader))
	t.Cleanup(func() { _ = firstProvider.Shutdown(context.Background()) })
	SetMeterProviderForTest(firstProvider)
	require.NotNil(t, GetCounter("x", ""))

	ResetMeter()
	assert.Nil(t, GetCounter("x", ""), "with no meter there is no counter, cached or not")

	secondReader := sdkmetric.NewManualReader()
	secondProvider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(secondReader))
	t.Cleanup(func() { _ = secondProvider.Shutdown(context.Background()) })
	SetMeterProviderForTest(secondProvider)
	counter := GetCounter("x", "")
	require.NotNil(t, counter)
	counter.Add(context.Background(), 1)

	assert.True(t, hasMetric(t, secondReader, "x"), "the counter writes to the meter installed now")
	assert.False(t, hasMetric(t, firstReader, "x"), "and not to the one it was reset away from")
}

// The reserved list and the instruments are one thing said twice: profile
// validation refuses a metric name on the strength of HealthNames, so a health
// metric missing from that list is one a profile may name, and the exporter
// would then stand a second instrument of the profile's own kind beside it.
// Driving every accessor this package owns through a reader is what says the
// two agree, in both directions.
//
// target_up, the target's last success and the counters a policy's scope
// carries are registered by the collector, on each policy's meter, so they are
// absent here; they are named from this package's constants and the
// collector's own tests pin the names it registers.
func TestHealthNamesAreTheInstrumentsThisPackageRegisters(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	SetMeterProviderForTest(provider)

	ctx := context.Background()
	GetTargetsActive().Add(ctx, 1)
	GetNotifications().Add(ctx, 1)

	collectors := []string{TargetUp, TargetLastSuccess, Reconnects, UpdatesDropped, ModeFallbacks, ProfileFallbacks, ExportsFailed}
	reserved := HealthNames()
	for _, suffix := range collectors {
		assert.Contains(t, reserved, suffix, "what the collector registers is reserved with this package's own")
	}
	for _, suffix := range reserved {
		if slices.Contains(collectors, suffix) {
			continue
		}
		assert.True(t, hasMetric(t, reader, "gnmi."+suffix),
			"%s is reserved but no instrument of this package registers it", suffix)
	}
	for _, registered := range metricNames(t, reader) {
		assert.Contains(t, reserved, strings.TrimPrefix(registered, "gnmi."),
			"%s is registered by this package but not reserved, so a profile may name it", registered)
	}
}

// A policy's counts are its own, by counter and by reason, and are kept for
// the process's life: nothing but a reset takes them back.
func TestPolicyCountsAreKeptByPolicyCounterAndReason(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)

	Count("core", Reconnects)
	Count("core", Reconnects)
	Count("core", ModeFallbacks)
	Count("edge", Reconnects)
	CountDropped("core", "series_limit")
	CountDropped("core", "series_limit")
	CountDropped("core", "unmatched_path")

	assert.Equal(t, int64(2), Counted("core", Reconnects))
	assert.Equal(t, int64(1), Counted("core", ModeFallbacks))
	assert.Equal(t, int64(1), Counted("edge", Reconnects), "another policy's count is its own")
	assert.Zero(t, Counted("edge", ModeFallbacks))
	assert.Equal(t, int64(2), Dropped("core", "series_limit"))
	assert.Equal(t, int64(1), Dropped("core", "unmatched_path"), "each reason is counted apart")
	assert.Zero(t, Dropped("edge", "series_limit"))
	assert.Zero(t, Counted("core", UpdatesDropped), "the drops are read by reason")

	ResetMeter()
	assert.Zero(t, Counted("core", Reconnects), "a reset clears the counts with the meter")
}

// metricNames lists the metrics the reader collects.
func metricNames(t *testing.T, reader sdkmetric.Reader) []string {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	var out []string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			out = append(out, m.Name)
		}
	}
	return out
}

// hasMetric reports whether the reader collects a metric of the given name.
func hasMetric(t *testing.T, reader sdkmetric.Reader, name string) bool {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == name {
				return true
			}
		}
	}
	return false
}

// F7: the SDK's default cardinality limit is 2000 per instrument, and past it
// every new attribute set folds into one bucket carrying nothing but
// otel.metric.overflow, so the metric stops answering any question. A counter
// update carries the device and path the target named, so its label values are
// the ones a target influences, and the limit is chosen rather than inherited.
//
// This drives a real instrument through a provider built from the same
// options SetupMetricsExport builds its own from, because a limit that is
// configured and not applied looks exactly like one that is not configured.
// The SDK reserves one slot of the limit for the overflow set itself
// (aggregate/limit.go: len(measurements) >= aggLimit-1), so the last
// distinct set that keeps its own attributes is number aggLimit-1.
func TestProviderOptions_ApplyTheCardinalityLimit(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(append(providerOptions(), sdkmetric.WithReader(reader))...)
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	counter, err := provider.Meter("test").Int64Counter("limit.probe")
	require.NoError(t, err)
	ctx := context.Background()
	for i := range CardinalityLimit - 1 {
		counter.Add(ctx, 1, otelmetric.WithAttributes(attribute.String("k", strconv.Itoa(i))))
	}

	points, overflow := collectProbe(t, reader)
	require.Equal(t, CardinalityLimit-1, points, "every set below the limit keeps its own attributes")
	require.False(t, overflow, "nothing has overflowed yet")

	counter.Add(ctx, 1, otelmetric.WithAttributes(attribute.String("k", "one past the limit")))
	points, overflow = collectProbe(t, reader)
	assert.Equal(t, CardinalityLimit, points, "the overflow set is the limit's last slot")
	assert.True(t, overflow, "past the limit the SDK folds, it does not drop")
}

// collectProbe reports how many data points the probe instrument holds and
// whether one of them is the SDK's overflow set.
func collectProbe(t *testing.T, reader sdkmetric.Reader) (points int, overflow bool) {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "limit.probe" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok)
			points = len(sum.DataPoints)
			for _, dp := range sum.DataPoints {
				if _, ok := dp.Attributes.Value("otel.metric.overflow"); ok {
					overflow = true
				}
			}
		}
	}
	return points, overflow
}

// A policy's scope names the policy under orb.policy.name and does not carry
// the key earlier releases used.
func TestPolicyMeter_ScopeCarriesOrbPolicyName(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	SetMeterProviderForTest(provider)

	ctx := context.Background()
	c, err := PolicyMeter("core").Int64Counter("gnmi.test_total")
	require.NoError(t, err)
	c.Add(ctx, 1)

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(ctx, &rm))
	require.Len(t, rm.ScopeMetrics, 1)
	attrs := rm.ScopeMetrics[0].Scope.Attributes
	v, ok := attrs.Value("orb.policy.name")
	require.True(t, ok)
	assert.Equal(t, "core", v.AsString())
	_, legacy := attrs.Value("policy_name")
	assert.False(t, legacy, "the earlier scope key is not set")
}

// A policy's meter is the process scope with the policy named as an
// instrumentation attribute, so the SDK exports one ScopeMetrics per policy
// and the datapoints never repeat the policy.
func TestPolicyMeter_ExportsOneScopePerPolicy(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	SetMeterProviderForTest(provider)

	ctx := context.Background()
	a, err := PolicyMeter("core").Int64Counter("gnmi.test_total")
	require.NoError(t, err)
	b, err := PolicyMeter("edge").Int64Counter("gnmi.test_total")
	require.NoError(t, err)
	a.Add(ctx, 1)
	b.Add(ctx, 2)

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(ctx, &rm))
	got := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		assert.Equal(t, "gnmi-telemetry", sm.Scope.Name)
		policy, ok := sm.Scope.Attributes.Value(attribute.Key(PolicyNameAttribute))
		require.True(t, ok, "every policy scope names its policy")
		for _, m := range sm.Metrics {
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				assert.Equal(t, 0, dp.Attributes.Len(), "the policy is on the scope, not the datapoint")
				got[policy.AsString()] = dp.Value
			}
		}
	}
	assert.Equal(t, map[string]int64{"core": 1, "edge": 2}, got)
}

// The provider caches meters by scope, so the same policy always gets the
// same meter and a second registration on it needs no cache of ours.
func TestPolicyMeter_SamePolicySameMeter(t *testing.T) {
	ResetMeter()
	t.Cleanup(ResetMeter)
	provider := sdkmetric.NewMeterProvider()
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	SetMeterProviderForTest(provider)

	assert.Same(t, PolicyMeter("core"), PolicyMeter("core"))
	assert.NotSame(t, PolicyMeter("core"), PolicyMeter("edge"))
}

// With export disabled there is no provider, and a nil meter is how every
// caller learns to register nothing.
func TestPolicyMeter_NilWithoutExport(t *testing.T) {
	ResetMeter()
	assert.Nil(t, PolicyMeter("core"))
	assert.Nil(t, GetMeter())
}

// The test hook installs a provider, so the plain meter, the health
// counters and the policy meters all come from it, and ResetMeter takes
// them away.
func TestSetMeterProviderForTest_WiresBothMeters(t *testing.T) {
	ResetMeter()
	provider := sdkmetric.NewMeterProvider()
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	SetMeterProviderForTest(provider)
	assert.NotNil(t, GetMeter())
	assert.NotNil(t, PolicyMeter("core"))

	ResetMeter()
	assert.Nil(t, GetMeter())
	assert.Nil(t, PolicyMeter("core"))
}
