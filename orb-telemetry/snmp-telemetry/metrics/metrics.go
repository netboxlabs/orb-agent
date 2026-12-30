package metrics

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otlpmetric "go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"google.golang.org/grpc/credentials"

	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/config"
)

// scopeName names the instrumentation scope every meter of this process
// belongs to. A policy's meter carries it too, distinguished by the
// PolicyNameAttribute on the scope rather than by a different name.
const scopeName = "snmp-telemetry"

// PolicyNameAttribute is the instrumentation-scope attribute naming the
// policy whose series a ScopeMetrics holds. The agent's OTLP bridge reads it
// to stamp the policy's id and backend on the scope, so a new key must be
// read by the bridge before this backend sends it. Earlier releases used
// policy_name; the bridge still reads it.
const PolicyNameAttribute = "orb.policy.name"

// Global variables for meter and cache
var (
	meterProvider *sdkmetric.MeterProvider
	// exportGate is the pollExporter in front of the OTLP exporter, kept so
	// Shutdown can lift its idle bound ahead of the provider's last export.
	exportGate *pollExporter
	// provider is where meters come from: the SDK provider above once
	// SetupMetricsExport ran, or whatever a test installed. It is nil while
	// export is disabled, and every Get*/PolicyMeter answers nil then.
	provider           metric.MeterProvider
	meter              metric.Meter
	cacheLock          sync.Mutex
	counterCache       = map[string]metric.Int64Counter{}
	upDownCounterCache = map[string]metric.Int64UpDownCounter{}
	histogramCache     = map[string]metric.Float64Histogram{}
	gaugeCache         = map[string]metric.Int64Gauge{}
	logger             *slog.Logger
)

// CardinalityLimit bounds the attribute sets one instrument may hold before
// the SDK folds new ones into a single overflow bucket. The default is 2000
// and, once reached, every later series including a genuine device's first
// trap lands in that bucket for the life of the process. Ten thousand
// accommodates a few hundred trapping devices each sending a dozen kinds,
// five times the default, and stays well below where one OTLP export payload
// becomes a problem. Trap series are bounded above by registered addresses
// times the closed trap name set times three versions; the README says that a
// policy naming a whole /16 whose every host sends every kind is past this.
// Exported so the trap tally can bound its own map at the same number and
// never hand the SDK a series it would fold.
const CardinalityLimit = 10000

// providerOptions is everything the meter provider is configured with beside
// its reader. It is a function rather than a literal in SetupMetricsExport so
// a test can build a provider configured exactly the way this process
// configures its own, over a manual reader, with no OTLP endpoint to export
// to: the limit only matters for what it does to an instrument, and that is
// only observable through a provider that has it.
func providerOptions() []sdkmetric.Option {
	return []sdkmetric.Option{sdkmetric.WithCardinalityLimit(CardinalityLimit)}
}

// endpointOptions returns the otlpmetricgrpc options for the configured
// endpoint: where to connect, and whether that connection is plaintext.
//
// A bare host:port is not a valid URL, so WithEndpointURL would misparse or
// silently reject it; use WithEndpoint for that case and reserve
// WithEndpointURL for http and https URLs.
//
// Transport security follows the scheme. A bare host:port carries none and
// means plaintext, matching how the agent normalizes the same value for its
// own OTLP exporters. Applying the insecure option unconditionally would
// override the scheme, send plaintext to a collector expecting TLS, and fail
// every export.
func endpointOptions(endpoint string) []otlpmetric.Option {
	if !strings.Contains(endpoint, "://") {
		// WithEndpoint expects a bare host:port and passes a trailing slash
		// through unnormalized, so strip it.
		return []otlpmetric.Option{
			otlpmetric.WithEndpoint(strings.TrimRight(endpoint, "/")),
			otlpmetric.WithInsecure(),
		}
	}

	// WithEndpointURL reads http and https alone: it hands any other URL to
	// gRPC whole, as its dial target, and gRPC has no resolver for grpc,
	// grpcs or most other schemes, so nothing would connect. A URL with a host
	// passes the host instead: grpcs with the credentials the SDK uses by
	// default, verified against the host's root CAs, and any other scheme but
	// http and https in plaintext.
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		switch strings.ToLower(u.Scheme) {
		case "http", "https":
		case "grpcs":
			return []otlpmetric.Option{otlpmetric.WithEndpoint(u.Host), otlpmetric.WithTLSCredentials(credentials.NewTLS(nil))}
		default:
			return []otlpmetric.Option{otlpmetric.WithEndpoint(u.Host), otlpmetric.WithInsecure()}
		}
	}
	return []otlpmetric.Option{otlpmetric.WithEndpointURL(endpoint)}
}

// SetupMetricsExport configures the OTLP metrics exporter with a periodic reader.
//
// The reader collects every exportPeriodSeconds, but a poll's values are
// exported once, by the first collection after the poll: the collector
// observes a device's points only until a collection has taken them. So the
// period is the longest a poll's values wait before they are sent, not how
// often they are sent again, and an export carrying no policy's series is
// sent at most once per IdleExportInterval (pollExporter).
//
// A non-positive export period is refused rather than corrected. The SDK's
// WithInterval discards such a value and leaves the reader on its own 60
// second default, so the period this flag documents never applies and the
// startup line reports a cadence nothing exports at. Refusing it reports the
// value while there is still a caller to report it to.
//
// A period past config.MaxDurationSeconds is refused for the mirror reason.
// The seconds are multiplied by time.Second below, and above the representable
// range that multiply wraps to a small value, so a huge period would pass the
// check above and then configure a near-continuous export loop under a startup
// line reporting the huge number. The bound is applied here rather than at the
// flag because this is where the multiply happens, which is the same place the
// policy fields are bounded, and it is the only caller-facing point a value
// reaching this function has to pass.
func SetupMetricsExport(ctx context.Context, logg *slog.Logger, endpoint string, exportPeriodSeconds int) error {
	if endpoint == "" {
		logg.Info("No metrics endpoint provided, metrics collection is disabled")
		return nil
	}
	if exportPeriodSeconds <= 0 {
		return fmt.Errorf("otel export period must be greater than 0 seconds, got %d", exportPeriodSeconds)
	}
	if exportPeriodSeconds > config.MaxDurationSeconds {
		return fmt.Errorf("otel export period must be at most %d seconds, got %d",
			config.MaxDurationSeconds, exportPeriodSeconds)
	}

	exporter, err := otlpmetric.New(ctx, endpointOptions(endpoint)...)
	if err != nil {
		return fmt.Errorf("failed to create OTLP exporter: %w", err)
	}

	// One export carries every policy, so one string that is not UTF-8 would
	// fail the whole request: the wrapper repairs it first. An export with no
	// policy's series is dropped before it is repaired.
	exportGate = newPollExporter(newValidUTF8Exporter(exporter, logg))
	reader := sdkmetric.NewPeriodicReader(exportGate,
		sdkmetric.WithInterval(time.Duration(exportPeriodSeconds)*time.Second),
	)
	meterProvider = sdkmetric.NewMeterProvider(append(providerOptions(), sdkmetric.WithReader(reader))...)
	otel.SetMeterProvider(meterProvider)
	provider = meterProvider
	meter = provider.Meter(scopeName)
	logger = logg
	return nil
}

// GetCounter returns a cached counter or creates a new one if not exists.
func GetCounter(name string, description string) metric.Int64Counter {
	if meter == nil {
		return nil
	}
	cacheLock.Lock()
	defer cacheLock.Unlock()

	if c, ok := counterCache[name]; ok {
		return c
	}

	c, err := meter.Int64Counter(name, metric.WithDescription(description))
	if err != nil {
		logger.Error("Error creating counter", "name", name, "error", err)
		return nil
	}
	counterCache[name] = c
	return c
}

// GetUpDownCounter returns a cached updown counter or creates a new one if not exists.
func GetUpDownCounter(name string, description string) metric.Int64UpDownCounter {
	if meter == nil {
		return nil
	}
	cacheLock.Lock()
	defer cacheLock.Unlock()

	if c, ok := upDownCounterCache[name]; ok {
		return c
	}
	c, err := meter.Int64UpDownCounter(name, metric.WithDescription(description))
	if err != nil {
		logger.Error("Error creating updown counter", "name", name, "error", err)
		return nil
	}
	upDownCounterCache[name] = c
	return c
}

// GetHistogram returns a cached histogram or creates a new one if not exists.
func GetHistogram(name string, description string) metric.Float64Histogram {
	if meter == nil {
		return nil
	}
	cacheLock.Lock()
	defer cacheLock.Unlock()

	if h, ok := histogramCache[name]; ok {
		return h
	}
	h, err := meter.Float64Histogram(name, metric.WithDescription(description))
	if err != nil {
		logger.Error("Error creating histogram", "name", name, "error", err)
		return nil
	}
	histogramCache[name] = h
	return h
}

// GetGauge returns a cached gauge or creates a new one if not exists.
func GetGauge(name string, description string) metric.Int64Gauge {
	if meter == nil {
		return nil
	}
	cacheLock.Lock()
	defer cacheLock.Unlock()

	if g, ok := gaugeCache[name]; ok {
		return g
	}
	g, err := meter.Int64Gauge(name, metric.WithDescription(description))
	if err != nil {
		logger.Error("Error creating gauge", "name", name, "error", err)
		return nil
	}
	gaugeCache[name] = g
	return g
}

// GetMeter returns the global meter, or nil if metrics are not configured.
func GetMeter() metric.Meter {
	return meter
}

// PolicyMeter returns the meter every series of policyName is exported
// under: the process scope with orb.policy.name=policyName as an
// instrumentation attribute. The SDK exports one ScopeMetrics per distinct
// scope, so a policy's series arrive grouped under its name and no
// datapoint has to repeat it. It is nil when export is disabled. The
// provider caches meters by scope, so calling this per registration is a
// lookup and needs no cache here; that cache, and the instrument and
// aggregator each metric name registers into it, is held for the life of the
// process with no eviction, so it grows with the number of distinct policy
// names ever seen, not the number active at once, and only a process
// restart clears it.
func PolicyMeter(policyName string) metric.Meter {
	if provider == nil {
		return nil
	}
	return provider.Meter(scopeName,
		metric.WithInstrumentationAttributes(attribute.String(PolicyNameAttribute, policyName)))
}

// ResetMeter resets the provider and meter to nil, and every policy's count
// of failed exports to none, for testing purposes.
func ResetMeter() {
	provider = nil
	meter = nil
	exportsFailed.Lock()
	clear(exportsFailed.byPolicy)
	exportsFailed.Unlock()
}

// SetMeterProviderForTest installs a provider without an exporter, for tests
// that read instruments through a manual reader. Both the plain meter and
// the policy meters come from it. ResetMeter undoes it.
func SetMeterProviderForTest(p metric.MeterProvider) {
	provider = p
	meter = p.Meter(scopeName)
}

// Shutdown flushes and shuts down the metrics exporter. The provider's
// shutdown collects once more and exports that collection, so the process's
// counters leave with their final totals: the idle bound that holds back an
// export with no policy's series is lifted first, or a final collection
// within IdleExportInterval of the last export would be dropped.
func Shutdown(ctx context.Context) error {
	if meterProvider == nil {
		return nil
	}
	exportGate.sendAll()
	return meterProvider.Shutdown(ctx)
}
