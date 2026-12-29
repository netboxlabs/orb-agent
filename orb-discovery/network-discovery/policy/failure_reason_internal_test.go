package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"testing"
	"time"

	"github.com/Ullaakut/nmap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/netboxlabs/orb-agent/orb-discovery/network-discovery/config"
)

func TestScanFailureReason(t *testing.T) {
	live := context.Background()
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want string
	}{
		{"nmap timeout", live, nmap.ErrScanTimeout, "timeout"},
		{"deadline passed", expired, errors.New("signal: killed"), "timeout"},
		{"requires root", live, nmap.ErrRequiresRoot, "requires_root"},
		{"wrapped requires root", live, fmt.Errorf("ipv4 scan: %w", nmap.ErrRequiresRoot), "requires_root"},
		{"nmap not installed", live, nmap.ErrNmapNotInstalled, "nmap_not_installed"},
		{"resolve name", live, nmap.ErrResolveName, "resolve_name"},
		{"parse output", live, nmap.ErrParseOutput, "parse_output"},
		{"out of memory", live, nmap.ErrMallocFailed, "out_of_memory"},
		{"anything else", live, errors.New("exit status 1"), "scan_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, scanFailureReason(tc.ctx, tc.err))
		})
	}
}

func TestSetupFailureReason(t *testing.T) {
	assert.Equal(t, "nmap_not_installed", setupFailureReason(nmap.ErrNmapNotInstalled))
	assert.Equal(t, "scanner_setup", setupFailureReason(errors.New("bad option")))
}

// attrValues returns the value of key on the counter name once per count,
// sorted: a reason counted twice appears twice.
func attrValues(t *testing.T, reader *sdkmetric.ManualReader, name, key string) []string {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	var out []string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				v, _ := dp.Attributes.Value(attribute.Key(key))
				for range dp.Value {
					out = append(out, v.AsString())
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// gaugePoints returns the values recorded on the integer gauge named name.
func gaugePoints(t *testing.T, reader *sdkmetric.ManualReader, name string) []int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	var out []int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			for _, dp := range m.Data.(metricdata.Gauge[int64]).DataPoints {
				out = append(out, dp.Value)
			}
		}
	}
	return out
}

func TestFailedScanRecordsNoDiscoveredHosts(t *testing.T) {
	fakeNmap(t, "echo 'Failed to open device eth0' >&2\nexit 1")
	reader := useTestMeter(t)

	runPolicyOnce(t, &fakeClient{}, RunStatusFailed)

	assert.Empty(t, gaugePoints(t, reader, "discovered_hosts"), "a scan that found nothing recorded no host count")
}

// runPolicyOnce runs scanPolicy once against the fake nmap already on PATH
// and waits for its run to reach status.
func runPolicyOnce(t *testing.T, client *fakeClient, status RunStatus) *Run {
	t.Helper()
	return runOnce(t, scanPolicy(), client, nil, status)
}

// runOnce runs policy once against the fake nmap already on PATH, logging to
// logs when it is set, and waits for its run to reach status.
func runOnce(t *testing.T, policy config.Policy, client *fakeClient, logs *logBuffer, status RunStatus) *Run {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	if logs != nil {
		logger = logs.logger()
	}
	store := NewRunStore()
	r, err := NewRunner(context.Background(), logger, "p1", policy, client, store)
	require.NoError(t, err)
	r.Start()
	t.Cleanup(func() { _ = r.Stop() })
	return waitForRun(t, store, "p1", status)
}

func TestIngestFailureCountsAsAFailedDiscovery(t *testing.T) {
	fakeNmap(t, oneHostNmap)
	reader := useTestMeter(t)

	runPolicyOnce(t, &fakeClient{err: errors.New("ingest refused")}, RunStatusFailed)

	assert.Equal(t, []string{"ingest"}, attrValues(t, reader, "discovery_failure", "error"))
	assert.Zero(t, sumOf(t, reader, "discovery_success"), "a run whose ingest failed counted as a success")
}

func TestScanFailureIsCountedWithItsReason(t *testing.T) {
	fakeNmap(t, "echo 'You requested a scan type which requires root privileges.' >&2\nexit 1")
	reader := useTestMeter(t)

	runPolicyOnce(t, &fakeClient{}, RunStatusFailed)

	assert.Equal(t, []string{"requires_root"}, attrValues(t, reader, "discovery_failure", "error"))
	assert.Zero(t, sumOf(t, reader, "discovery_success"))
}

func TestSuccessIsCountedAfterTheIngest(t *testing.T) {
	fakeNmap(t, oneHostNmap)
	reader := useTestMeter(t)
	client := &fakeClient{}

	runPolicyOnce(t, client, RunStatusCompleted)

	assert.Equal(t, int64(1), sumOf(t, reader, "discovery_success"))
	assert.Zero(t, sumOf(t, reader, "discovery_failure"))
	assert.Len(t, client.entities(), 1)
}

func TestRunWithNoHostsCountsASuccess(t *testing.T) {
	fakeNmap(t, noHostsNmap)
	reader := useTestMeter(t)

	runPolicyOnce(t, &fakeClient{}, RunStatusCompleted)

	assert.Equal(t, int64(1), sumOf(t, reader, "discovery_success"))
	assert.Zero(t, sumOf(t, reader, "discovery_failure"))
}
