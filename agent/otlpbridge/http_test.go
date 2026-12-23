package otlpbridge

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	collectorlogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	collectormetrics "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	collectortrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	logsv1 "go.opentelemetry.io/proto/otlp/logs/v1"
	metricsv1 "go.opentelemetry.io/proto/otlp/metrics/v1"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// startHTTPBridge starts a bridge with only the HTTP listener enabled (gRPC on
// an ephemeral port too, since Start always binds it) and returns its base URL.
func startHTTPBridge(t *testing.T, encoding string) (*BridgeServer, *fakePublisher, string) {
	t.Helper()
	return startHTTPBridgeConfig(t, BridgeConfig{Encoding: encoding})
}

// startHTTPBridgeConfig is startHTTPBridge with the bridge's encodings set by
// cfg; its listen addresses are always ephemeral loopback ones.
func startHTTPBridgeConfig(t *testing.T, cfg BridgeConfig) (*BridgeServer, *fakePublisher, string) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	cfg.ListenAddr, cfg.HTTPListenAddr = ":0", "127.0.0.1:0"
	bridge, err := NewBridgeServer(cfg, nil, logger)
	require.NoError(t, err)
	bridge.initialBackoff = 5 * time.Millisecond
	fp := &fakePublisher{}
	bridge.SetPublisher(withoutHealth(fp))
	bridge.SetIngestTopic("ingest")
	bridge.SetTelemetryTopic("telemetry")
	require.NoError(t, bridge.Start(context.Background()))
	t.Cleanup(func() { _ = bridge.Stop(context.Background()) })
	require.NotNil(t, bridge.httpListener, "HTTP listener must be bound when HTTPListenAddr is set")
	return bridge, fp, "http://" + bridge.httpListener.Addr().String()
}

func metricsRequest() *collectormetrics.ExportMetricsServiceRequest {
	return &collectormetrics.ExportMetricsServiceRequest{
		ResourceMetrics: []*metricsv1.ResourceMetrics{{
			ScopeMetrics: []*metricsv1.ScopeMetrics{{
				Metrics: []*metricsv1.Metric{{Name: "dns_wire_packets_total"}},
			}},
		}},
	}
}

// postResult is an HTTP response with its body already read and closed.
type postResult struct {
	status      int
	contentType string
	retryAfter  string
	body        []byte
}

func postBody(t *testing.T, url, contentType string, body []byte) postResult {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return postResult{status: resp.StatusCode, contentType: resp.Header.Get("Content-Type"), retryAfter: resp.Header.Get("Retry-After"), body: respBody}
}

func waitForPayload(t *testing.T, fp *fakePublisher) {
	t.Helper()
	require.Eventually(t, func() bool { return fp.getPayload() != nil }, 2*time.Second, 5*time.Millisecond)
}

func TestHTTP_MetricsProtobuf_PublishesToTelemetry(t *testing.T) {
	_, fp, base := startHTTPBridge(t, "json")
	body, err := proto.Marshal(metricsRequest())
	require.NoError(t, err)

	resp := postBody(t, base+"/v1/metrics", "application/x-protobuf", body)

	assert.Equal(t, http.StatusOK, resp.status)
	assert.Equal(t, "application/x-protobuf", resp.contentType)
	var out collectormetrics.ExportMetricsServiceResponse
	require.NoError(t, proto.Unmarshal(resp.body, &out), "response must be a valid ExportMetricsServiceResponse")

	waitForPayload(t, fp)
	assert.Equal(t, "telemetry", fp.getTopic())
	// The bridge re-encodes with its own encoder (JSON here), exactly like the gRPC path.
	var published collectormetrics.ExportMetricsServiceRequest
	require.NoError(t, protojson.Unmarshal(fp.getPayload(), &published))
	assert.Equal(t, "dns_wire_packets_total", published.ResourceMetrics[0].ScopeMetrics[0].Metrics[0].Name)
}

// pktvisor exports OTLP/HTTP, as protobuf or as JSON. With the fleet
// encodings its metrics reach MQTT as protobuf, with the content type the
// telemetry enricher decodes them by, either way.
func TestHTTP_FleetEncodings_MetricsArePublishedAsProtobuf(t *testing.T) {
	for name, tc := range map[string]struct {
		contentType string
		marshal     func(proto.Message) ([]byte, error)
	}{
		"protobuf body": {"application/x-protobuf", proto.Marshal},
		"JSON body":     {"application/json", protojson.Marshal},
	} {
		t.Run(name, func(t *testing.T) {
			_, fp, base := startHTTPBridgeConfig(t, BridgeConfig{Encoding: "json", MetricsEncoding: "protobuf"})
			body, err := tc.marshal(metricsRequest())
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, postBody(t, base+"/v1/metrics", tc.contentType, body).status)

			waitForPayload(t, fp)
			assert.Equal(t, ContentTypeProtobuf, fp.getContentType())
			var published collectormetrics.ExportMetricsServiceRequest
			require.NoError(t, proto.Unmarshal(fp.getPayload(), &published))
			assert.Equal(t, "dns_wire_packets_total", published.ResourceMetrics[0].ScopeMetrics[0].Metrics[0].Name)
		})
	}
}

func TestHTTP_MetricsJSON_PublishesToTelemetry(t *testing.T) {
	_, fp, base := startHTTPBridge(t, "protobuf")
	body, err := protojson.Marshal(metricsRequest())
	require.NoError(t, err)

	resp := postBody(t, base+"/v1/metrics", "application/json", body)

	assert.Equal(t, http.StatusOK, resp.status)
	assert.Equal(t, "application/json", resp.contentType)
	assert.True(t, json.Valid(resp.body), "response body must be JSON: %q", resp.body)
	waitForPayload(t, fp)
	assert.Equal(t, "telemetry", fp.getTopic())
	var published collectormetrics.ExportMetricsServiceRequest
	require.NoError(t, proto.Unmarshal(fp.getPayload(), &published))
	assert.Equal(t, "dns_wire_packets_total", published.ResourceMetrics[0].ScopeMetrics[0].Metrics[0].Name)
}

func TestHTTP_MetricsWithDiodeAttribute_PublishesToIngest(t *testing.T) {
	_, fp, base := startHTTPBridge(t, "json")
	req := metricsRequest()
	req.ResourceMetrics[0].Resource = diodeResource()
	body, err := proto.Marshal(req)
	require.NoError(t, err)

	resp := postBody(t, base+"/v1/metrics", "application/x-protobuf", body)

	assert.Equal(t, http.StatusOK, resp.status)
	waitForPayload(t, fp)
	assert.Equal(t, "ingest", fp.getTopic())
}

// Over HTTP, forwarded logs go to the telemetry topic, and traces are
// answered 200 and not published.
func TestHTTP_LogsAndTraces_Accepted(t *testing.T) {
	bridge, fp, base := startHTTPBridgeConfig(t, BridgeConfig{Encoding: "json", ForwardLogs: true})

	logs := &collectorlogs.ExportLogsServiceRequest{ResourceLogs: []*logsv1.ResourceLogs{{
		ScopeLogs: []*logsv1.ScopeLogs{{LogRecords: []*logsv1.LogRecord{{}}}},
	}}}
	body, err := proto.Marshal(logs)
	require.NoError(t, err)
	resp := postBody(t, base+"/v1/logs", "application/x-protobuf", body)
	assert.Equal(t, http.StatusOK, resp.status)
	waitForPayload(t, fp)
	assert.Equal(t, "telemetry", fp.getTopic())

	fp.mu.Lock()
	fp.payload = nil
	fp.mu.Unlock()

	traces := &collectortrace.ExportTraceServiceRequest{ResourceSpans: []*tracev1.ResourceSpans{{
		Resource:   diodeResource(),
		ScopeSpans: []*tracev1.ScopeSpans{{Spans: []*tracev1.Span{{Name: "s"}}}},
	}}}
	body, err = proto.Marshal(traces)
	require.NoError(t, err)
	resp = postBody(t, base+"/v1/traces", "application/x-protobuf", body)
	assert.Equal(t, http.StatusOK, resp.status)
	assert.Equal(t, int64(1), bridge.dropped.total(signalTraces, reasonNoPipeline))
	assert.Nil(t, fp.getPayload(), "traces are not published")
}

func TestHTTP_GzipBodyAccepted(t *testing.T) {
	_, fp, base := startHTTPBridge(t, "json")
	raw, err := proto.Marshal(metricsRequest())
	require.NoError(t, err)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err = zw.Write(raw)
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	req, err := http.NewRequest(http.MethodPost, base+"/v1/metrics", &buf)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	waitForPayload(t, fp)
}

// blockingPublisher parks the writer goroutine inside Publish until released,
// so a test can pin the queue in a known state without scheduling assumptions.
type blockingPublisher struct {
	entered chan struct{}
	release chan struct{}
}

func (b *blockingPublisher) Publish(ctx context.Context, _ string, _ []byte, _ string) error {
	select {
	case b.entered <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return nil
}

func TestHTTP_QueueFull_Returns429WithRetryAfter(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	bridge, err := NewBridgeServer(BridgeConfig{ListenAddr: ":0", HTTPListenAddr: "127.0.0.1:0", Encoding: "json", MaxPendingQueue: 1}, nil, logger)
	require.NoError(t, err)
	pub := &blockingPublisher{entered: make(chan struct{}, 1), release: make(chan struct{})}
	bridge.SetPublisher(pub)
	bridge.SetTelemetryTopic("telemetry")
	// Keep the agent's own first sample out of the single-slot queue.
	<-bridge.connected
	require.NoError(t, bridge.Start(context.Background()))
	t.Cleanup(func() {
		close(pub.release)
		_ = bridge.Stop(context.Background())
	})
	base := "http://" + bridge.httpListener.Addr().String()

	// Message 1: the writer picks it up and parks inside Publish.
	require.NoError(t, bridge.Enqueue(context.Background(), false, []byte("one"), "application/json"))
	select {
	case <-pub.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("writer never entered Publish")
	}
	// Message 2 fills the single-slot queue.
	require.NoError(t, bridge.Enqueue(context.Background(), false, []byte("two"), "application/json"))

	// Message 3 over HTTP must be refused with a retryable status.
	body, err := proto.Marshal(metricsRequest())
	require.NoError(t, err)
	resp := postBody(t, base+"/v1/metrics", "application/x-protobuf", body)
	assert.Equal(t, http.StatusTooManyRequests, resp.status)
	assert.Equal(t, "5", resp.retryAfter, "the same delay a gRPC refusal's RetryInfo asks for")
	assert.Contains(t, string(resp.body), "queue is full")
}

func TestHTTP_BadRequests(t *testing.T) {
	_, _, base := startHTTPBridge(t, "json")
	good, err := proto.Marshal(metricsRequest())
	require.NoError(t, err)

	cases := []struct {
		name        string
		method      string
		path        string
		contentType string
		body        []byte
		want        int
	}{
		{"wrong method", http.MethodGet, "/v1/metrics", "application/x-protobuf", nil, http.StatusMethodNotAllowed},
		{"trailing slash", http.MethodPost, "/v1/metrics/", "application/x-protobuf", good, http.StatusNotFound},
		{"missing content type", http.MethodPost, "/v1/metrics", "", good, http.StatusUnsupportedMediaType},
		{"json with charset parameter", http.MethodPost, "/v1/metrics", "application/json; charset=utf-8", []byte(`{"resourceMetrics":[]}`), http.StatusOK},
		{"empty body is a valid empty export", http.MethodPost, "/v1/metrics", "application/x-protobuf", nil, http.StatusOK},
		{"unknown path", http.MethodPost, "/v1/profiles", "application/x-protobuf", good, http.StatusNotFound},
		{"unsupported content type", http.MethodPost, "/v1/metrics", "text/plain", good, http.StatusUnsupportedMediaType},
		{"undecodable protobuf", http.MethodPost, "/v1/metrics", "application/x-protobuf", []byte{0xff, 0xff, 0xff}, http.StatusBadRequest},
		{"undecodable json", http.MethodPost, "/v1/metrics", "application/json", []byte("{not json"), http.StatusBadRequest},
	}
	cases = append(cases, struct {
		name        string
		method      string
		path        string
		contentType string
		body        []byte
		want        int
	}{"unsupported content encoding", http.MethodPost, "/v1/metrics", "application/x-protobuf", good, http.StatusUnsupportedMediaType})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, base+tc.path, bytes.NewReader(tc.body))
			require.NoError(t, err)
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			if tc.name == "unsupported content encoding" {
				req.Header.Set("Content-Encoding", "zstd")
			}
			resp, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			assert.Equal(t, tc.want, resp.StatusCode)
			if tc.want == http.StatusMethodNotAllowed {
				assert.Equal(t, http.MethodPost, resp.Header.Get("Allow"))
			}
		})
	}
}

func TestHTTP_OversizedBody_Returns413(t *testing.T) {
	_, _, base := startHTTPBridge(t, "json")
	body := []byte(strings.Repeat("x", int(maxHTTPBodyBytes)+1))
	resp := postBody(t, base+"/v1/metrics", "application/x-protobuf", body)
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.status)
}

func TestHTTP_DisabledWhenAddrEmpty(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	bridge, err := NewBridgeServer(BridgeConfig{ListenAddr: ":0", Encoding: "json"}, nil, logger)
	require.NoError(t, err)
	require.NoError(t, bridge.Start(context.Background()))
	t.Cleanup(func() { _ = bridge.Stop(context.Background()) })
	assert.Nil(t, bridge.httpListener)
	assert.Nil(t, bridge.httpServer)
}

func TestHTTP_PortInUse_StartFails(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = blocker.Close() }()

	bridge, err := NewBridgeServer(BridgeConfig{ListenAddr: ":0", HTTPListenAddr: blocker.Addr().String(), Encoding: "json"}, nil, logger)
	require.NoError(t, err)
	err = bridge.Start(context.Background())
	_ = bridge.Stop(context.Background())

	require.Error(t, err)
	assert.Contains(t, err.Error(), fmt.Sprintf("%d", blocker.Addr().(*net.TCPAddr).Port))
	assert.Contains(t, err.Error(), "port may be in use")
}

func TestHTTP_StopIsGraceful(t *testing.T) {
	bridge, _, base := startHTTPBridge(t, "json")
	require.NoError(t, bridge.Stop(context.Background()))
	_, err := http.Get(base + "/v1/metrics") //nolint:bodyclose // connection is refused, no body
	require.Error(t, err, "listener must be closed after Stop")
}
