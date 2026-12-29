package metrics

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	otlpmetric "go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// TestEndpointOption_DialsTheHostTheEndpointNames pins that an endpoint reaches
// the host it names, with a scheme, grpc:// as the agent's docs write it, or
// as a bare host:port.
func TestEndpointOption_DialsTheHostTheEndpointNames(t *testing.T) {
	for _, prefix := range []string{"grpc://", "GRPC://", "grpcs://", "tcp://", "http://", ""} {
		t.Run("prefix="+prefix, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			t.Cleanup(func() { _ = ln.Close() })
			accepted := make(chan struct{}, 1)
			go func() {
				if conn, err := ln.Accept(); err == nil {
					accepted <- struct{}{}
					_ = conn.Close()
				}
			}()

			exp, err := otlpmetric.New(context.Background(),
				endpointOption(prefix+ln.Addr().String()),
				otlpmetric.WithInsecure(),
				otlpmetric.WithRetry(otlpmetric.RetryConfig{Enabled: false}))
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			exported := make(chan struct{})
			go func() {
				defer close(exported)
				_ = exp.Export(ctx, &metricdata.ResourceMetrics{})
			}()
			t.Cleanup(func() {
				cancel()
				<-exported
				_ = exp.Shutdown(context.Background())
			})

			select {
			case <-accepted:
			case <-time.After(2 * time.Second):
				t.Fatalf("%q did not dial %s", prefix+ln.Addr().String(), ln.Addr())
			}
		})
	}
}
