package otlpbridge

import (
	"context"

	"github.com/netboxlabs/orb-agent/agent/backend"
)

// Publisher abstracts message publication to a transport (e.g., MQTT).
// Implementations must be safe for concurrent use by multiple goroutines.
type Publisher interface {
	// Publish sends payload to topic. A non-empty contentType names the
	// payload's encoding, sent as the MQTT 5 Content Type property.
	Publish(ctx context.Context, topic string, payload []byte, contentType string) error
}

// Encoder abstracts protobuf message encoding strategies.
// Implementations convert protobuf messages to wire-ready bytes.
type Encoder interface {
	Marshal(msg ProtoMessage) ([]byte, error)
	// ContentType names the encoding, for consumers to choose a decoder by.
	ContentType() string
}

// ProtoMessage is the minimal interface satisfied by protobuf messages.
// Using an interface avoids importing protobuf types in this file.
type ProtoMessage interface {
	Reset()
	String() string
	ProtoMessage()
}

// BridgeConfig holds runtime configuration for the OTLP → MQTT bridge.
type BridgeConfig struct {
	ListenAddr     string // OTLP/gRPC listen address (always started)
	HTTPListenAddr string // OTLP/HTTP listen address; empty disables the HTTP listener
	Encoding       string // "protobuf" | "json"
	// MetricsEncoding encodes metrics bound for the telemetry topic; empty
	// uses Encoding. Metrics marked as Diode data go to the ingest topic in
	// Encoding, as logs do.
	MetricsEncoding string // "protobuf" (or "proto") | "json" | ""
	MaxPendingQueue int    // max queued messages before MQTT is ready; 0 = default (1000)
	// MaxMessageBytes caps the payload of one published message; 0 = default
	// (4 MiB). A metrics export over it is split into messages under it; a
	// forwarded log over it is dropped and counted. The broker's own maximum
	// packet size lowers the cap when it is smaller. A logs export of Diode
	// data is held to the broker's limit and MaxPendingBytes instead
	// (ingestCap).
	MaxMessageBytes int
	// MaxPendingBytes bounds the payload bytes the pending queue holds; 0 =
	// default (64 MiB). Past it an export is refused with ResourceExhausted
	// and a retry delay, as past MaxPendingQueue.
	MaxPendingBytes int64
	// ForwardLogs publishes logs that are not Diode data, such as the agent's
	// own log, to the telemetry topic. Off, the bridge answers them as
	// accepted, publishes nothing and counts them as no_pipeline: the
	// platform keeps no logs today. Traces are never published.
	ForwardLogs bool
	// AgentVersion is the agent's version, which orb_agent_up carries.
	AgentVersion string
	// BackendState is the state of the agent's backends, which the bridge
	// publishes for each telemetry policy; nil publishes none.
	BackendState backend.StateRetriever
}
