package configmgr

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eclipse/paho.golang/autopaho"
	"github.com/eclipse/paho.golang/paho"
	"go.yaml.in/yaml/v4"

	"github.com/netboxlabs/orb-agent/agent/backend"
	"github.com/netboxlabs/orb-agent/agent/config"
	"github.com/netboxlabs/orb-agent/agent/configmgr/fleet"
	"github.com/netboxlabs/orb-agent/agent/filesmgr"
	"github.com/netboxlabs/orb-agent/agent/otlpbridge"
	"github.com/netboxlabs/orb-agent/agent/policymgr"
	"github.com/netboxlabs/orb-agent/agent/redact"
	"github.com/netboxlabs/orb-agent/agent/secretsmgr"
	"github.com/netboxlabs/orb-agent/agent/version"
)

// Compile-time check to ensure FleetConfigManager implements Manager interface
var _ Manager = (*FleetConfigManager)(nil)

// FleetConfigManager implements the Manager interface for Fleet-based configuration
type FleetConfigManager struct {
	logger           *slog.Logger
	connection       fleet.MQTTConnector
	authTokenManager *fleet.AuthTokenManager
	resetChan        chan struct{}
	reconnectChan    chan struct{}
	backendState     backend.StateRetriever
	policyManager    policymgr.PolicyManager
	otlpBridge       *otlpbridge.BridgeServer
	config           config.Config
	backends         map[string]backend.Backend
	labels           map[string]string
	configYaml       string
	// written is the agent's config as written, which the manager reports.
	written *config.Config
	// otlpBridgeGRPCPort and otlpBridgeHTTPPort are the ports the bridge
	// bound on its first start; a later start binds them again, since the
	// backends were handed them.
	otlpBridgeGRPCPort int
	otlpBridgeHTTPPort int
	// connMu is held while the reset handler or the reconnect worker replaces
	// or closes the connection, so the two, which run on goroutines of their
	// own, never do it at once. It guards connectionDetails too: whichever
	// comes second connects with the newest.
	connMu            sync.Mutex
	connectionDetails fleet.ConnectionDetails
	// tlsPolicy is how the Fleet source's skip_tls and ca_bundle say to trust
	// the token endpoint and the MQTT broker. Start sets it, before anything
	// reads it.
	tlsPolicy     fleet.TLSPolicy
	monitorCtx    context.Context
	monitorCancel context.CancelFunc
	// connCtx/connCancel control the MQTT connection lifetime independently of
	// monitorCtx. monitorCtx cancellation stops background workers; connCtx is
	// only cancelled after Disconnect() in Stop(), ensuring the heartbeat goroutine
	// can still publish the offline heartbeat while the connection is alive.
	connCtx      context.Context
	connCancel   context.CancelFunc
	connected    atomic.Bool    // true only after connection.Connect() succeeds
	goroutinesWg sync.WaitGroup // tracks goroutines started in Start(); Wait()ed in Stop() before Disconnect
	// credentialsRefused is true while Fleet's token endpoint refuses the
	// agent's credentials (401/403). The reconnect worker sets it, and retries
	// at its own pace; the token expiry monitor stays quiet meanwhile.
	credentialsRefused atomic.Bool
}

func newFleetConfigManager(logger *slog.Logger, pMgr policymgr.PolicyManager, backendState backend.StateRetriever, fm filesmgr.Manager) *FleetConfigManager {
	resetChan := make(chan struct{}, 1)
	reconnectChan := make(chan struct{}, 1)
	return &FleetConfigManager{
		logger:           logger,
		connection:       fleet.NewMQTTConnection(logger, pMgr, resetChan, reconnectChan, backendState, fm),
		authTokenManager: fleet.NewAuthTokenManager(logger),
		resetChan:        resetChan,
		reconnectChan:    reconnectChan,
		backendState:     backendState,
		policyManager:    pMgr,
	}
}

// newFleetConfigManagerWithConnection creates a FleetConfigManager with a custom connection (for testing)
func newFleetConfigManagerWithConnection(logger *slog.Logger, pMgr policymgr.PolicyManager, backendState backend.StateRetriever, conn fleet.MQTTConnector) *FleetConfigManager {
	resetChan := make(chan struct{}, 1)
	reconnectChan := make(chan struct{}, 1)
	return &FleetConfigManager{
		logger:           logger,
		connection:       conn, // Use provided connection instead of creating new one
		authTokenManager: fleet.NewAuthTokenManager(logger),
		resetChan:        resetChan,
		reconnectChan:    reconnectChan,
		backendState:     backendState,
		policyManager:    pMgr,
	}
}

// The OTLP ports, which a bridge exposed beyond loopback keeps when the
// configuration names none.
const (
	defaultOTLPBridgeGRPCPort = 4317
	defaultOTLPBridgeHTTPPort = 4318
)

// fleetOTLPBridgePort returns the port one bridge listener binds: the
// configured one; for listeners exposed beyond loopback, fallback, since
// senders elsewhere have to know it; otherwise 0, for a port picked free when
// the bridge first starts, since only this agent's backends dial it.
func fleetOTLPBridgePort(configured *int, bindHost string, fallback int) int {
	if configured != nil {
		return *configured
	}
	if backend.LoopbackHost(bindHost) {
		return 0
	}
	return fallback
}

// pickOTLPBridgePort picks a port free on every address localhost resolves
// to, the name backends dial the bridge by, other than taken, the port the
// other listener binds.
func pickOTLPBridgePort(ctx context.Context, taken int) (int, error) {
	for range 3 {
		picked, err := backend.PickListenPort(ctx, "localhost")
		if err != nil {
			return 0, err
		}
		port, err := strconv.Atoi(picked)
		if err != nil {
			return 0, err
		}
		if port != taken {
			return port, nil
		}
	}
	return 0, fmt.Errorf("no free port other than %d", taken)
}

// otlpBridgePorts returns the ports the bridge listeners bind: those bound
// on its first start, which the backends were handed, or else the
// configured ones, with a free port picked for each the configuration
// leaves to the agent.
func (fleetManager *FleetConfigManager) otlpBridgePorts(ctx context.Context, cfg config.Config, bindHost string) (grpcPort, httpPort int, err error) {
	if fleetManager.otlpBridgeGRPCPort != 0 {
		return fleetManager.otlpBridgeGRPCPort, fleetManager.otlpBridgeHTTPPort, nil
	}
	fleetCfg := cfg.OrbAgent.ConfigManager.Sources.Fleet
	grpcPort = fleetOTLPBridgePort(fleetCfg.OTLPBridgeGRPCPort, bindHost, defaultOTLPBridgeGRPCPort)
	httpPort = fleetOTLPBridgePort(fleetCfg.OTLPBridgeHTTPPort, bindHost, defaultOTLPBridgeHTTPPort)
	if grpcPort == 0 {
		if grpcPort, err = pickOTLPBridgePort(ctx, httpPort); err != nil {
			return 0, 0, fmt.Errorf("pick a port for the OTLP bridge gRPC listener: %w", err)
		}
	}
	if httpPort == 0 {
		if httpPort, err = pickOTLPBridgePort(ctx, grpcPort); err != nil {
			return 0, 0, fmt.Errorf("pick a port for the OTLP bridge HTTP listener: %w", err)
		}
	}
	return grpcPort, httpPort, nil
}

// OTLPBridgePorts returns the ports the bridge listeners bound, zero before
// the bridge first starts.
func (fleetManager *FleetConfigManager) OTLPBridgePorts() (grpcPort, httpPort int) {
	return fleetManager.otlpBridgeGRPCPort, fleetManager.otlpBridgeHTTPPort
}

// defaultOTLPBridgeBindHost keeps both unauthenticated bridge listeners off the
// network unless an operator opts in with otlp_bridge_bind_host. "localhost"
// rather than a literal so the listener lands on the same address family the
// backends resolve first (127.0.0.1 on dual-stack hosts, ::1 on IPv6-only).
const defaultOTLPBridgeBindHost = "localhost"

// bridgeDialBackTimeout bounds the post-bind reachability probe.
const bridgeDialBackTimeout = 2 * time.Second

// checkBridgeReachable dials localhost:<port> the way backends will and
// reports whether it connects. Backends fail silently when the bridge is not
// where they dial (pktvisor just stops exporting), so a failure here is the
// operator's only early signal; it is logged, not fatal, because the bind
// itself succeeded and an unusual resolver setup may still work for a client
// that tries every address.
func checkBridgeReachable(ctx context.Context, listenAddr string) error {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("parse listener address %q: %w", listenAddr, err)
	}
	dialer := net.Dialer{Timeout: bridgeDialBackTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort("localhost", port))
	if err != nil {
		return err
	}
	return conn.Close()
}

// fleetOTLPBindHost returns the host both bridge listeners bind to. Backends
// always dial localhost (agent.go rewrites common.otlp.* to localhost:<port>),
// which resolves to 127.0.0.1 or ::1, so only those two loopback addresses or
// an unspecified address (all interfaces, opt-in) can work; anything else
// (including other 127/8 addresses) would listen where nothing dials and lose
// telemetry silently, so it is rejected at start-up. Empty means loopback.
func fleetOTLPBindHost(cfg config.Config) (string, error) {
	host := strings.TrimSpace(cfg.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeBindHost)
	if host == "" {
		return defaultOTLPBridgeBindHost, nil
	}
	if strings.EqualFold(host, "localhost") {
		return host, nil
	}
	ip := net.ParseIP(host)
	if ip != nil && (ip.IsUnspecified() || ip.Equal(net.IPv4(127, 0, 0, 1)) || ip.Equal(net.IPv6loopback)) {
		return host, nil
	}
	return "", fmt.Errorf("otlp_bridge_bind_host %q must be empty, an unspecified address (0.0.0.0, ::), 127.0.0.1 or ::1: backends always dial localhost", host)
}

// Bounds on the bridge's size settings. The cap has a floor under which a
// device's one scope rarely fits and every export is cut to pieces, and a
// ceiling at what the listeners receive, past which it could never apply.
// The queue bound has to hold at least one message at the cap the bridge
// uses: the one set, or its default when none is.
const (
	minOTLPBridgeMessageBytes = 64 << 10
	maxOTLPBridgeMessageBytes = 64 << 20
)

// fleetOTLPBridgeLimits reads the bridge's size settings: zero where unset,
// which the bridge fills with its defaults.
func fleetOTLPBridgeLimits(cfg config.Config) (messageBytes int, pendingBytes int64, err error) {
	fleetCfg := cfg.OrbAgent.ConfigManager.Sources.Fleet
	if fleetCfg.OTLPBridgeMaxMessageBytes != nil {
		messageBytes = *fleetCfg.OTLPBridgeMaxMessageBytes
		if messageBytes < minOTLPBridgeMessageBytes || messageBytes > maxOTLPBridgeMessageBytes {
			return 0, 0, fmt.Errorf("otlp_bridge_max_message_bytes %d must be from %d to %d", messageBytes, minOTLPBridgeMessageBytes, maxOTLPBridgeMessageBytes)
		}
	}
	if fleetCfg.OTLPBridgeMaxPendingBytes != nil {
		pendingBytes = int64(*fleetCfg.OTLPBridgeMaxPendingBytes)
		// Against the cap the bridge will use: the bridge's default when
		// the cap is unset, not the smallest cap a configuration may set.
		// A bound under it would pass here and then drop every export larger
		// than the bound as too large for the whole queue.
		effectiveMessageBytes := messageBytes
		if effectiveMessageBytes == 0 {
			effectiveMessageBytes = otlpbridge.DefaultMaxMessageBytes
		}
		if pendingBytes < int64(effectiveMessageBytes) {
			return 0, 0, fmt.Errorf("otlp_bridge_max_pending_bytes %d must hold at least one message at the cap of %d bytes: %d or more",
				pendingBytes, effectiveMessageBytes, effectiveMessageBytes)
		}
	}
	return messageBytes, pendingBytes, nil
}

// fleetOTLPBridgeConfig is the bridge the fleet config manager runs. Metrics
// for the telemetry topic go out as protobuf, about half the bytes of JSON,
// with a content type the telemetry enricher decodes them by. Logs, traces
// and everything for the ingest topic stay JSON: the enricher tells a JSON log
// from metrics by its first key, which protobuf hides, and orb-pro's OTLP
// Bridge service decodes the ingest topic as JSON only.
func fleetOTLPBridgeConfig(bindHost string, grpcPort, httpPort, messageBytes int, pendingBytes int64, forwardLogs bool) otlpbridge.BridgeConfig {
	return otlpbridge.BridgeConfig{
		ListenAddr:      net.JoinHostPort(bindHost, strconv.Itoa(grpcPort)),
		HTTPListenAddr:  net.JoinHostPort(bindHost, strconv.Itoa(httpPort)),
		Encoding:        "json",
		MetricsEncoding: "protobuf",
		MaxMessageBytes: messageBytes,
		MaxPendingBytes: pendingBytes,
		ForwardLogs:     forwardLogs,
	}
}

// StartOTLPBridge starts the local OTLP bridge (gRPC and HTTP listeners) so
// backends can export telemetry before the MQTT connection is established.
// Safe to call once; subsequent calls are no-ops when the bridge is already
// running.
func (fleetManager *FleetConfigManager) StartOTLPBridge(ctx context.Context, cfg config.Config) error {
	if fleetManager.otlpBridge != nil {
		return nil
	}

	bindHost, err := fleetOTLPBindHost(cfg)
	if err != nil {
		return err
	}
	messageBytes, pendingBytes, err := fleetOTLPBridgeLimits(cfg)
	if err != nil {
		return err
	}
	grpcPort, httpPort, err := fleetManager.otlpBridgePorts(ctx, cfg, bindHost)
	if err != nil {
		return err
	}
	bridgeConfig := fleetOTLPBridgeConfig(bindHost, grpcPort, httpPort, messageBytes, pendingBytes,
		cfg.OrbAgent.ConfigManager.Sources.Fleet.SendAgentLogs)
	bridgeConfig.AgentVersion = version.GetBuildVersion()
	bridgeConfig.BackendState = fleetManager.backendState

	fleetManager.otlpBridge, err = otlpbridge.NewBridgeServer(bridgeConfig, fleetManager.policyManager.GetRepo(), fleetManager.logger)
	if err != nil {
		return fmt.Errorf("failed to create OTLP bridge: %w", err)
	}
	if err := fleetManager.otlpBridge.Start(ctx); err != nil {
		_ = fleetManager.otlpBridge.Stop(ctx)
		fleetManager.otlpBridge = nil
		return fmt.Errorf("failed to start OTLP bridge (grpc port %d, http port %d): %w", grpcPort, httpPort, err)
	}
	fleetManager.otlpBridgeGRPCPort, fleetManager.otlpBridgeHTTPPort = grpcPort, httpPort
	fleetManager.logger.Info("OTLP bridge bound for fleet config manager", slog.Int("grpc_port", grpcPort), slog.Int("http_port", httpPort), slog.String("bind_host", bindHost))
	for name, addr := range map[string]string{"grpc": fleetManager.otlpBridge.ListenAddr(), "http": fleetManager.otlpBridge.HTTPListenAddr()} {
		if err := checkBridgeReachable(ctx, addr); err != nil {
			fleetManager.logger.Warn("OTLP bridge listener is not reachable at localhost, backends may fail to export telemetry",
				slog.String("listener", name), slog.String("bound", addr), slog.String("bind_host", bindHost), slog.String("error", err.Error()),
				slog.String("hint", "set otlp_bridge_bind_host to :: or 0.0.0.0 if localhost resolves to a different loopback family on this host"))
		}
	}
	return nil
}

// StopOTLPBridge shuts down the OTLP bridge if it was started.
func (fleetManager *FleetConfigManager) StopOTLPBridge(ctx context.Context) error {
	if fleetManager.otlpBridge == nil {
		return nil
	}
	err := fleetManager.otlpBridge.Stop(ctx)
	fleetManager.otlpBridge = nil
	return err
}

// Start initializes and starts the Fleet configuration manager
func (fleetManager *FleetConfigManager) Start(ctx context.Context, cfg config.Config, backends map[string]backend.Backend) error {
	var err error
	cfg.OrbAgent.ConfigManager.Sources.Fleet.TokenURL, err = config.ResolveEnv(cfg.OrbAgent.ConfigManager.Sources.Fleet.TokenURL)
	if err != nil {
		return err
	}
	cfg.OrbAgent.ConfigManager.Sources.Fleet.ClientID, err = config.ResolveEnv(cfg.OrbAgent.ConfigManager.Sources.Fleet.ClientID)
	if err != nil {
		return err
	}
	cfg.OrbAgent.ConfigManager.Sources.Fleet.ClientSecret, err = config.ResolveEnv(cfg.OrbAgent.ConfigManager.Sources.Fleet.ClientSecret)
	if err != nil {
		return err
	}

	cfg.OrbAgent.ConfigManager.Sources.Fleet.CABundle, err = config.ResolveEnv(cfg.OrbAgent.ConfigManager.Sources.Fleet.CABundle)
	if err != nil {
		return err
	}
	// A bundle that cannot be read, and a token URL the policy refuses, are
	// faults in the config, which no retry mends, so they fail the start here.
	fleetManager.tlsPolicy, err = fleet.NewTLSPolicy(cfg.OrbAgent.ConfigManager.Sources.Fleet.SkipTLS,
		cfg.OrbAgent.ConfigManager.Sources.Fleet.CABundle, fleetManager.logger)
	if err != nil {
		return err
	}
	if err := fleetManager.tlsPolicy.CheckTokenURL(cfg.OrbAgent.ConfigManager.Sources.Fleet.TokenURL); err != nil {
		return err
	}

	fleetManager.logger.Info("starting fleet config manager",
		"token_url", cfg.OrbAgent.ConfigManager.Sources.Fleet.TokenURL,
		"client_id", cfg.OrbAgent.ConfigManager.Sources.Fleet.ClientID)

	timeout := 30 * time.Second
	if cfg.OrbAgent.ConfigManager.Sources.Fleet.Timeout != nil && *cfg.OrbAgent.ConfigManager.Sources.Fleet.Timeout > 0 {
		timeout = time.Duration(*cfg.OrbAgent.ConfigManager.Sources.Fleet.Timeout) * time.Second
	}

	// Start OTLP bridge server early, before MQTT connection.
	// Port binding errors are local/permanent so we fail immediately.
	// The bridge may already be running when Agent.Start() called StartOTLPBridge
	// before backends were started.
	if err := fleetManager.StartOTLPBridge(ctx, cfg); err != nil {
		return err
	}

	// Create a shared cancellable context for the reconnect worker, token expiry
	// monitor, and reset handler so that Stop() can terminate all goroutines with
	// a single monitorCancel() call.
	fleetManager.monitorCtx, fleetManager.monitorCancel = context.WithCancel(context.Background())

	// connCtx is independent of monitorCtx: it controls the MQTT connection and
	// is an ancestor of the heartbeat goroutines'. It is cancelled by Stop() only after
	// Disconnect() returns, so the offline heartbeat is always sent on a live connection.
	fleetManager.connCtx, fleetManager.connCancel = context.WithCancel(context.Background())

	// Register OnReadyHook before the retry loop so it fires on the initial
	// connection, which can be up before Connect returns.
	fleetManager.connection.AddOnReadyHook(func(cm *autopaho.ConnectionManager, topics fleet.TokenResponseTopics) {
		if fleetManager.otlpBridge == nil {
			fleetManager.logger.Error("OTLP bridge not initialized, cannot bind to MQTT")
			return
		}

		// Create publisher adapter and bind to bridge. The broker's limit
		// goes first, so no message is cut to the bridge's own cap alone
		// once the topics let one through.
		pub := otlpbridge.NewCMAdapterPublisher(cm)
		brokerMax := fleetManager.connection.BrokerMaxPacketSize()
		fleetManager.otlpBridge.SetBrokerMaxPacketSize(brokerMax)
		fleetManager.otlpBridge.SetPublisher(pub)
		fleetManager.otlpBridge.SetIngestTopic(topics.Ingest)
		fleetManager.otlpBridge.SetTelemetryTopic(topics.Telemetry)
		fleetManager.logger.Info("OTLP bridge bound to Fleet MQTT",
			slog.String("ingest_topic", topics.Ingest),
			slog.String("telemetry_topic", topics.Telemetry),
			slog.Uint64("broker_max_packet_bytes", uint64(brokerMax)))
	})

	// A connection the client lost takes the bridge's publisher with it.
	// autopaho makes the next connection live before OnConnectionUp, and the
	// hook above installs that broker's limit only after the subscribe, so
	// until then a payload cut to the old broker's limit could go out over the
	// new one's and close the connection again. Without a publisher the writer
	// holds its messages, spending no retries, until the hook installs the
	// limit and then the publisher.
	fleetManager.connection.AddOnDownHook(func() {
		if fleetManager.otlpBridge != nil {
			fleetManager.otlpBridge.ClearPublisher()
		}
	})

	// Retry loop for token fetch + MQTT connect. These depend on external services
	// (token endpoint, MQTT broker) that may not be up yet at agent startup.
	// AuthError (401/403) is permanent — bad credentials won't be fixed by retrying.
	const maxStartupRetries = 0 // 0 = unlimited; agent retries until ctx is cancelled
	startupBackoff := 5 * time.Second
	const maxStartupBackoff = 2 * time.Minute
	var attempt int
	for {
		attempt++
		startupErr := fleetManager.startConnection(ctx, cfg, backends, timeout)
		if startupErr == nil {
			break
		}

		// Non-retriable: bad credentials
		var authErr *fleet.AuthError
		if errors.As(startupErr, &authErr) {
			_ = fleetManager.StopOTLPBridge(context.Background())
			return fmt.Errorf("startup aborted, credentials rejected: %w", startupErr)
		}

		if maxStartupRetries > 0 && attempt >= maxStartupRetries {
			_ = fleetManager.StopOTLPBridge(context.Background())
			return fmt.Errorf("startup failed after %d attempts: %w", attempt, startupErr)
		}

		// Defense-in-depth: tear down any lingering connection manager from the
		// failed attempt before retrying. Connect() has its own guard, but an
		// explicit teardown here ensures no leaked manager can reconnect in the
		// background. Disconnect is nil-safe.
		disconnectCtx, disconnectCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = fleetManager.connection.Disconnect(disconnectCtx, "")
		disconnectCancel()

		fleetManager.logger.Warn("startup attempt failed, retrying",
			"attempt", attempt,
			"error", startupErr,
			"retry_in", startupBackoff)

		select {
		case <-ctx.Done():
			_ = fleetManager.StopOTLPBridge(context.Background())
			return fmt.Errorf("startup cancelled: %w", ctx.Err())
		case <-time.After(startupBackoff):
		}

		startupBackoff = min(startupBackoff*2, maxStartupBackoff)
	}
	fleetManager.connected.Store(true)

	// Start goroutine to handle agent reset requests
	fleetManager.goroutinesWg.Add(1)
	go func() {
		defer fleetManager.goroutinesWg.Done()
		fleetManager.runResetHandler(timeout)
	}()

	// Start goroutine to handle reconnect requests (JWT refresh)
	fleetManager.goroutinesWg.Add(1)
	go func() {
		defer fleetManager.goroutinesWg.Done()
		fleetManager.runReconnectWorker(fleetManager.monitorCtx, timeout, 5, 5*time.Second, 2*time.Minute, 30*time.Second, 5*time.Minute)
	}()

	// Start background goroutine to monitor token expiry and trigger proactive reconnection
	fleetManager.goroutinesWg.Add(1)
	go func() {
		defer fleetManager.goroutinesWg.Done()
		fleetManager.monitorTokenExpiry()
	}()

	return nil
}

// startConnection performs the token fetch, JWT parse, topic generation, and MQTT connect.
// It is called by Start's retry loop. Transient failures (network, broker down) return a
// plain error that the caller retries; permanent failures (bad credentials) return an
// *fleet.AuthError that the caller surfaces immediately.
//
// ctx is used for short-lived startup work (token fetch, JWT parse). The MQTT connection
// itself uses fleetManager.connCtx so it outlives the startup context.
func (fleetManager *FleetConfigManager) startConnection(ctx context.Context, cfg config.Config, backends map[string]backend.Backend, timeout time.Duration) error {
	token, err := fleetManager.authTokenManager.GetToken(ctx,
		cfg.OrbAgent.ConfigManager.Sources.Fleet.TokenURL,
		fleetManager.tlsPolicy, timeout,
		cfg.OrbAgent.ConfigManager.Sources.Fleet.ClientID,
		cfg.OrbAgent.ConfigManager.Sources.Fleet.ClientSecret)
	if err != nil {
		return err
	}

	jwtClaims, err := fleet.ParseJWTClaims(token.AccessToken)
	if err != nil {
		return fmt.Errorf("failed to parse JWT claims: %w", err)
	}

	topics, err := fleet.GenerateTopicsFromTemplate(jwtClaims)
	if err != nil {
		return fmt.Errorf("failed to generate topics: %w", err)
	}

	fleetManager.logger.Info("generated topics from JWT",
		"heartbeat_topic", topics.Heartbeat,
		"capabilities_topic", topics.Capabilities,
		"inbox_topic", topics.Inbox,
		"outbox_topic", topics.Outbox,
		"otlp_topic", topics.Ingest,
		"telemetry_topic", topics.Telemetry)

	connectionDetails := fleet.ConnectionDetails{
		MQTTURL:        jwtClaims.MqttURL,
		Token:          token.AccessToken,
		TokenExpiresAt: fleetManager.authTokenManager.GetTokenExpiryTime(),
		AgentID:        jwtClaims.AgentID,
		Topics:         *topics,
		ClientID:       cfg.OrbAgent.ConfigManager.Sources.Fleet.ClientID,
		Zone:           jwtClaims.Zone,
		TLS:            fleetManager.tlsPolicy,
	}
	configYaml, err := fleetManager.configToSafeString(cfg)
	if err != nil {
		return fmt.Errorf("failed to convert config to safe string: %w", err)
	}

	// Store connection state for reconnection
	fleetManager.config = cfg
	fleetManager.backends = backends
	fleetManager.labels = cfg.OrbAgent.Labels
	fleetManager.configYaml = string(configYaml)
	fleetManager.connectionDetails = connectionDetails

	// connCtx governs the connection's lifetime; ctx (the startup context) bounds
	// the AwaitConnection wait so a cancelled startup doesn't hang indefinitely.
	return fleetManager.connection.Connect(fleetManager.connCtx, ctx, connectionDetails, backends, cfg.OrbAgent.Labels, string(configYaml))
}

// runResetHandler processes signals from resetChan, performing a clean MQTT disconnect followed
// by reconnect using the latest stored connection details. Stop() cancels monitorCtx and waits
// for this handler before its own disconnect, so monitorCtx bounds both the disconnect and the
// AwaitConnection wait during reconnect: Stop() is never blocked by an in-flight reset when the
// broker is unreachable. A signal received once shutdown began is dropped: the supervisor is
// stopped before the config manager, so a reset finishing during that stop can still signal,
// and a disconnect and reconnect during teardown would only delay it.
func (fleetManager *FleetConfigManager) runResetHandler(timeout time.Duration) {
	for {
		select {
		case <-fleetManager.monitorCtx.Done():
			fleetManager.logger.Info("reset handler stopped")
			return
		case _, ok := <-fleetManager.resetChan:
			if !ok {
				return
			}
			fleetManager.resetConnection(timeout)
		}
	}
}

// resetConnection disconnects the agent and connects it again with the newest
// connection details, once a token refresh that is replacing the connection has
// ended. An agent it cannot connect is left to a token refresh.
func (fleetManager *FleetConfigManager) resetConnection(timeout time.Duration) {
	fleetManager.connMu.Lock()
	defer fleetManager.connMu.Unlock()
	if fleetManager.monitorCtx.Err() != nil {
		fleetManager.logger.Info("dropping a reset signal received during shutdown")
		return
	}
	fleetManager.logger.Info("agent reset requested, reconnecting MQTT connection")

	if err := fleetManager.disconnect(fleetManager.monitorCtx, timeout); err != nil {
		fleetManager.logger.Error("failed to disconnect during reset", "error", err)
	}
	// Shutdown that began during the disconnect ends the reset here: a
	// reconnect would create a connection during teardown, for Stop to
	// disconnect again.
	if fleetManager.monitorCtx.Err() != nil {
		fleetManager.logger.Info("shutdown began during the reset's disconnect, not reconnecting")
		return
	}
	// The broker refuses an expired token for as long as Connect waits. The
	// reconnect worker connects the agent with a new one, once Fleet accepts
	// its credentials.
	details := fleetManager.connectionDetails
	if time.Now().After(details.TokenExpiresAt) {
		fleetManager.logger.Info("agent reset: not reconnecting with an expired token, asking for a new one")
		fleetManager.askForTokenRefresh()
		return
	}

	// Reconnect: connCtx governs the new connection's lifetime; monitorCtx
	// bounds the AwaitConnection wait so Stop() isn't blocked if the broker
	// is unreachable during the reset.
	err := fleetManager.connection.Connect(fleetManager.connCtx, fleetManager.monitorCtx, details, fleetManager.backends, fleetManager.labels, fleetManager.configYaml)
	if err != nil {
		fleetManager.logger.Error("failed to reconnect during reset", "error", err)
		// The client keeps trying, with a token the broker may have refused.
		fleetManager.askForTokenRefresh()
	}
}

// askForTokenRefresh signals the reconnect worker, which connects the agent
// with a new token. A signal that is waiting already asks for the same.
func (fleetManager *FleetConfigManager) askForTokenRefresh() {
	select {
	case fleetManager.reconnectChan <- struct{}{}:
	default:
	}
}

// disconnect disconnects the agent. ctx ends when shutdown begins, which cuts
// the disconnect short, since Stop waits for the caller. The offline heartbeat
// Disconnect sends does not depend on ctx. The caller holds connMu.
func (fleetManager *FleetConfigManager) disconnect(ctx context.Context, timeout time.Duration) error {
	if fleetManager.otlpBridge != nil {
		fleetManager.otlpBridge.ClearPublisher()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return fleetManager.connection.Disconnect(ctx, fleetManager.connectionDetails.Topics.Heartbeat)
}

// runReconnectWorker processes signals from reconnectChan, retrying token refresh with exponential
// backoff. After all retries are exhausted it disconnects the MQTT connection if its token is about
// to expire (Fix 2), so the server sees the agent as Offline rather than Stale, then schedules a fast
// re-signal (Fix 3) so recovery does not have to wait for the next full monitor tick. Timing parameters
// are injected so tests can use millisecond-scale values without slowing the test suite.
//
// Fleet refusing the credentials (an *fleet.AuthError, HTTP 401/403) ends the attempts at once,
// since retrying cannot fix them: the worker logs one ERROR naming the refusal and retries without
// waiting for a signal, so credentials restored in Fleet reconnect the agent. While the connection's
// token is still valid the agent stays connected and retries when it lapses, so a refusal that
// clears by then costs nothing; after that it disconnects, once per refusal, and retries every
// refusedRetryDelay.
func (fleetManager *FleetConfigManager) runReconnectWorker(ctx context.Context, timeout time.Duration, maxRetries int, baseBackoff, maxBackoff, retryDelay, refusedRetryDelay time.Duration) {
	retryNow := false
	refusalDisconnected := false
	for {
		if !retryNow {
			select {
			case <-ctx.Done():
				return
			case <-fleetManager.reconnectChan:
			}
		}
		retryNow = false
		fleetManager.logger.Debug("JWT refresh and reconnection requested")

		backoff := baseBackoff
		var lastErr error
		var authErr *fleet.AuthError

		for attempt := 1; attempt <= maxRetries; attempt++ {
			if lastErr = fleetManager.refreshAndReconnect(ctx, timeout); lastErr == nil {
				break
			}
			if ctx.Err() != nil {
				return // shutdown began: Stop closes the connection
			}
			if errors.As(lastErr, &authErr) {
				break
			}
			fleetManager.logger.Error("refresh and reconnect attempt failed",
				"attempt", attempt, "max_retries", maxRetries,
				"error", lastErr, "retry_in", backoff)
			if attempt < maxRetries {
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				if backoff*2 < maxBackoff {
					backoff *= 2
				} else {
					backoff = maxBackoff
				}
			}
		}

		if authErr != nil {
			fleetManager.credentialsRefused.Store(true)
			wait := refusedRetryDelay
			fleetManager.connMu.Lock()
			untilLapse := time.Until(fleetManager.connectionDetails.TokenExpiresAt)
			fleetManager.connMu.Unlock()
			lapsed := untilLapse <= 0
			if !lapsed {
				wait = min(wait, untilLapse)
			}
			fleetManager.logger.Error("Fleet refused the agent's credentials",
				"status_code", authErr.StatusCode,
				"hint", "if the agent was deleted, its organisation removed or its credentials rotated, set client_id and client_secret to valid ones and restart the agent",
				"retry_in", wait)
			if lapsed && !refusalDisconnected {
				refusalDisconnected = true
				if err := fleetManager.disconnectAfterFailedRefresh(ctx, timeout); err != nil {
					fleetManager.logger.Error("failed to disconnect after Fleet refused the credentials", "error", err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			// A signal sent during the wait asked for this same retry.
			select {
			case <-fleetManager.reconnectChan:
			default:
			}
			retryNow = true
			continue
		}
		fleetManager.credentialsRefused.Store(false)
		refusalDisconnected = false

		if lastErr != nil {
			fleetManager.giveUpRefreshing(ctx, timeout, lastErr)
			time.AfterFunc(retryDelay, func() {
				if ctx.Err() != nil {
					return
				}
				select {
				case fleetManager.reconnectChan <- struct{}{}:
					fleetManager.logger.Debug("scheduled retry signal sent after refresh failure")
				default:
				}
			})
		}
	}
}

// giveUpRefreshing disconnects the agent after its last attempt to refresh its
// token and reconnect failed with cause, unless the token it has is good for
// longer: the token endpoint can be down while the agent is connected, or its
// client connects it again after a reset that could not. Shutdown can begin
// while this waits for a reset, and the connection is then left to Stop.
func (fleetManager *FleetConfigManager) giveUpRefreshing(ctx context.Context, timeout time.Duration, cause error) {
	fleetManager.connMu.Lock()
	defer fleetManager.connMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	if time.Until(fleetManager.connectionDetails.TokenExpiresAt) > fleetManager.tokenReconnectBuffer() {
		fleetManager.logger.Error("all refresh and reconnect attempts exhausted, keeping the connection while its token is valid",
			"error", cause)
		return
	}
	fleetManager.logger.Error("all refresh and reconnect attempts exhausted, disconnecting agent", "error", cause)
	if err := fleetManager.disconnect(ctx, timeout); err != nil {
		fleetManager.logger.Error("failed to disconnect after exhausted retries", "error", err)
	}
}

// disconnectAfterFailedRefresh disconnects the agent once refreshing its token
// has failed, so Fleet sees it Offline rather than Stale. Shutdown can begin
// while it waits for a reset, and the connection is then left to Stop.
func (fleetManager *FleetConfigManager) disconnectAfterFailedRefresh(ctx context.Context, timeout time.Duration) error {
	fleetManager.connMu.Lock()
	defer fleetManager.connMu.Unlock()
	if ctx.Err() != nil {
		return nil
	}
	return fleetManager.disconnect(ctx, timeout)
}

// BindSecretsManager binds a fleet secrets manager to the MQTT connection
func (fleetManager *FleetConfigManager) BindSecretsManager(sm secretsmgr.Manager) error {
	// Check if it's a fleet secrets manager by type assertion
	fleetSM, ok := sm.(*secretsmgr.FleetSecretsManager)
	if !ok {
		// Try to get the underlying fleet secrets manager
		// This handles the case where the manager is wrapped
		return nil // Not a fleet secrets manager, nothing to bind
	}

	// Register OnReadyHook to bind secrets manager when MQTT connection is ready
	fleetManager.connection.AddOnReadyHook(func(cm *autopaho.ConnectionManager, topics fleet.TokenResponseTopics) {
		// Create publisher and subscriber adapters
		pub := secretsmgr.NewCMAdapterPublisher(cm)
		sub := secretsmgr.NewCMAdapterSubscriber(cm)

		// Bind the secrets manager to MQTT
		if err := fleetSM.BindMQTT(pub, sub, topics.SecretsRequest, topics.SecretsResponse, topics.SecretsUpdated); err != nil {
			fleetManager.logger.Error("failed to bind fleet secrets manager to MQTT", "error", err)
			return
		}

		// Register topic handlers for secrets topics
		// Note: These handlers will be called from OnPublishReceived in connection.go
		fleetManager.connection.RegisterTopicHandler(topics.SecretsResponse, func(topic string, payload []byte) error {
			return fleetSM.HandleMessage(topic, payload)
		})
		fleetManager.connection.RegisterTopicHandler(topics.SecretsUpdated, func(topic string, payload []byte) error {
			return fleetSM.HandleMessage(topic, payload)
		})

		fleetManager.logger.Info("Fleet secrets manager bound to MQTT",
			slog.String("request_topic", topics.SecretsRequest),
			slog.String("response_topic", topics.SecretsResponse),
			slog.String("updated_topic", topics.SecretsUpdated))
	})

	return nil
}

// bundleListReqPublishTimeout caps a single bundle_list_req catch-up publish so a
// non-acking broker cannot block the OnReadyHook goroutine indefinitely.
const bundleListReqPublishTimeout = 30 * time.Second

// BindFilesManager wires a fleet files manager to the MQTT connection: on every
// (re)connect it sends the bundle_list_req catch-up so the control plane
// re-delivers the agent's current bundle set. If the files manager is not the
// fleet type (files delivery disabled), it warns that fleet-delivered bundles
// will not be installed and otherwise does nothing — incoming packages_credentials
// are routed to the fleet type separately, by Messaging.DispatchToHandlers.
func (fleetManager *FleetConfigManager) BindFilesManager(fm filesmgr.Manager) error {
	fleetFM, ok := fm.(*filesmgr.FleetFilesManager)
	if !ok {
		fleetManager.logger.Warn("files_manager.active != fleet while config_manager.active == fleet; fleet-delivered bundles will not be installed")
		return nil
	}

	fleetManager.connection.AddOnReadyHook(func(cm *autopaho.ConnectionManager, topics fleet.TokenResponseTopics) {
		outbox := topics.Outbox
		// Bound the catch-up publish: QoS-1 Publish blocks until the broker acks
		// or the context is cancelled. Derive from the connection lifetime ctx so
		// Stop cancels it, and cap it with a timeout so a broker that stops acking
		// cannot hang the hook goroutine or accumulate stuck publishes across
		// reconnects.
		base := fleetManager.connCtx
		if base == nil {
			base = context.Background()
		}
		pubCtx, cancel := context.WithTimeout(base, bundleListReqPublishTimeout)
		defer cancel()
		// SendBundleListRequest logs publish failures; the closure only publishes
		// and returns the error so the failure is logged once.
		fleetFM.SendBundleListRequest(pubCtx, func(ctx context.Context, payload []byte) error {
			_, err := cm.Publish(ctx, &paho.Publish{
				Topic:   outbox,
				Payload: payload,
				QoS:     1,
				Retain:  false,
			})
			return err
		})
	})

	fleetManager.logger.Info("Fleet files manager bound to MQTT")
	return nil
}

// SetResetter installs the resetter a full agent reset restarts through.
func (fleetManager *FleetConfigManager) SetResetter(r fleet.Resetter) {
	fleetManager.connection.SetResetter(r)
}

// refreshAndReconnect refreshes the JWT token and reconnects to MQTT
func (fleetManager *FleetConfigManager) refreshAndReconnect(ctx context.Context, timeout time.Duration) error {
	// Refresh JWT token
	token, err := fleetManager.authTokenManager.RefreshToken(ctx)
	if err != nil {
		return fmt.Errorf("failed to refresh token: %w", err)
	}

	// Parse new JWT claims
	jwtClaims, err := fleet.ParseJWTClaims(token.AccessToken)
	if err != nil {
		return fmt.Errorf("failed to parse JWT claims: %w", err)
	}

	// Regenerate topics
	topics, err := fleet.GenerateTopicsFromTemplate(jwtClaims)
	if err != nil {
		return fmt.Errorf("failed to generate topics: %w", err)
	}

	fleetManager.logger.Debug("refreshed JWT and generated new topics",
		"heartbeat_topic", topics.Heartbeat,
		"capabilities_topic", topics.Capabilities,
		"inbox_topic", topics.Inbox,
		"outbox_topic", topics.Outbox)

	// A broker the policy refuses is refused before anything below changes:
	// the session the agent has stays up, so its details and its telemetry
	// publisher stay too. Reconnect refuses it as well, for its own session.
	if err := fleetManager.tlsPolicy.CheckBrokerURL(jwtClaims.MqttURL); err != nil {
		return err
	}

	// Update connection details
	newConnectionDetails := fleet.ConnectionDetails{
		MQTTURL:        jwtClaims.MqttURL,
		Token:          token.AccessToken,
		TokenExpiresAt: fleetManager.authTokenManager.GetTokenExpiryTime(),
		AgentID:        jwtClaims.AgentID,
		Topics:         *topics,
		ClientID:       fleetManager.config.OrbAgent.ConfigManager.Sources.Fleet.ClientID,
		Zone:           jwtClaims.Zone,
		TLS:            fleetManager.tlsPolicy,
	}

	// A reset that is replacing the connection ends first. Shutdown can begin
	// during that wait, and a connection made then would be one more for Stop
	// to close.
	fleetManager.connMu.Lock()
	defer fleetManager.connMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	fleetManager.connectionDetails = newConnectionDetails
	// A signal sent until now asked for this, as a reset it waited for does
	// when it could not connect the agent.
	select {
	case <-fleetManager.reconnectChan:
	default:
	}

	// Clear the OTLP bridge publisher before tearing down the old MQTT connection
	// so the writer goroutine stops publishing into a dead connection manager and
	// instead waits (without consuming retry budget) for the OnReadyHook to bind
	// a fresh publisher after reconnect.
	if fleetManager.otlpBridge != nil {
		fleetManager.otlpBridge.ClearPublisher()
	}

	// connCtx governs the new connection's lifetime; ctx (monitorCtx from the
	// reconnect worker) bounds the disconnect/AwaitConnection wait so Stop() isn't
	// blocked by an in-flight reconnect when the broker is unreachable.
	err = fleetManager.connection.Reconnect(fleetManager.connCtx, ctx, newConnectionDetails, fleetManager.backends, fleetManager.labels, fleetManager.configYaml, timeout)
	if err != nil {
		return fmt.Errorf("failed to reconnect: %w", err)
	}

	fleetManager.logger.Info("successfully refreshed JWT and reconnected")
	return nil
}

var _ ConfigReporter = (*FleetConfigManager)(nil)

// ReportConfig keeps the agent's config as written, which the manager reports
// in place of the one it starts with.
func (fleetManager *FleetConfigManager) ReportConfig(cfg config.Config) {
	fleetManager.written = &cfg
}

// configToSafeString returns the config the manager reports, masked: the
// agent's config as written, or cfg when the agent handed none.
func (fleetManager *FleetConfigManager) configToSafeString(cfg config.Config) (string, error) {
	if fleetManager.written != nil {
		cfg = *fleetManager.written
	}
	redacted := redact.SensitiveData(cfg)
	configYaml, err := yaml.Marshal(redacted)
	if err != nil {
		return "", fmt.Errorf("failed to marshal agent config: %w", err)
	}
	return string(configYaml), nil
}

// GetContext returns the context for the Fleet configuration manager
func (fleetManager *FleetConfigManager) GetContext(ctx context.Context) context.Context {
	// Empty implementation for now - just return the context as-is
	return ctx
}

// monitorTokenExpiry periodically checks token expiry and triggers reconnection before token expires
func (fleetManager *FleetConfigManager) monitorTokenExpiry() {
	// Check interval: default 30 seconds, configurable via config
	checkInterval := 30 * time.Second
	if fleetManager.config.OrbAgent.ConfigManager.Sources.Fleet.TokenExpiryCheckInterval != nil && *fleetManager.config.OrbAgent.ConfigManager.Sources.Fleet.TokenExpiryCheckInterval > 0 {
		checkInterval = time.Duration(*fleetManager.config.OrbAgent.ConfigManager.Sources.Fleet.TokenExpiryCheckInterval) * time.Second
	}

	reconnectBuffer := fleetManager.tokenReconnectBuffer()

	ticker := time.NewTicker(checkInterval)
	defer ticker.Stop()

	fleetManager.logger.Info("starting token expiry monitor",
		"check_interval", checkInterval,
		"reconnect_buffer", reconnectBuffer)

	for {
		select {
		case <-fleetManager.monitorCtx.Done():
			fleetManager.logger.Info("token expiry monitor stopped")
			return
		case <-ticker.C:
			fleetManager.checkTokenExpiry(reconnectBuffer)
		}
	}
}

// tokenReconnectBuffer is how long before its token expires the agent connects
// with a new one: 2 minutes unless the config says otherwise.
func (fleetManager *FleetConfigManager) tokenReconnectBuffer() time.Duration {
	if seconds := fleetManager.config.OrbAgent.ConfigManager.Sources.Fleet.TokenReconnectBuffer; seconds != nil && *seconds > 0 {
		return time.Duration(*seconds) * time.Second
	}
	return 2 * time.Minute
}

// checkTokenExpiry is one tick of the token expiry monitor: it signals the
// reconnect worker when the token has expired or expires within reconnectBuffer.
// While Fleet refuses the credentials it does neither: the worker has reported
// the refusal and retries at its own pace, and a WARN every tick would bury it.
func (fleetManager *FleetConfigManager) checkTokenExpiry(reconnectBuffer time.Duration) {
	if fleetManager.credentialsRefused.Load() {
		fleetManager.logger.Debug("token expiry check skipped while Fleet refuses the agent's credentials")
		return
	}
	if fleetManager.authTokenManager.IsTokenExpired() {
		fleetManager.logger.Warn("JWT token has expired, triggering reconnection",
			"expiry_time", fleetManager.authTokenManager.GetTokenExpiryTime())
		select {
		case fleetManager.reconnectChan <- struct{}{}:
			fleetManager.logger.Debug("reconnection signal sent due to expired token")
		default:
			fleetManager.logger.Debug("reconnection already in progress, skipping duplicate trigger")
		}
	} else if fleetManager.authTokenManager.IsTokenExpiringSoon(reconnectBuffer) {
		fleetManager.logger.Warn("JWT token expiring soon, triggering proactive reconnection",
			"expiry_time", fleetManager.authTokenManager.GetTokenExpiryTime(),
			"reconnect_buffer", reconnectBuffer)
		select {
		case fleetManager.reconnectChan <- struct{}{}:
			fleetManager.logger.Debug("reconnection signal sent due to imminent token expiry")
		default:
			fleetManager.logger.Debug("reconnection already in progress, skipping duplicate trigger")
		}
	} else {
		expiryTime := fleetManager.authTokenManager.GetTokenExpiryTime()
		if !expiryTime.IsZero() {
			timeUntilExpiry := time.Until(expiryTime)
			fleetManager.logger.Debug("token expiry check passed",
				"expiry_time", expiryTime,
				"time_until_expiry", timeUntilExpiry)
		}
	}
}

// Stop gracefully shuts down the OTLP bridge and token expiry monitor.
func (fleetManager *FleetConfigManager) Stop(ctx context.Context) error {
	// Cancel all background goroutines (reconnect worker, token monitor, reset handler).
	if fleetManager.monitorCancel != nil {
		fleetManager.monitorCancel()
	}

	// Wait for all goroutines started in Start() to exit before calling Disconnect.
	// This prevents a race where a goroutine is mid-Disconnect when Stop() also calls Disconnect.
	fleetManager.goroutinesWg.Wait()

	// Send a clean MQTT DISCONNECT only when Start() successfully connected.
	// Swap to false so a second Stop() call does not attempt a second Disconnect.
	if fleetManager.connected.Swap(false) {
		fleetManager.connMu.Lock()
		heartbeatTopic := fleetManager.connectionDetails.Topics.Heartbeat
		fleetManager.connMu.Unlock()

		if heartbeatTopic != "" {
			disconnectCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			if err := fleetManager.connection.Disconnect(disconnectCtx, heartbeatTopic); err != nil {
				fleetManager.logger.Warn("MQTT disconnect during Stop returned error", slog.Any("error", err))
			}
			cancel()
		}
	}

	// Cancel connCtx after Disconnect so the heartbeat goroutine's parent context
	// remains alive until the offline heartbeat has been sent.
	if fleetManager.connCancel != nil {
		fleetManager.connCancel()
	}

	if err := fleetManager.StopOTLPBridge(ctx); err != nil {
		fleetManager.logger.Error("error while stopping OTLP bridge", slog.Any("error", err))
		return err
	}
	return nil
}
