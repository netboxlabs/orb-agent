package fleet

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eclipse/paho.golang/autopaho"
	"github.com/eclipse/paho.golang/paho"

	"github.com/netboxlabs/orb-agent/agent/backend"
	"github.com/netboxlabs/orb-agent/agent/filesmgr"
	"github.com/netboxlabs/orb-agent/agent/policymgr"
)

// mqttReconnectBackoff delays after a failed CONNECT. Attempt 0 is the first
// try of a new ConnectionManager and must be 0, or JWT reconnects sleep 10s
// before dialing. autopaho calls ReconnectBackoff before every attempt.
var mqttReconnectBackoff = autopaho.NewConstantBackoff(10 * time.Second)

// newConnectionManager starts a connection manager. Tests hold back its return.
var newConnectionManager = autopaho.NewConnection

// groupMembershipsRequestDelay is how long after sending its capabilities a
// new connection asks for its group memberships, so Fleet has handled the
// capabilities first. Tests shorten it before creating the connection, which
// keeps it.
var groupMembershipsRequestDelay = 10 * time.Second

// errConnectionGone is a publish refused because the connection it was meant
// for went down or the agent closed it: not a failure to report, since the
// next connection sends its own.
var errConnectionGone = errors.New("the MQTT connection is gone")

// TopicMessageHandler handles messages for a specific topic
type TopicMessageHandler func(topic string, payload []byte) error

// dispatchJob represents a message to be processed by the dispatch worker
type dispatchJob struct {
	topic        string
	payload      []byte
	orgID        string
	agentID      string
	topicActions TopicActions
}

// MQTTConnection manages the MQTT connection
type MQTTConnection struct {
	logger *slog.Logger
	// connectionManager is the last connection's, nil before the first. The
	// heartbeats and the dispatch worker use it on their own goroutines.
	connectionManager        atomic.Pointer[autopaho.ConnectionManager]
	heartbeater              *heartbeater
	messaging                *Messaging
	resetChan                chan struct{}
	onReadyHooks             []func(cm *autopaho.ConnectionManager, topics TokenResponseTopics)
	onDownHooks              []func()
	topicHandlers            map[string]TopicMessageHandler
	reconnectChan            chan struct{}
	dispatchQueue            chan dispatchJob
	dispatchWorkerDone       chan struct{}
	dispatchMu               sync.Mutex // guards shuttingDown + dispatchQueue close
	shuttingDown             bool
	groupMembershipFailCount atomic.Int32 // the group memberships request and Reconnect run on different goroutines
	heartbeatFailCount       atomic.Int32 // the heartbeats and the offline one publish on different goroutines
	mu                       sync.Mutex
	// brokerMaxPacketSize is the broker's CONNACK maximum packet size. The
	// client stores it too but never checks a publish against it, and an
	// MQTT 5 server answers an oversized packet by closing the connection,
	// so the OTLP bridge reads it to keep its messages under.
	brokerMaxPacketSize atomic.Uint32
	// managerCtx is connectionManager's context, which the agent cancels when
	// it closes the manager. That ends the group memberships request that
	// runs for it, and the manager is not said offline or disconnected again.
	managerCtx    context.Context
	managerCancel context.CancelFunc
	// heartbeatsCancel ends the manager's heartbeats, before the offline one:
	// a session that starts as the agent disconnects, which can be as soon
	// as Connect returns, before OnConnectionUp runs, then never starts.
	heartbeatsCancel context.CancelFunc
	// groupsDelay is groupMembershipsRequestDelay when the connection was
	// created.
	groupsDelay time.Duration
}

// NewMQTTConnection creates a new MQTTConnection
func NewMQTTConnection(logger *slog.Logger, pMgr policymgr.PolicyManager, resetChan chan struct{}, reconnectChan chan struct{}, backendState backend.StateRetriever, filesManager filesmgr.Manager) *MQTTConnection {
	groupManager := newGroupManager()
	return &MQTTConnection{
		logger:             logger,
		heartbeater:        newHeartbeater(logger, backendState, pMgr, &groupManager, filesManager),
		messaging:          NewMessaging(logger, pMgr, resetChan, &groupManager, filesManager),
		resetChan:          resetChan,
		onReadyHooks:       make([]func(cm *autopaho.ConnectionManager, topics TokenResponseTopics), 0),
		topicHandlers:      make(map[string]TopicMessageHandler),
		reconnectChan:      reconnectChan,
		dispatchQueue:      make(chan dispatchJob, 100), // Buffered channel to prevent blocking MQTT acks
		dispatchWorkerDone: make(chan struct{}),
		groupsDelay:        groupMembershipsRequestDelay,
	}
}

// AddOnReadyHook registers a callback to be invoked when MQTT connection is ready.
func (connection *MQTTConnection) AddOnReadyHook(fn func(cm *autopaho.ConnectionManager, topics TokenResponseTopics)) {
	connection.onReadyHooks = append(connection.onReadyHooks, fn)
}

// AddOnDownHook registers a callback for a connection the client lost and is
// about to reconnect on its own. The hooks run in order on the client's
// goroutine, before it reconnects, so they must not block: autopaho makes the
// next connection live before OnConnectionUp, and whatever must not reach it
// until its ready hooks have run is stopped here. They also run once the agent
// has closed a connection (see closeManager).
func (connection *MQTTConnection) AddOnDownHook(fn func()) {
	connection.onDownHooks = append(connection.onDownHooks, fn)
}

// onConnectionDown is autopaho's OnConnectionDown: it runs the down hooks and
// lets the client reconnect.
func (connection *MQTTConnection) onConnectionDown() bool {
	connection.logger.Warn("MQTT connection lost, reconnecting")
	for _, hook := range connection.onDownHooks {
		hook()
	}
	return true
}

// recordBrokerLimits keeps what the broker's CONNACK says of its limits, for
// the ready hooks to read. A broker that sets no maximum packet size, or a
// CONNACK without properties, records zero.
func (connection *MQTTConnection) recordBrokerLimits(connack *paho.Connack) {
	var limit uint32
	if connack != nil && connack.Properties != nil && connack.Properties.MaximumPacketSize != nil {
		limit = *connack.Properties.MaximumPacketSize
	}
	connection.brokerMaxPacketSize.Store(limit)
	if limit > 0 {
		connection.logger.Info("MQTT broker maximum packet size", "bytes", limit)
	}
}

// BrokerMaxPacketSize is the broker's CONNACK maximum packet size, zero when
// it announced none.
func (connection *MQTTConnection) BrokerMaxPacketSize() uint32 {
	return connection.brokerMaxPacketSize.Load()
}

// RegisterTopicHandler registers a handler for a specific topic
func (connection *MQTTConnection) RegisterTopicHandler(topic string, handler TopicMessageHandler) {
	connection.mu.Lock()
	defer connection.mu.Unlock()
	connection.topicHandlers[topic] = handler
}

// SetResetter installs the resetter a full agent reset restarts through.
func (connection *MQTTConnection) SetResetter(r Resetter) {
	connection.messaging.SetResetter(r)
}

// TopicActions are the actions to take on a topic
type TopicActions struct {
	Subscribe   func(topic string) error
	Publish     func(ctx context.Context, topic string, payload []byte) error
	Unsubscribe func(topic string) error
}

// ConnectionDetails contains the details needed to connect to the MQTT broker
type ConnectionDetails struct {
	MQTTURL string
	Token   string
	// TokenExpiresAt is when the agent takes Token for expired, a little
	// before it is. When nothing tells it is zero: expired already.
	TokenExpiresAt time.Time
	AgentID        string
	Topics         TokenResponseTopics
	ClientID       string
	Zone           string
	// TLS is how the broker is trusted, which is how the token endpoint is.
	TLS TLSPolicy
}

// MQTTConnector defines the interface for MQTT connection operations.
//
// Connect, Disconnect and Reconnect replace the one connection there is, so the
// caller never runs two of them at once.
//
// Connect and Reconnect take two distinct contexts:
//   - ctx (lifecycle): the parent of the context passed to
//     autopaho.NewConnection; must remain live until the connection is
//     intentionally torn down (typically connCtx in fleet.go).
//   - waitCtx (wait): governs the AwaitConnection call and, for Reconnect, the
//     disconnect-before-reconnect timeout; should be cancellable by shutdown
//     (typically monitorCtx) so Stop() is not blocked by in-flight connect attempts.
type MQTTConnector interface {
	Connect(ctx context.Context, waitCtx context.Context, details ConnectionDetails, backends map[string]backend.Backend, labels map[string]string, configFile string) error
	Disconnect(ctx context.Context, heartbeatTopic string) error
	Reconnect(ctx context.Context, waitCtx context.Context, details ConnectionDetails, backends map[string]backend.Backend, labels map[string]string, configFile string, timeout time.Duration) error
	AddOnReadyHook(fn func(cm *autopaho.ConnectionManager, topics TokenResponseTopics))
	// AddOnDownHook registers a callback run when the client loses the
	// connection, before it reconnects on its own, and when the agent has
	// closed it.
	AddOnDownHook(fn func())
	RegisterTopicHandler(topic string, handler TopicMessageHandler)
	// SetResetter installs the resetter a full agent reset restarts through.
	SetResetter(r Resetter)
	// BrokerMaxPacketSize is the maximum packet size the broker announced in
	// its CONNACK, set before the ready hooks run; zero when it announced
	// none, or before the first connection.
	BrokerMaxPacketSize() uint32
}

// startDispatchWorker starts the worker goroutine that processes dispatch jobs sequentially.
func (connection *MQTTConnection) startDispatchWorker() {
	go func() {
		defer close(connection.dispatchWorkerDone)
		for job := range connection.dispatchQueue {
			connection.processJob(job)
		}
	}()
}

// enqueueOrDispatch hands job to the dispatch worker, or processes it on the
// caller's goroutine when the queue is full. A job arriving during shutdown is
// dropped. dispatchMu is held across the shuttingDown check and the send so
// stopDispatchWorker cannot close the queue between them.
func (connection *MQTTConnection) enqueueOrDispatch(job dispatchJob) {
	connection.dispatchMu.Lock()
	if connection.shuttingDown {
		connection.dispatchMu.Unlock()
		connection.logger.Debug("ignoring message during shutdown", "topic", job.topic)
		return
	}
	select {
	case connection.dispatchQueue <- job:
		connection.dispatchMu.Unlock()
	default:
		connection.dispatchMu.Unlock()
		connection.logger.Warn("dispatch queue full, processing synchronously", "topic", job.topic)
		connection.processJob(job)
	}
}

// onPublishReceived routes a message from a subscribed topic: to its
// topic-specific handler when one is registered, otherwise to the dispatch
// worker.
func (connection *MQTTConnection) onPublishReceived(topic string, payload []byte, agentID string) {
	connection.logger.Debug("received MQTT message", "topic", topic)

	connection.mu.Lock()
	handler, hasHandler := connection.topicHandlers[topic]
	connection.mu.Unlock()

	if hasHandler {
		// Process in goroutine to avoid blocking message acknowledgment
		go connection.runTopicHandler(handler, topic, payload)
		return
	}

	// Enqueue the job for sequential processing by the dispatch worker
	// This preserves message ordering and prevents race conditions
	parts := strings.Split(topic, "/")
	if len(parts) < 2 {
		connection.logger.Error("received MQTT message with malformed topic; cannot extract orgID", "topic", topic)
		return
	}

	connection.enqueueOrDispatch(dispatchJob{
		topic:   topic,
		payload: payload,
		orgID:   parts[1],
		agentID: agentID,
		topicActions: TopicActions{
			Subscribe:   connection.subscribeToTopic,
			Publish:     connection.publishToTopic,
			Unsubscribe: connection.unsubscribeFromTopic,
		},
	})
}

// runTopicHandler runs a topic-specific handler, logging its error. A panic is
// logged with its topic, then raised again (see logAndRaisePanic).
func (connection *MQTTConnection) runTopicHandler(handler TopicMessageHandler, topic string, payload []byte) {
	defer connection.logAndRaisePanic(topic)
	if err := handler(topic, payload); err != nil {
		connection.logger.Error("topic handler failed", "topic", topic, "error", err)
	}
}

// logAndRaisePanic logs a panic raised while handling an MQTT message with its
// topic and stack, then raises it again. A handler can leave policies, bundles
// or secrets half applied, and only the process restart that follows rebuilds
// them from a known-good state: filesmgr's crash recovery, backends started
// fresh, and the full policy and bundle lists the agent requests on connect.
func (connection *MQTTConnection) logAndRaisePanic(topic string) {
	if r := recover(); r != nil {
		connection.logger.Error("panic handling MQTT message",
			"topic", topic, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		panic(r)
	}
}

// processJob dispatches a single job to message handlers. A panic is logged
// with the job's topic, then raised again (see logAndRaisePanic).
func (connection *MQTTConnection) processJob(job dispatchJob) {
	defer connection.logAndRaisePanic(job.topic)
	err := connection.messaging.DispatchToHandlers(
		context.Background(),
		job.payload,
		job.orgID,
		job.agentID,
		job.topicActions,
	)
	if err != nil {
		connection.logger.Error("failed to dispatch to handlers", "error", err)
	}
}

// stopDispatchWorker stops the dispatch worker and waits for it to finish.
// All reads of dispatchWorkerDone and dispatchQueue are done under dispatchMu
// so that senders and concurrent stoppers cannot race with the queue close.
func (connection *MQTTConnection) stopDispatchWorker() {
	connection.dispatchMu.Lock()

	done := connection.dispatchWorkerDone
	select {
	case <-done:
		connection.dispatchMu.Unlock()
		return
	default:
	}

	if connection.shuttingDown {
		connection.dispatchMu.Unlock()
		<-done
		return
	}

	connection.shuttingDown = true
	close(connection.dispatchQueue)
	connection.dispatchMu.Unlock()

	<-done
}

// Connect connects to the MQTT broker. It is safe to call after a previous
// failed Connect (e.g. from a startup retry loop): any existing dispatch
// worker and connection manager are torn down before reinitializing. A Connect
// that gives up waiting for the broker leaves both running: the connection can
// still come up, until the agent disconnects it or connects again.
func (connection *MQTTConnection) Connect(ctx context.Context, waitCtx context.Context, details ConnectionDetails, backends map[string]backend.Backend, labels map[string]string, configFile string) error {
	// Parse the ORB URL
	serverURL, err := url.Parse(details.MQTTURL)
	if err != nil {
		connection.logger.Error("failed to parse MQTT URL", "url", details.MQTTURL, "error", err)
		return err
	}
	if err := details.TLS.CheckBrokerURL(details.MQTTURL); err != nil {
		connection.logger.Error("refusing a MQTT broker URL the ca_bundle cannot verify", "error", err)
		return err
	}

	// Tear down any prior state so repeated Connect calls don't leak goroutines.
	// Only needed when a previous Connect left a running connection manager.
	if connection.connectionManager.Load() != nil {
		teardownCtx, teardownCancel := context.WithTimeout(waitCtx, 5*time.Second)
		_ = connection.closeManager(teardownCtx)
		teardownCancel()
	}
	managerCtx, managerCancel := context.WithCancel(ctx)
	connection.managerCtx, connection.managerCancel = managerCtx, managerCancel
	heartbeatsCtx, heartbeatsCancel := context.WithCancel(managerCtx)
	connection.heartbeatsCancel = heartbeatsCancel
	// connDown ends what runs for the connection that is up, when it goes
	// down. autopaho runs OnConnectionUp and OnConnectionDown on one
	// goroutine, so neither it nor capabilitiesFailCount needs a lock.
	var connDown context.CancelFunc
	var capabilitiesFailCount int

	// Reinitialize dispatch channels after validation and teardown.
	connection.dispatchMu.Lock()
	connection.dispatchQueue = make(chan dispatchJob, 100)
	connection.dispatchWorkerDone = make(chan struct{})
	connection.shuttingDown = false
	connection.dispatchMu.Unlock()

	// Start the dispatch worker to process incoming messages sequentially
	connection.startDispatchWorker()

	cfg := autopaho.ClientConfig{
		ServerUrls: []*url.URL{serverURL},
		// The broker is Fleet's, as the token endpoint is, so it is verified
		// the way that is: skip_tls and ca_bundle cover both.
		TlsCfg:                        details.TLS.brokerConfig(serverURL),
		KeepAlive:                     30,
		CleanStartOnInitialConnection: true,
		ConnectTimeout:                10 * time.Second,
		ReconnectBackoff:              mqttReconnectBackoff,
		OnConnectionUp: func(cm *autopaho.ConnectionManager, connack *paho.Connack) {
			// The connection can be up before Connect has its manager.
			connection.connectionManager.Store(cm)
			connCtx, cancel := context.WithCancel(managerCtx)
			connDown = cancel
			connection.logger.Info("MQTT connection established", "server", serverURL.String())
			connection.recordBrokerLimits(connack)

			_, err := cm.Subscribe(context.Background(), &paho.Subscribe{
				Subscriptions: []paho.SubscribeOptions{
					{Topic: details.Topics.Inbox, QoS: 1},
				},
			})
			// The agent can close the connection while it subscribes. What
			// follows would then take from the next one what is its own.
			if managerCtx.Err() != nil {
				return
			}
			if err != nil {
				connection.logger.Error("failed to subscribe", "topic", details.Topics.Inbox, "error", err)
			} else {
				connection.logger.Info("successfully subscribed", "topic", details.Topics.Inbox)
			}

			// Call onReady hooks
			for _, hook := range connection.onReadyHooks {
				go func(h func(cm *autopaho.ConnectionManager, topics TokenResponseTopics)) {
					h(cm, details.Topics)
				}(hook)
			}

			// Start heartbeat session without blocking OnConnectionUp: StartHeartbeats
			// may wait for a prior session to drain on reconnect (OBS-2315 review).
			go connection.heartbeater.StartHeartbeats(heartbeatsCtx, details.Topics.Heartbeat, details.ClientID, connection.publishToTopic, func() {
				// Track heartbeat failures
				failCount := connection.heartbeatFailCount.Add(1)
				connection.logger.Error("heartbeat publish failed",
					"fail_count", failCount)

				// After 5 consecutive failures, trigger reconnect
				if failCount >= 5 {
					connection.logger.Warn("heartbeat publish failed 5 times, triggering JWT refresh and reconnect")
					select {
					case connection.reconnectChan <- struct{}{}:
					default:
						connection.logger.Debug("reconnect already in progress")
					}
					connection.heartbeatFailCount.Store(0)
				}
			})

			connection.messaging.sendCapabilities(ctx, backends, labels, configFile, func(ctx context.Context, payload []byte) error {
				_, err := cm.Publish(ctx, &paho.Publish{
					Topic:   details.Topics.Capabilities,
					Payload: payload,
					QoS:     1,
					Retain:  false,
				})
				if err != nil {
					capabilitiesFailCount++
					connection.logger.Error("failed to publish capabilities",
						"error", err,
						"fail_count", capabilitiesFailCount)

					// After 1 retry (2 failures), trigger reconnect
					if capabilitiesFailCount >= 2 {
						connection.logger.Warn("capabilities publish failed twice, triggering JWT refresh and reconnect")
						select {
						case connection.reconnectChan <- struct{}{}:
						default:
							connection.logger.Debug("reconnect already in progress")
						}
						capabilitiesFailCount = 0
					}
					return err
				}

				// Reset counter on success
				capabilitiesFailCount = 0
				connection.logger.Debug("capabilities sent",
					"topic", details.Topics.Capabilities,
					"payload", string(payload),
				)
				return nil
			})

			go connection.requestGroupMemberships(connCtx, cm, details.Topics.Outbox)
		},
		OnConnectionDown: func() bool {
			if connDown != nil {
				connDown()
			}
			// A connection the agent closed can be lost while it ends, when
			// the next one may be up already: the down hooks would stop what
			// belongs to that one. closeManager runs them.
			if managerCtx.Err() != nil {
				return false
			}
			return connection.onConnectionDown()
		},
		OnConnectError: func(err error) {
			connection.logger.Error("MQTT connection error", "error", err)
		},
		ClientConfig: paho.ClientConfig{
			ClientID: details.ClientID,
			OnPublishReceived: []func(paho.PublishReceived) (bool, error){
				func(pr paho.PublishReceived) (bool, error) {
					connection.onPublishReceived(pr.Packet.Topic, pr.Packet.Payload, details.AgentID)
					return true, nil
				},
			},
		},
	}

	// Set authentication if token is provided
	if details.Token != "" {
		connection.logger.Info("setting MQTT authentication", "client_id", details.ClientID, "zone", details.Zone)
		cfg.ConnectUsername = fmt.Sprintf("%s:%s", details.Zone, details.ClientID)
		cfg.ConnectPassword = []byte(details.Token)
	}

	// Create and start the connection manager under its own context, a child
	// of the long-lived one.
	cm, err := newConnectionManager(managerCtx, cfg)
	if err != nil {
		connection.logger.Error("failed to create MQTT connection", "error", err)
		managerCancel()
		connection.stopDispatchWorker()
		return err
	}
	connection.connectionManager.Store(cm)

	// Wait for the initial connection using waitCtx so the caller can interrupt
	// this wait independently of the connection's lifecycle context.
	awaitCtx, cancel := context.WithTimeout(waitCtx, 30*time.Second)
	defer cancel()

	err = cm.AwaitConnection(awaitCtx)
	if err != nil {
		connection.logger.Error("failed to establish initial MQTT connection", "error", err)
		return err
	}

	connection.logger.Debug("MQTT connection manager started successfully")
	return nil
}

// Reconnect reconnects to the MQTT broker with new connection details (e.g., refreshed JWT)
func (connection *MQTTConnection) Reconnect(ctx context.Context, waitCtx context.Context, details ConnectionDetails, backends map[string]backend.Backend, labels map[string]string, configFile string, timeout time.Duration) error {
	// Connect refuses these details too, but only after the working session
	// below is closed for them: refuse them while it is still up.
	if err := details.TLS.CheckBrokerURL(details.MQTTURL); err != nil {
		connection.logger.Error("refusing a MQTT broker URL the ca_bundle cannot verify", "error", err)
		return err
	}

	connection.logger.Info("reconnecting to MQTT broker with refreshed credentials")

	// Disconnect the existing connection, unless the agent has closed it
	// already: after Fleet refused its credentials, or its attempts to
	// refresh its token gave up.
	if connection.managerOpen() {
		// Use waitCtx for the disconnect timeout so shutdown can interrupt it.
		disconnectCtx, cancel := context.WithTimeout(waitCtx, timeout)
		connection.heartbeatsCancel()
		connection.heartbeater.stop(details.Topics.Heartbeat, connection.publishToTopic)
		err := connection.closeManager(disconnectCtx)
		cancel()
		if err != nil {
			connection.logger.Error("failed to disconnect during reconnect", "error", err)
			// Continue anyway to try to establish new connection
		}
	}

	// Reset failure counters
	connection.groupMembershipFailCount.Store(0)
	connection.heartbeatFailCount.Store(0)

	// Connect with new details; thread both contexts through.
	err := connection.Connect(ctx, waitCtx, details, backends, labels, configFile)
	if err != nil {
		return fmt.Errorf("failed to connect during reconnect: %w", err)
	}

	connection.logger.Debug("successfully reconnected to MQTT broker")
	return nil
}

// Disconnect disconnects from the MQTT broker. It is a no-op when no
// connection manager exists, or the agent has disconnected it already: the
// next attempts to refresh its token can give up too, and the agent can stop
// after that.
func (connection *MQTTConnection) Disconnect(ctx context.Context, heartbeatTopic string) error {
	if !connection.managerOpen() {
		if connection.connectionManager.Load() != nil {
			connection.logger.Debug("MQTT connection already closed")
		}
		return nil
	}

	// Only attempt the offline heartbeat if we have a real topic; callers like
	// the startup retry loop pass "" when no session was ever established.
	connection.heartbeatsCancel()
	if heartbeatTopic != "" {
		connection.heartbeater.stop(heartbeatTopic, connection.publishToTopic)
	}
	return connection.closeManager(ctx)
}

// closeManager closes the connection and waits for it to end, until ctx does.
// Its ready hooks can run during that wait, so the down hooks come after it:
// what the ready hooks started would use the closed connection. The dispatch
// worker stops last, when no new message can come.
func (connection *MQTTConnection) closeManager(ctx context.Context) error {
	connection.managerCancel()
	err := connection.connectionManager.Load().Disconnect(ctx)
	for _, hook := range connection.onDownHooks {
		hook()
	}
	connection.stopDispatchWorker()
	return err
}

// managerOpen reports whether there is a connection manager the agent has not
// closed.
func (connection *MQTTConnection) managerOpen() bool {
	return connection.connectionManager.Load() != nil && connection.managerCtx.Err() == nil
}

// requestGroupMemberships asks Fleet for the agent's group memberships on cm
// once groupsDelay has passed, unless the connection goes down or the agent
// closes it first (connCtx): the next connection asks on its own. It waits on
// its own goroutine: OnConnectionUp runs on autopaho's, and a disconnect could
// not complete, nor a lost connection be noticed, while it waited there.
func (connection *MQTTConnection) requestGroupMemberships(connCtx context.Context, cm *autopaho.ConnectionManager, outbox string) {
	select {
	case <-connCtx.Done():
		connection.logger.Debug("MQTT connection gone before asking for group memberships")
		return
	case <-time.After(connection.groupsDelay):
	}
	connection.messaging.sendGroupMembershipsRequest(connCtx, func(ctx context.Context, payload []byte) error {
		_, err := cm.Publish(ctx, &paho.Publish{
			Topic:   outbox,
			Payload: payload,
			QoS:     1,
			Retain:  false,
		})
		if err != nil {
			if connCtx.Err() != nil {
				return fmt.Errorf("%w: %w", errConnectionGone, err)
			}
			failCount := connection.groupMembershipFailCount.Add(1)
			connection.logger.Error("failed to publish group memberships request",
				"error", err,
				"fail_count", failCount)

			// After 1 retry (2 failures), trigger reconnect
			if failCount >= 2 {
				connection.logger.Warn("group membership publish failed twice, triggering JWT refresh and reconnect")
				select {
				case connection.reconnectChan <- struct{}{}:
				default:
					connection.logger.Debug("reconnect already in progress")
				}
				connection.groupMembershipFailCount.Store(0)
			}
			return err
		}

		// Reset counter on success
		connection.groupMembershipFailCount.Store(0)
		return nil
	})
}

func (connection *MQTTConnection) subscribeToTopic(topic string) error {
	_, err := connection.connectionManager.Load().Subscribe(context.Background(), &paho.Subscribe{
		Subscriptions: []paho.SubscribeOptions{
			{Topic: topic, QoS: 1},
		},
	})
	return err
}

func (connection *MQTTConnection) unsubscribeFromTopic(topic string) error {
	_, err := connection.connectionManager.Load().Unsubscribe(context.Background(), &paho.Unsubscribe{
		Topics: []string{topic},
	})
	return err
}

func (connection *MQTTConnection) publishToTopic(ctx context.Context, topic string, payload []byte) error {
	connection.logger.Debug("publishing to topic", "topic", topic, "payload", string(payload))
	_, err := connection.connectionManager.Load().Publish(ctx, &paho.Publish{
		Topic:   topic,
		Payload: payload,
		QoS:     0,
		Retain:  false,
	})
	if err != nil {
		connection.logger.Error("failed to publish to topic", "topic", topic, "error", err)
		return err
	}
	// Reset heartbeat failure counter on successful publish
	// (heartbeats use this function, so successful publish means connection is ok)
	connection.heartbeatFailCount.Store(0)
	return nil
}
