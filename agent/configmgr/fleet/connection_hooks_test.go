package fleet

import (
	"context"
	"log/slog"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/eclipse/paho.golang/autopaho"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/agent/backend"
	"github.com/netboxlabs/orb-agent/agent/config"
	"github.com/netboxlabs/orb-agent/agent/policies"
	"github.com/netboxlabs/orb-agent/agent/policymgr"
)

// minimal policy manager impl for constructor
type noopPM struct{}

func (noopPM) ManagePolicy(_ config.PolicyPayload)                                 {}
func (noopPM) RemovePolicyDataset(_ string, _ string, _ string, _ backend.Backend) {}
func (noopPM) GetPolicyState() ([]policies.PolicyData, error)                      { return nil, nil }

func (noopPM) GetRepo() policies.PolicyRepo { return nil }

func (noopPM) ApplyBackendPolicies(_ context.Context, _ string, _ backend.Backend) error { return nil }

func (noopPM) RemoveBackendPolicies(_ string, _ backend.Backend, _ bool) error { return nil }

func (noopPM) RemovePolicy(_ string, _ string, _ string) error { return nil }
func (noopPM) SetStarter(_ policymgr.BackendStarter)           {}
func (noopPM) BackendProcessReplaced(string)                   {}

type noopBackendState struct{}

func (noopBackendState) Get() map[string]*backend.State { return map[string]*backend.State{} }

func TestAddOnReadyHook_RegistersHook(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	reset := make(chan struct{}, 1)
	reconnect := make(chan struct{}, 1)
	conn := NewMQTTConnection(logger, noopPM{}, reset, reconnect, noopBackendState{}, nil)

	if len(conn.onReadyHooks) != 0 {
		t.Fatalf("expected 0 hooks initially, got %d", len(conn.onReadyHooks))
	}

	conn.AddOnReadyHook(func(_ *autopaho.ConnectionManager, _ TokenResponseTopics) {})

	if len(conn.onReadyHooks) != 1 {
		t.Fatalf("expected 1 hook after registration, got %d", len(conn.onReadyHooks))
	}
}

// A lost connection runs every down hook, in order, before onConnectionDown
// returns to the client, and the client keeps reconnecting.
func TestOnConnectionDown_RunsTheDownHooksBeforeTheClientReconnects(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	conn := NewMQTTConnection(logger, noopPM{}, make(chan struct{}, 1), make(chan struct{}, 1), noopBackendState{}, nil)

	var ran []int
	conn.AddOnDownHook(func() { ran = append(ran, 1) })
	conn.AddOnDownHook(func() { ran = append(ran, 2) })

	if !conn.onConnectionDown() {
		t.Fatal("onConnectionDown stopped the client reconnecting")
	}
	if len(ran) != 2 || ran[0] != 1 || ran[1] != 2 {
		t.Fatalf("down hooks ran %v, want [1 2]", ran)
	}
}

// A connection the agent closed can be lost while it ends, when the next one may
// be up already. The down hooks would stop what the next one's ready hooks
// started, so they do not run, and the closed one does not connect again.
func TestAConnectionTheAgentClosedRunsNoDownHooksWhenItIsLost(t *testing.T) {
	b := startTestBroker(t)
	conn, details, _ := newBrokerConnection(t, b)
	var lost []func() bool // what the client calls for each connection it loses
	prev := newConnectionManager
	newConnectionManager = func(ctx context.Context, cfg autopaho.ClientConfig) (*autopaho.ConnectionManager, error) {
		lost = append(lost, cfg.OnConnectionDown)
		return prev(ctx, cfg)
	}
	t.Cleanup(func() { newConnectionManager = prev })
	connectToBroker(t, conn, b, details)
	connectToBroker(t, conn, b, details)
	conn.AddOnDownHook(func() { t.Error("a down hook ran") })
	t.Cleanup(func() { conn.onDownHooks = nil })

	require.Len(t, lost, 2)
	assert.False(t, lost[0](), "the closed connection connects again")
}

// Closing a connection runs the down hooks once it has ended and before the next
// one starts: a ready hook can have run while the agent was closing it, and what
// that hook started would use the closed connection.
func TestClosingAConnectionRunsTheDownHooksOnceItHasEnded(t *testing.T) {
	for name, tc := range map[string]struct {
		closing func(conn *MQTTConnection, details ConnectionDetails) error
		want    []string
	}{
		"by a disconnect": {
			func(conn *MQTTConnection, _ ConnectionDetails) error {
				return conn.Disconnect(context.Background(), testHeartbeatTopic)
			},
			[]string{"start", "down"},
		},
		"by a reconnect": {
			func(conn *MQTTConnection, details ConnectionDetails) error {
				return conn.Reconnect(context.Background(), context.Background(), details, nil, nil, "", 5*time.Second)
			},
			[]string{"start", "down", "start"},
		},
		"by the next connect": {
			func(conn *MQTTConnection, details ConnectionDetails) error {
				return conn.Connect(context.Background(), context.Background(), details, nil, nil, "")
			},
			[]string{"start", "down", "start"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := startTestBroker(t)
			conn, details, _ := newBrokerConnection(t, b)
			var did []string
			var manager *autopaho.ConnectionManager
			withNewConnectionManager(t, func(start func() (*autopaho.ConnectionManager, error)) (cm *autopaho.ConnectionManager, err error) {
				did = append(did, "start")
				manager, err = start()
				return manager, err
			})
			conn.AddOnDownHook(func() {
				select {
				case <-manager.Done():
				default:
					t.Error("a down hook ran before the connection ended")
				}
				did = append(did, "down")
			})
			connectToBroker(t, conn, b, details)

			require.NoError(t, tc.closing(conn, details))

			assert.Equal(t, tc.want, slices.Compact(slices.Clone(did)))
		})
	}
}

// The agent can close a connection that is still subscribing, and stop waiting
// for it to end. Its ready hooks do not run any more: they would take from the
// next connection what its own started.
func TestAConnectionTheAgentClosedRunsNoReadyHooks(t *testing.T) {
	b := startTestBroker(t)
	b.silenceSubscribes()
	conn, details, rec := newBrokerConnection(t, b)
	var manager *autopaho.ConnectionManager
	withNewConnectionManager(t, func(start func() (*autopaho.ConnectionManager, error)) (cm *autopaho.ConnectionManager, err error) {
		manager, err = start()
		return manager, err
	})
	conn.AddOnReadyHook(func(*autopaho.ConnectionManager, TokenResponseTopics) { t.Error("a ready hook ran") })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, conn.Connect(context.Background(), ctx, details, nil, nil, ""))

	atOnce, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, conn.Disconnect(atOnce, testHeartbeatTopic), context.DeadlineExceeded)
	b.drop()

	select {
	case <-manager.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the connection did not end")
	}
	time.Sleep(50 * time.Millisecond) // for a hook on its own goroutine
	assert.Empty(t, rec.errorLines())
}

// Closing the last connection, which the next connect does, can wait for a
// broker that does not answer. Shutdown ends that wait.
func TestShutdownEndsTheWaitForTheLastConnection(t *testing.T) {
	b := startTestBroker(t)
	b.silenceSubscribes()
	conn, details, _ := newBrokerConnection(t, b)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, conn.Connect(context.Background(), ctx, details, nil, nil, ""))
	t.Cleanup(func() {
		b.drop()
		_ = conn.Disconnect(context.Background(), "")
	})
	shutdown, begin := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, begin)

	started := time.Now()
	require.Error(t, conn.Connect(context.Background(), shutdown, details, nil, nil, ""))

	assert.Less(t, time.Since(started), 2*time.Second)
}

// Each connection hands its own topics to the hooks, which run on goroutines the
// next connect does not wait for.
func TestConnect_HandsItsTopicsToTheReadyHooks(t *testing.T) {
	b := startTestBroker(t)
	conn, first, _ := newBrokerConnection(t, b)
	first.Topics.Ingest, first.Topics.Telemetry = "otlp/1", "telemetry/1"
	second := first
	second.Topics.Ingest, second.Topics.Telemetry = "otlp/2", "telemetry/2"
	got := make(chan TokenResponseTopics, 2)
	conn.AddOnReadyHook(func(_ *autopaho.ConnectionManager, topics TokenResponseTopics) { got <- topics })

	connectToBroker(t, conn, b, first)
	connectToBroker(t, conn, b, second)

	require.Eventually(t, func() bool { return len(got) == 2 }, 5*time.Second, time.Millisecond, "a hook did not run")
	assert.ElementsMatch(t, []TokenResponseTopics{first.Topics, second.Topics}, []TokenResponseTopics{<-got, <-got})
}
