package configmgr

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/agent/configmgr/fleet"
)

// The signals a turn starts with.
func askForAReset(mgr *FleetConfigManager)   { mgr.resetChan <- struct{}{} }
func askForARefresh(mgr *FleetConfigManager) { mgr.reconnectChan <- struct{}{} }

// withExpiringToken has mgr take its token, which is good for an hour, for one
// that expires soon.
func withExpiringToken(mgr *FleetConfigManager) {
	buffer := 2 * 60 * 60
	mgr.config.OrbAgent.ConfigManager.Sources.Fleet.TokenReconnectBuffer = &buffer
}

// turnsManager returns a manager that runs its reset handler and its reconnect
// worker, on a mock connection, with the calls they made so far to it and what
// they logged. The token endpoint answers the refreshes with statuses, the last
// repeated. During the first call named during, meanwhile runs. Two calls at
// once fail the test.
func turnsManager(t *testing.T, during string, meanwhile func(*FleetConfigManager), statuses ...int) (mgr *FleetConfigManager, mockConn *fleet.MockMQTTConnection, calls func() []string, logs *recordingHandler) {
	t.Helper()
	server, tokens := newScriptedTokenServer(t, time.Now().Add(time.Hour), statuses...)
	t.Cleanup(server.Close)
	mockConn = &fleet.MockMQTTConnection{}
	mgr = newReconnectWorkerManager(t, mockConn, server.URL)
	mgr.connectionDetails.Token = "first token"
	mgr.connectionDetails.TokenExpiresAt = time.Now().Add(time.Hour)
	mgr.monitorCtx, mgr.monitorCancel = context.WithCancel(context.Background())
	logs = recordLogs(mgr)

	var turn, mu sync.Mutex
	var made []string
	var once sync.Once
	call := func(name string) {
		if !turn.TryLock() {
			t.Errorf("%s during another call", name)
			return
		}
		defer turn.Unlock()
		mu.Lock()
		made = append(made, name)
		mu.Unlock()
		if name == during {
			once.Do(func() {
				meanwhile(mgr)
				time.Sleep(100 * time.Millisecond) // for a call that does not wait
			})
		}
	}
	with := func(details fleet.ConnectionDetails) string {
		if details.Token == tokens.validJWT {
			return " with the new token"
		}
		return " with the " + details.Token
	}
	mockConn.OnConnect = func(details fleet.ConnectionDetails) { call("connect" + with(details)) }
	mockConn.OnReconnect = func(details fleet.ConnectionDetails) { call("reconnect" + with(details)) }
	mockConn.OnDisconnect = func(context.Context) { call("disconnect") }

	mgr.goroutinesWg.Go(func() { mgr.runResetHandler(10 * time.Second) })
	mgr.goroutinesWg.Go(func() {
		mgr.runReconnectWorker(mgr.monitorCtx, 10*time.Second, 2, time.Millisecond, time.Millisecond, time.Minute, time.Minute)
	})
	t.Cleanup(func() {
		mgr.monitorCancel()
		mgr.goroutinesWg.Wait()
	})
	calls = func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(made)
	}
	return mgr, mockConn, calls, logs
}

// A reset and a token refresh that come together replace the connection one
// after the other, and what is left has the newest token. Both at once can
// crash the agent, or leave it two connections that take the session from
// each other.
func TestFleetConfigManager_AResetAndATokenRefreshTakeTurns(t *testing.T) {
	for _, tc := range []struct {
		name      string
		first     func(*FleetConfigManager)
		during    string
		meanwhile func(*FleetConfigManager)
		status    int // the token endpoint's, for the refresh
		want      []string
	}{
		{
			"a reset waits for a refresh",
			askForARefresh, "reconnect with the new token", askForAReset, http.StatusOK,
			[]string{"reconnect with the new token", "disconnect", "connect with the new token"},
		},
		{
			"a refresh waits for a reset that disconnects",
			askForAReset, "disconnect", askForARefresh, http.StatusOK,
			[]string{"disconnect", "connect with the first token", "reconnect with the new token"},
		},
		{
			"a refresh waits for a reset that connects",
			askForAReset, "connect with the first token", askForARefresh, http.StatusOK,
			[]string{"disconnect", "connect with the first token", "reconnect with the new token"},
		},
		{
			"a refresh that gave up waits for a reset before it disconnects",
			askForAReset, "connect with the first token", askForARefresh, http.StatusInternalServerError,
			[]string{"disconnect", "connect with the first token", "disconnect"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr, _, calls, _ := turnsManager(t, tc.during, tc.meanwhile, tc.status)
			withExpiringToken(mgr)
			tc.first(mgr)
			requireCalls(t, tc.want, calls)
		})
	}
}

// requireCalls waits for the calls a manager is to make, and for one too many.
func requireCalls(t *testing.T, want []string, calls func() []string) {
	t.Helper()
	assert.Eventually(t, func() bool { return len(calls()) >= len(want) }, 5*time.Second, time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, want, calls())
}

// A reset that cannot connect the agent leaves that to a token refresh: one
// that waits for it already, or one it asks for. A token that has expired is
// not tried, since the broker refuses it for as long as the agent waits.
func TestFleetConfigManager_ARefreshConnectsTheAgentAResetCannot(t *testing.T) {
	for name, meanwhile := range map[string]func(*FleetConfigManager){
		"asked for by the reset": func(*FleetConfigManager) {},
		"waiting for the reset":  askForARefresh,
	} {
		t.Run(name, func(t *testing.T) {
			t.Run("a broker that does not answer", func(t *testing.T) {
				mgr, mockConn, calls, _ := turnsManager(t, "connect with the first token", meanwhile, http.StatusOK)
				mockConn.ConnectError = errors.New("the broker does not answer")
				askForAReset(mgr)
				requireCalls(t, []string{"disconnect", "connect with the first token", "reconnect with the new token"}, calls)
			})
			t.Run("an expired token", func(t *testing.T) {
				mgr, _, calls, logs := turnsManager(t, "disconnect", meanwhile, http.StatusOK)
				mgr.connectionDetails.TokenExpiresAt = expired()
				askForAReset(mgr)
				requireCalls(t, []string{"disconnect", "reconnect with the new token"}, calls)
				assert.Len(t, logs.matching(slog.LevelInfo, resetSkippedMsg), 1)
			})
		})
	}
}

// What the agent connects with says when its token expires, after the start and
// after a refresh.
func TestFleetConfigManager_ConnectionDetailsSayWhenTheTokenExpires(t *testing.T) {
	mockConn := &fleet.MockMQTTConnection{}
	mgr := startedOnMockConnection(t, mockConn)
	first := mockConn.LastConnectDetails().TokenExpiresAt
	require.False(t, first.IsZero())
	assert.Equal(t, mgr.authTokenManager.GetTokenExpiryTime(), first)

	require.NoError(t, mgr.refreshAndReconnect(context.Background(), time.Second))

	mgr.connMu.Lock()
	defer mgr.connMu.Unlock()
	assert.Greater(t, mgr.connectionDetails.TokenExpiresAt, first)
	assert.Equal(t, mgr.authTokenManager.GetTokenExpiryTime(), mgr.connectionDetails.TokenExpiresAt)
}

// Shutdown can begin while a reset or a refresh waits for the other. The one
// that waited then leaves the connection to Stop, which closes it, and reports
// no error for it.
func TestFleetConfigManager_ShutdownEndsATurnThatWaits(t *testing.T) {
	failed := func(n int) func(*FleetConfigManager, *recordingHandler) bool {
		return func(_ *FleetConfigManager, logs *recordingHandler) bool {
			return len(logs.matching(slog.LevelError, "refresh and reconnect attempt failed")) == n
		}
	}
	hasANewToken := func(_ *FleetConfigManager, logs *recordingHandler) bool {
		return len(logs.matching(slog.LevelDebug, "refreshed JWT and generated new topics")) == 1
	}
	for _, tc := range []struct {
		name      string
		first     func(*FleetConfigManager)
		during    string
		meanwhile func(*FleetConfigManager)
		statuses  []int
		waits     func(*FleetConfigManager, *recordingHandler) bool // it does next
		errors    int                                               // logged before shutdown begins
	}{
		{
			"a reset", askForARefresh, "reconnect with the new token", askForAReset,
			[]int{http.StatusOK},
			func(mgr *FleetConfigManager, _ *recordingHandler) bool { return len(mgr.resetChan) == 0 }, 0,
		},
		{"a refresh", askForAReset, "disconnect", askForARefresh, []int{http.StatusOK}, hasANewToken, 0},
		{
			"a refresh on its last attempt", askForAReset, "disconnect", askForARefresh,
			[]int{http.StatusInternalServerError, http.StatusOK},
			hasANewToken, 1,
		},
		{"a refresh that gave up", askForAReset, "disconnect", askForARefresh, []int{http.StatusInternalServerError}, failed(2), 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs *recordingHandler
			mgr, _, calls, logs := turnsManager(t, tc.during, func(mgr *FleetConfigManager) {
				tc.meanwhile(mgr)
				assert.Eventually(t, func() bool { return tc.waits(mgr, logs) }, 5*time.Second, time.Millisecond, "it does not get to its turn")
				time.Sleep(50 * time.Millisecond) // for the step to the lock
				mgr.monitorCancel()
			}, tc.statuses...)
			withExpiringToken(mgr)
			tc.first(mgr)
			mgr.goroutinesWg.Wait()
			assert.Equal(t, []string{tc.during}, calls())
			assert.Len(t, logs.matching(slog.LevelError, ""), tc.errors)
		})
	}
}

// The token endpoint can be down while the agent is connected, or its client
// connects it again after a reset that could not. An agent with a good token
// stays connected then, and tries again. One whose token expires soon
// disconnects, so Fleet sees it offline rather than stale.
func TestFleetConfigManager_ARefreshThatGaveUpDisconnectsAnAgentWithAnExpiringToken(t *testing.T) {
	longBuffer := 2 * 60 * 60
	for name, tc := range map[string]struct {
		expiresIn   time.Duration
		buffer      *int // token_reconnect_buffer, in seconds
		disconnects bool
	}{
		"good for an hour":                {time.Hour, nil, false},
		"good for a minute":               {time.Minute, nil, true},
		"within the buffer of the config": {time.Hour, &longBuffer, true},
		"expired":                         {-time.Hour, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			server, _ := newScriptedTokenServer(t, time.Now().Add(tc.expiresIn), http.StatusServiceUnavailable)
			defer server.Close()
			mockConn := &fleet.MockMQTTConnection{}
			mgr := newReconnectWorkerManager(t, mockConn, server.URL)
			mgr.config.OrbAgent.ConfigManager.Sources.Fleet.TokenReconnectBuffer = tc.buffer
			logs := recordLogs(mgr)
			startReconnectWorker(t, mgr, 2, time.Millisecond, time.Minute)

			askForARefresh(mgr)

			require.Eventually(t, func() bool { return len(logs.matching(slog.LevelError, exhaustedMsg)) > 1 }, 5*time.Second, time.Millisecond, "it does not try again")
			assert.Equal(t, tc.disconnects, mockConn.DisconnectCalled())
		})
	}
}

// A refresh can get a token the agent cannot use before it gives up, or before
// Fleet refuses the credentials. What counts then is the token the agent is
// connected with.
func TestFleetConfigManager_ARefreshThatFailedGoesByTheTokenOfTheConnection(t *testing.T) {
	for name, tc := range map[string]struct {
		second    int // the answer to the second attempt
		expiresIn time.Duration
	}{
		"attempts exhausted":  {http.StatusOK, time.Minute},
		"credentials refused": {http.StatusUnauthorized, -time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			server, tokens := newScriptedTokenServer(t, time.Now().Add(time.Hour), http.StatusOK, tc.second)
			defer server.Close()
			mockConn := &fleet.MockMQTTConnection{}
			mgr := newReconnectWorkerManager(t, mockConn, server.URL)
			mgr.connectionDetails.TokenExpiresAt = time.Now().Add(tc.expiresIn)
			tokens.mu.Lock()
			tokens.validJWT = fleet.RawJWTWithClaims(map[string]any{"exp": time.Now().Add(time.Hour).Unix()})
			tokens.mu.Unlock()
			startReconnectWorker(t, mgr, 2, time.Minute, time.Minute)

			askForARefresh(mgr)

			require.Eventually(t, mockConn.DisconnectCalled, 5*time.Second, time.Millisecond)
		})
	}
}

// The disconnect after a refresh that failed is cut short when shutdown begins,
// as a reset's is: Stop waits for the worker before it disconnects the agent
// itself.
func TestFleetConfigManager_ReconnectWorker_DisconnectIsCutShortByShutdown(t *testing.T) {
	for name, status := range map[string]int{
		"attempts exhausted":  http.StatusInternalServerError,
		"credentials refused": http.StatusUnauthorized,
	} {
		t.Run(name, func(t *testing.T) {
			server, _ := newScriptedTokenServer(t, expired(), status)
			defer server.Close()
			entered := make(chan struct{})
			mockConn := &fleet.MockMQTTConnection{OnDisconnect: func(ctx context.Context) {
				_, limited := ctx.Deadline()
				assert.True(t, limited, "without shutdown it has to end too")
				close(entered)
				<-ctx.Done()
			}}
			mgr := newReconnectWorkerManager(t, mockConn, server.URL)
			stop := startReconnectWorker(t, mgr, 1, time.Minute, time.Minute)
			askForARefresh(mgr)
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the worker never disconnected the agent")
			}
			stop()
		})
	}
}
