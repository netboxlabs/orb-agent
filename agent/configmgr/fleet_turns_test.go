package configmgr

import (
	"context"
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

// turnsManager returns a manager that runs its reset handler and its reconnect
// worker, and the calls they made so far to its connection. The token endpoint
// answers a refresh with status. During the first call named during, meanwhile
// runs. Two calls at once fail the test.
func turnsManager(t *testing.T, status int, during string, meanwhile func(*FleetConfigManager)) (mgr *FleetConfigManager, calls func() []string) {
	t.Helper()
	server, tokens := newScriptedTokenServer(t, time.Now().Add(time.Hour), status)
	t.Cleanup(server.Close)
	mockConn := &fleet.MockMQTTConnection{}
	mgr = newReconnectWorkerManager(t, mockConn, server.URL)
	mgr.connectionDetails.Token = "first token"
	mgr.monitorCtx, mgr.monitorCancel = context.WithCancel(context.Background())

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
	return mgr, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(made)
	}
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
			mgr, calls := turnsManager(t, tc.status, tc.during, tc.meanwhile)
			tc.first(mgr)
			require.Eventually(t, func() bool { return len(calls()) >= len(tc.want) }, 5*time.Second, time.Millisecond)
			assert.Equal(t, tc.want, calls())
		})
	}
}

// Shutdown can begin while a reset or a refresh waits for the other. The one
// that waited then leaves the connection to Stop, which closes it.
func TestFleetConfigManager_ShutdownEndsATurnThatWaits(t *testing.T) {
	for _, tc := range []struct {
		name      string
		first     func(*FleetConfigManager)
		during    string
		meanwhile func(*FleetConfigManager)
	}{
		{"a reset", askForARefresh, "reconnect with the new token", askForAReset},
		{"a refresh", askForAReset, "disconnect", askForARefresh},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr, calls := turnsManager(t, http.StatusOK, tc.during, func(mgr *FleetConfigManager) {
				tc.meanwhile(mgr)
				time.Sleep(100 * time.Millisecond) // it waits by then
				mgr.monitorCancel()
			})
			tc.first(mgr)
			mgr.goroutinesWg.Wait()
			assert.Equal(t, []string{tc.during}, calls())
		})
	}
}
