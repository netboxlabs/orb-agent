package secretsmgr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	delinea "github.com/DelineaXPM/delinea-common/api"
	"github.com/DelineaXPM/tss-sdk-go/v3/server"
	vault "github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/agent/config"
)

func TestGotNoAnswer(t *testing.T) {
	transport := &url.Error{Op: "Get", URL: "https://vault.example", Err: errors.New("connection refused")}
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"no error":                         {nil, false},
		"a secret not found":               {errors.New("secret not found: app/password"), false},
		"a connection refused":             {fmt.Errorf("get secret: %w", transport), true},
		"a timeout":                        {fmt.Errorf("no answer within 10s: %w", context.DeadlineExceeded), true},
		"a 503":                            {&statusError{status: http.StatusServiceUnavailable}, true},
		"a 408":                            {&statusError{status: http.StatusRequestTimeout}, true},
		"a 429":                            {&statusError{status: http.StatusTooManyRequests}, true},
		"a 404":                            {&statusError{status: http.StatusNotFound}, false},
		"a 401":                            {&statusError{status: http.StatusUnauthorized}, false},
		"a 403":                            {&statusError{status: http.StatusForbidden}, false},
		"a 400 marked as no answer":        {noAnswerError{&statusError{status: http.StatusBadRequest}}, true},
		"Vault sealed (503)":               {fmt.Errorf("read: %w", &vault.ResponseError{StatusCode: http.StatusServiceUnavailable}), true},
		"Vault forbidden (403)":            {fmt.Errorf("read: %w", &vault.ResponseError{StatusCode: http.StatusForbidden}), false},
		"Secret Server 500":                {fmt.Errorf("get secret: %w", &server.HTTPError{StatusCode: http.StatusInternalServerError}), true},
		"Secret Server 404":                {fmt.Errorf("get secret: %w", &server.HTTPError{StatusCode: http.StatusNotFound}), false},
		"Secret Server unreachable":        {fmt.Errorf("get secret: %w", fmt.Errorf("%w: dial tcp: refused", delinea.ErrTransport)), true},
		"Secret Server too slow":           {fmt.Errorf("get secret: %w", fmt.Errorf("%w: no response headers", delinea.ErrTimeout)), true},
		"Secret Server refused the login":  {fmt.Errorf("get secret: %w", fmt.Errorf("%w: invalid_grant", delinea.ErrAuth)), false},
		"DSV 502":                          {fmt.Errorf("get secret: %w", &dsvHTTPError{StatusCode: http.StatusBadGateway}), true},
		"DSV token refused (401)":          {fmt.Errorf("fetching token: %w", &dsvHTTPError{StatusCode: http.StatusUnauthorized}), false},
		"a status wins over the transport": {fmt.Errorf("%w: %w", &statusError{status: http.StatusNotFound}, transport), false},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, gotNoAnswer(tc.err))
		})
	}
}

// logBuffer collects a logger's JSON records.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

// messages returns the records at level, by message.
func (l *logBuffer) messages(level string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(l.buf.String()), "\n") {
		var rec struct {
			Level string `json:"level"`
			Msg   string `json:"msg"`
		}
		if json.Unmarshal([]byte(line), &rec) == nil && rec.Level == level {
			out = append(out, rec.Msg)
		}
	}
	return out
}

// A poll whose read gets no answer keeps the value held: it reports no
// policy, keeps serving the value to a policy resolved meanwhile, and logs
// the outage at ERROR once, however many polls it lasts, and at INFO once
// when the provider answers again. A read the provider answers with a
// failure still stops the policies.
func TestPollingBase_AReadWithNoAnswerKeepsTheValueHeld(t *testing.T) {
	s := newStubFetcher()
	s.setValue("k", "v1")
	logs := &logBuffer{}
	b := &pollingBase{}
	b.init(context.Background(), slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo})), "scheme", s.fn)
	got := make(chan map[string]error, 4)
	b.RegisterUpdatePoliciesCallback(func(m map[string]error) { got <- m })

	v, err := b.resolveBody("k", "policy-a")
	require.NoError(t, err)
	require.Equal(t, "v1", v)

	unavailable := fmt.Errorf("get secret: %w", &statusError{status: http.StatusServiceUnavailable, msg: "HTTP 503"})
	s.setError("k", unavailable)
	b.pollSecrets()
	b.pollSecrets()
	requireNoChange(t, got)
	v, err = b.resolveBody("k", "policy-b")
	require.NoError(t, err, "a policy delivered during the outage is served the value held")
	require.Equal(t, "v1", v)
	require.NoError(t, b.Unresolved("policy-a"))
	assert.Equal(t, []string{"Secret store does not answer; policies keep the secret values they hold until it does"},
		logs.messages("ERROR"), "logged once for the two polls")

	s.setValue("k", "v1")
	b.pollSecrets()
	requireNoChange(t, got)
	assert.Contains(t, logs.messages("INFO"), "Secret store answers again")

	s.setError("k", &statusError{status: http.StatusNotFound, msg: "secret not found"})
	b.pollSecrets()
	changed := receiveChange(t, got)
	require.ErrorContains(t, changed["policy-a"], "secret not found", "an answer that the secret is gone stops the policies")
	require.ErrorContains(t, changed["policy-b"], "secret not found")
}

// A reference whose first read got no answer has no value to keep: the
// policy fails, and the poll that reads it applies the policy again.
func TestPollingBase_AFirstReadWithNoAnswerFailsThePolicy(t *testing.T) {
	s := newStubFetcher()
	s.setError("k", fmt.Errorf("get: %w", &url.Error{Op: "Get", URL: "https://x", Err: errors.New("connection refused")}))
	b := newBaseForTest(t, "scheme", s.fn)
	got := make(chan map[string]error, 4)
	b.RegisterUpdatePoliciesCallback(func(m map[string]error) { got <- m })

	_, err := b.resolveBody("k", "policy-a")
	require.Error(t, err)
	b.pollSecrets()
	requireNoChange(t, got)

	s.setValue("k", "v1")
	b.pollSecrets()
	changed := receiveChange(t, got)
	require.Contains(t, changed, "policy-a")
	require.NoError(t, changed["policy-a"])
}

// storeOutage is what each store's tests below need: a manager with policy-a
// resolved, a way to make the provider stop answering (or answer again), and
// a way to make it answer that the secret is gone.
type storeOutage struct {
	poller  *pollingBase
	resolve func(policyID string) (string, error)
	outage  func(on bool)
	gone    func()
}

// requireNoAnswerKeepsRunningThenAnswerStops checks, for one store, that a
// poll whose reads get no answer stops no policy and serves the value held,
// and that one the provider answers with a missing secret stops them.
func requireNoAnswerKeepsRunningThenAnswerStops(t *testing.T, s storeOutage) {
	t.Helper()
	got := make(chan map[string]error, 4)
	s.poller.RegisterUpdatePoliciesCallback(func(m map[string]error) { got <- m })
	v, err := s.resolve("policy-a")
	require.NoError(t, err)
	require.Equal(t, "v1", v)

	s.outage(true)
	s.poller.pollSecrets()
	requireNoChange(t, got)
	v, err = s.resolve("policy-b")
	require.NoError(t, err, "served the value held")
	require.Equal(t, "v1", v)

	s.outage(false)
	s.gone()
	s.poller.pollSecrets()
	changed := receiveChange(t, got)
	require.Error(t, changed["policy-a"])
	require.Error(t, changed["policy-b"])
}

func TestCyberArkPolling_NoAnswerKeepsRunning(t *testing.T) {
	for name, outage := range map[string]struct {
		status int
		body   string
	}{
		"a 503":                             {http.StatusServiceUnavailable, ""},
		"a 500 while the password changes":  {http.StatusInternalServerError, `{"ErrorCode":"APPAP282E","ErrorMsg":"Password [x] is currently being changed by the CPM"}`},
		"a 400 that the Vault is unreached": {http.StatusBadRequest, `{"ErrorCode":"APPBC007E","ErrorMsg":"Connection to the Vault has failed"}`},
		"a 400 that the backend is down":    {http.StatusBadRequest, `{"ErrorCode":"APPAP007E","ErrorMsg":"Connection to the backend has failed"}`},
		"a 404 without CCP's body":          {http.StatusNotFound, "<html>Not Found</html>"},
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeCCP()
			defer fake.Close()
			fake.set("orb-agent", "Lab", "Acc", map[string]any{"Content": "v1"})
			c := newCyberarkManagerForTest(t, fake, config.CyberArkManager{})
			requireNoAnswerKeepsRunningThenAnswerStops(t, storeOutage{
				poller:  &c.pollingBase,
				resolve: func(id string) (string, error) { return c.resolveBody("Lab/Acc", id) },
				outage: func(on bool) {
					if on {
						fake.answerEveryRequestWith(outage.status, outage.body)
					} else {
						fake.answerEveryRequestWith(0, "")
					}
				},
				gone: func() { fake.delete("orb-agent", "Lab", "Acc") },
			})
		})
	}
}

// CCP's 403 for an AppID that fails its authentication check is an answer:
// the policies stop.
func TestCyberArkPolling_ARevokedAppIDStops(t *testing.T) {
	fake := newFakeCCP()
	defer fake.Close()
	fake.set("orb-agent", "Lab", "Acc", map[string]any{"Content": "v1"})
	c := newCyberarkManagerForTest(t, fake, config.CyberArkManager{})
	got := make(chan map[string]error, 1)
	c.RegisterUpdatePoliciesCallback(func(m map[string]error) { got <- m })
	_, err := c.resolveBody("Lab/Acc", "policy-a")
	require.NoError(t, err)

	fake.answerEveryRequestWith(http.StatusForbidden, `{"ErrorCode":"APPAP306E","ErrorMsg":"App failed on authentication check"}`)
	c.pollSecrets()
	require.ErrorContains(t, receiveChange(t, got)["policy-a"], "APPAP306E")
}

func TestDopplerPolling_NoAnswerKeepsRunning(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			fake := newFakeDopplerServer()
			defer fake.Close()
			fake.set("orb", "prd", "API_KEY", "v1")
			d := newDopplerManagerForTest(t, fake, config.DopplerManager{Project: "orb", Config: "prd"})
			requireNoAnswerKeepsRunningThenAnswerStops(t, storeOutage{
				poller:  &d.pollingBase,
				resolve: func(id string) (string, error) { return d.resolveBody("API_KEY", id) },
				outage: func(on bool) {
					if on {
						fake.answerEveryRequestWith(status)
					} else {
						fake.answerEveryRequestWith(0)
					}
				},
				gone: func() { fake.delete("orb", "prd", "API_KEY") },
			})
		})
	}
}

func TestDSVPolling_NoAnswerKeepsRunning(t *testing.T) {
	var unavailable atomic.Bool
	srv := newFakeDSVServerWith(func(endpoints http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if unavailable.Load() {
				http.Error(w, `{"message":"unavailable"}`, http.StatusServiceUnavailable)
				return
			}
			endpoints.ServeHTTP(w, r)
		})
	})
	t.Cleanup(srv.Close)
	srv.setSecret("servers/prod-db", map[string]any{"password": "v1"})
	d := newTestDSVManager(t, srv, nil)
	requireNoAnswerKeepsRunningThenAnswerStops(t, storeOutage{
		poller:  &d.pollingBase,
		resolve: func(id string) (string, error) { return d.resolveBody("servers/prod-db/password", id) },
		outage:  unavailable.Store,
		gone: func() {
			srv.mu.Lock()
			delete(srv.secrets, "servers/prod-db")
			srv.mu.Unlock()
		},
	})
}

// fakeKV is a Vault KV v2 mount "secret" holding one secret, app, which can be
// made to answer 503 (a sealed Vault) or 404.
type fakeKV struct {
	*httptest.Server
	mu     sync.Mutex
	status int // 0: answer with the secret
}

func newFakeKV(t *testing.T) *fakeKV {
	t.Helper()
	f := &fakeKV{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		status := f.status
		f.mu.Unlock()
		if r.URL.Path != "/v1/secret/data/app" {
			status = http.StatusNotFound
		}
		w.Header().Set("Content-Type", "application/json")
		if status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"errors":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"data":{"password":"v1"},"metadata":{"version":1,"created_time":"2026-12-01T00:00:00Z","deletion_time":"","destroyed":false}}}`))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeKV) answerWith(status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = status
}

func TestVaultPolling_NoAnswerKeepsRunning(t *testing.T) {
	kv := newFakeKV(t)
	cfg := vault.DefaultConfig()
	cfg.Address = kv.URL
	cfg.MaxRetries = 0
	client, err := vault.NewClient(cfg)
	require.NoError(t, err)
	client.SetToken("test-token")
	vm := newTestVaultManager(context.Background(), newTestLogger(), client, nil)
	requireNoAnswerKeepsRunningThenAnswerStops(t, storeOutage{
		poller:  &vm.pollingBase,
		resolve: func(id string) (string, error) { return vm.resolveBody("secret/app/password", id) },
		outage: func(on bool) {
			if on {
				kv.answerWith(http.StatusServiceUnavailable)
			} else {
				kv.answerWith(0)
			}
		},
		gone: func() { kv.answerWith(http.StatusNotFound) },
	})
}

// A Vault answer cut short, here by an HTTP/2 stream reset partway through its
// body, is no answer: Vault's client reports it with the transport's own
// error, not a status or a missing secret. A 404 that follows is an answer.
func TestVaultPolling_AnAnswerCutShortKeepsRunning(t *testing.T) {
	const (
		answer = iota
		cutShort
		notFound
	)
	var mode atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path != "/v1/secret/data/app" || mode.Load() == notFound:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":[]}`))
		case mode.Load() == cutShort:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":{"data":`))
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		default:
			_, _ = w.Write([]byte(`{"data":{"data":{"password":"v1"},"metadata":{"version":1,"created_time":"2026-12-01T00:00:00Z","deletion_time":"","destroyed":false}}}`))
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	cfg := vault.DefaultConfig()
	cfg.Address = srv.URL
	cfg.HttpClient = srv.Client()
	cfg.MaxRetries = 0
	client, err := vault.NewClient(cfg)
	require.NoError(t, err)
	client.SetToken("test-token")
	vm := newTestVaultManager(context.Background(), newTestLogger(), client, nil)

	mode.Store(cutShort)
	_, err = vm.fetch("secret/app/password")
	require.Error(t, err)
	require.True(t, gotNoAnswer(err), "an answer cut short is no answer: %v", err)
	mode.Store(answer)

	requireNoAnswerKeepsRunningThenAnswerStops(t, storeOutage{
		poller:  &vm.pollingBase,
		resolve: func(id string) (string, error) { return vm.resolveBody("secret/app/password", id) },
		outage: func(on bool) {
			if on {
				mode.Store(cutShort)
			} else {
				mode.Store(answer)
			}
		},
		gone: func() { mode.Store(notFound) },
	})
}
