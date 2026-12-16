package fleet

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/agent/backend"
)

// privateCA is a certificate no system root signed, as a Fleet deployment
// with its own CA serves, and a pool that trusts it.
func privateCA(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	source := httptest.NewUnstartedServer(nil)
	source.StartTLS()
	defer source.Close()
	pool := x509.NewCertPool()
	pool.AddCert(source.Certificate())
	return source.TLS.Certificates[0], pool
}

// writeCABundle writes cert as a PEM file and returns its path.
func writeCABundle(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	require.NoError(t, os.WriteFile(path, pemBytes, 0o600))
	return path
}

// tlsOnlyBroker listens for TLS on a loopback port with cert and reports how
// each client's handshake ended. It never speaks MQTT: the handshake is all
// these tests look at.
func tlsOnlyBroker(t *testing.T, cert tls.Certificate) (addr string, handshakes <-chan error) {
	t.Helper()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	results := make(chan error, 16)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				err := conn.(*tls.Conn).Handshake()
				select {
				case results <- err:
				default:
				}
			}(conn)
		}
	}()
	return listener.Addr().String(), results
}

// brokerHandshake makes one Connect to an mqtts broker at addr, with the TLS
// settings of details, and returns how the broker saw the first handshake end.
func brokerHandshake(t *testing.T, addr string, handshakes <-chan error, details ConnectionDetails) error {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError + 1}))
	connection := NewMQTTConnection(logger, noopPM{}, make(chan struct{}, 1), make(chan struct{}, 1), noopBackendState{}, nil)

	details.MQTTURL = "mqtts://" + addr
	details.Token = "test_token"
	details.AgentID = "test-agent-id"
	details.ClientID = "test-agent-id"
	details.Zone = "test-zone"
	details.Topics = TokenResponseTopics{Inbox: "test/topic"}

	ctx, cancel := context.WithCancel(context.Background())
	connectDone := make(chan struct{})
	go func() {
		defer close(connectDone)
		_ = connection.Connect(ctx, ctx, details, map[string]backend.Backend{}, map[string]string{}, "")
	}()
	defer func() {
		cancel()
		<-connectDone
	}()

	select {
	case err := <-handshakes:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the broker saw no TLS handshake")
		return nil
	}
}

func TestConnect_VerifiesBrokerCertificateAgainstSystemRootsByDefault(t *testing.T) {
	cert, _ := privateCA(t)
	addr, handshakes := tlsOnlyBroker(t, cert)

	err := brokerHandshake(t, addr, handshakes, ConnectionDetails{})

	assert.Error(t, err, "a broker certificate no system root signed is refused")
}

func TestConnect_SkipTLS_AcceptsUnverifiedBrokerCertificate(t *testing.T) {
	cert, _ := privateCA(t)
	addr, handshakes := tlsOnlyBroker(t, cert)

	err := brokerHandshake(t, addr, handshakes, ConnectionDetails{TLS: TLSPolicy{skipVerify: true}})

	assert.NoError(t, err, "skip_tls must reach the MQTT connection, not just the token request")
}

func TestConnect_RootCAs_AcceptsBrokerCertificateTheBundleSigned(t *testing.T) {
	cert, pool := privateCA(t)
	addr, handshakes := tlsOnlyBroker(t, cert)

	err := brokerHandshake(t, addr, handshakes, ConnectionDetails{TLS: TLSPolicy{rootCAs: pool}})

	assert.NoError(t, err, "the CA bundle is what the broker's certificate is verified against")
}

func TestLoadCABundle_EmptyPathMeansSystemRoots(t *testing.T) {
	pool, err := loadCABundle("")

	require.NoError(t, err)
	assert.Nil(t, pool)
}

func TestLoadCABundle_MissingFile(t *testing.T) {
	_, err := loadCABundle(filepath.Join(t.TempDir(), "absent.pem"))

	require.Error(t, err)
	assert.Contains(t, err.Error(), "ca_bundle")
}

func TestLoadCABundle_NoCertificates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, []byte("not a certificate"), 0o600))

	_, err := loadCABundle(path)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "no parseable certificates")
}

// tokenServer is a TLS token endpoint with a certificate no system root signed.
func tokenServer(t *testing.T) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "token", ExpiresIn: 3600})
	}))
	t.Cleanup(server.Close)
	return server
}

func TestGetToken_RootCAs_AcceptsTokenEndpointTheBundleSigned(t *testing.T) {
	server := tokenServer(t)
	pool, err := loadCABundle(writeCABundle(t, server.Certificate()))
	require.NoError(t, err)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError + 1}))
	manager := NewAuthTokenManager(logger)
	policy := TLSPolicy{rootCAs: pool}

	token, err := manager.GetToken(context.Background(), server.URL, policy, 5*time.Second, "id", "secret")

	require.NoError(t, err)
	assert.Equal(t, "token", token.AccessToken)

	// A refresh uses the bundle too.
	_, err = manager.RefreshToken(context.Background())
	assert.NoError(t, err)
}

func TestGetToken_WithoutRootCAs_RefusesTokenEndpointNoSystemRootSigned(t *testing.T) {
	server := tokenServer(t)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError + 1}))
	manager := NewAuthTokenManager(logger)

	_, err := manager.GetToken(context.Background(), server.URL, TLSPolicy{}, 5*time.Second, "id", "secret")

	assert.Error(t, err)
}

// A bundle says the broker is to be verified, which a plain connection cannot
// do: Connect refuses one before it dials, so the token never goes in clear.
func TestConnect_RootCAs_RefusesPlaintextBrokerURL(t *testing.T) {
	_, pool := privateCA(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	dialed := make(chan struct{}, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_ = conn.Close()
		dialed <- struct{}{}
	}()

	for _, scheme := range []string{"mqtt", "tcp", "ws"} {
		logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError + 1}))
		connection := NewMQTTConnection(logger, noopPM{}, make(chan struct{}, 1), make(chan struct{}, 1), noopBackendState{}, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err = connection.Connect(ctx, ctx,
			ConnectionDetails{MQTTURL: scheme + "://" + listener.Addr().String(), Token: "t", AgentID: "a", ClientID: "a", Zone: "z", TLS: TLSPolicy{rootCAs: pool}},
			map[string]backend.Backend{}, map[string]string{}, "")
		cancel()

		require.Error(t, err, scheme)
		assert.Contains(t, err.Error(), "ca_bundle", scheme)
	}
	select {
	case <-dialed:
		t.Fatal("the broker was dialed without TLS")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestGetToken_RootCAs_RefusesPlaintextTokenURL(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "token", ExpiresIn: 3600})
	}))
	t.Cleanup(server.Close)
	_, pool := privateCA(t)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError + 1}))
	manager := NewAuthTokenManager(logger)
	policy := TLSPolicy{rootCAs: pool}

	_, err := manager.GetToken(context.Background(), server.URL, policy, 5*time.Second, "id", "secret")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "ca_bundle")
	assert.Zero(t, requests.Load(), "the client secret must not go to a plain token endpoint")
}

// A token endpoint the bundle vouches for cannot send the request on to a
// plain one.
func TestGetToken_RootCAs_RefusesRedirectToPlaintext(t *testing.T) {
	var plainRequests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		plainRequests.Add(1)
		_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "token", ExpiresIn: 3600})
	}))
	t.Cleanup(plain.Close)
	redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirecting.Close)
	pool := x509.NewCertPool()
	pool.AddCert(redirecting.Certificate())
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError + 1}))
	manager := NewAuthTokenManager(logger)
	policy := TLSPolicy{rootCAs: pool}

	_, err := manager.GetToken(context.Background(), redirecting.URL, policy, 5*time.Second, "id", "secret")

	require.Error(t, err)
	assert.Zero(t, plainRequests.Load(), "the client secret must not follow a redirect to a plain endpoint")
}

// unrelatedRoots is a pool of one CA that signed none of the servers in these
// tests: a ca_bundle for some other deployment.
func unrelatedRoots(t *testing.T) *x509.CertPool {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "unrelated CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

// A bundle replaces the roots; it does not switch verification off.
func TestConnect_RootCAs_RefusesBrokerCertificateTheBundleDidNotSign(t *testing.T) {
	cert, _ := privateCA(t)
	addr, handshakes := tlsOnlyBroker(t, cert)

	err := brokerHandshake(t, addr, handshakes, ConnectionDetails{TLS: TLSPolicy{rootCAs: unrelatedRoots(t)}})

	assert.Error(t, err, "a broker certificate the bundle did not sign is refused")
}

func TestGetToken_RootCAs_RefusesTokenEndpointTheBundleDidNotSign(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "token", ExpiresIn: 3600})
	}))
	t.Cleanup(server.Close)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError + 1}))
	manager := NewAuthTokenManager(logger)
	policy := TLSPolicy{rootCAs: unrelatedRoots(t)}

	_, err := manager.GetToken(context.Background(), server.URL, policy, 5*time.Second, "id", "secret")

	require.Error(t, err)
	assert.Zero(t, requests.Load(), "the client secret must not reach a token endpoint the bundle did not sign")
}

// A token URL with no host is a config fault the transport would refuse on
// every attempt.
func TestCheckTokenURL_RefusesURLWithoutHost(t *testing.T) {
	for _, tokenURL := range []string{"https:///token", "https://", "https://:8443/token"} {
		err := strictPolicy(t).CheckTokenURL(tokenURL)

		require.Error(t, err, tokenURL)
		assert.Contains(t, err.Error(), "host", tokenURL)
	}
	assert.NoError(t, strictPolicy(t).CheckTokenURL("https://fleet.example.com/token"))
}

// A token URL can carry credentials or query values, which a start-up error
// must not repeat.
func TestCheckTokenURL_ErrorsDoNotRepeatTheURL(t *testing.T) {
	for _, tokenURL := range []string{
		"http://user:hunter2@fleet.example.com/token?key=hunter2",
		"https://user:hunter2@/token?key=hunter2",
		"https://user:hunter2@fleet.example.com:bad/token",
	} {
		err := strictPolicy(t).CheckTokenURL(tokenURL)

		require.Error(t, err, tokenURL)
		assert.Contains(t, err.Error(), "token_url")
		assert.NotContains(t, err.Error(), "hunter2")
	}
}

// A broker URL with no host cannot be dialed, with TLS or not.
func TestCheckBrokerURL_RefusesURLWithoutHost(t *testing.T) {
	for _, brokerURL := range []string{"mqtts:///", "mqtts://:8883", "wss:///mqtt"} {
		err := strictPolicy(t).CheckBrokerURL(brokerURL)

		require.Error(t, err, brokerURL)
		assert.Contains(t, err.Error(), "host", brokerURL)
	}
	assert.NoError(t, strictPolicy(t).CheckBrokerURL("mqtts://broker.example.com:8883"))
}

// The broker's name goes into the TLS config, not left for the dialer to
// fill: autopaho's dial through all_proxy fills none, which sends no SNI and,
// with verification on, has no name to verify.
func TestTLSPolicy_BrokerConfigNamesTheBrokerHost(t *testing.T) {
	_, pool := privateCA(t)
	for rawURL, want := range map[string]string{
		"mqtts://fleet.example.com:8883": "fleet.example.com",
		"wss://fleet.example.com/mqtt":   "fleet.example.com",
		"mqtts://[::1]:8883":             "::1",
	} {
		serverURL, err := url.Parse(rawURL)
		require.NoError(t, err)

		cfg := TLSPolicy{skipVerify: true, rootCAs: pool}.brokerConfig(serverURL)

		assert.Equal(t, want, cfg.ServerName, rawURL)
		assert.True(t, cfg.InsecureSkipVerify)
		assert.Same(t, pool, cfg.RootCAs)
	}
}

// A refused redirect's destination can carry credentials, which neither the
// error nor the log repeats.
func TestGetToken_RootCAs_RefusedRedirectDoesNotRepeatItsURL(t *testing.T) {
	redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://user:hunter2@127.0.0.1:1/token?key=hunter2", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirecting.Close)
	pool := x509.NewCertPool()
	pool.AddCert(redirecting.Certificate())
	var logs bytes.Buffer
	manager := NewAuthTokenManager(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	policy := TLSPolicy{rootCAs: pool}

	_, err := manager.GetToken(context.Background(), redirecting.URL, policy, 5*time.Second, "id", "secret")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "ca_bundle")
	assert.NotContains(t, err.Error(), "hunter2")
	assert.NotContains(t, logs.String(), "hunter2")
}

// The broker URL is Fleet's to name and can carry credentials, which the log
// of a refusal does not repeat.
func TestConnect_RootCAs_RefusalDoesNotLogTheBrokerURL(t *testing.T) {
	_, pool := privateCA(t)
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	connection := NewMQTTConnection(logger, noopPM{}, make(chan struct{}, 1), make(chan struct{}, 1), noopBackendState{}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := connection.Connect(ctx, ctx,
		ConnectionDetails{MQTTURL: "mqtt://user:hunter2@127.0.0.1:1/?key=hunter2", Token: "t", AgentID: "a", ClientID: "a", Zone: "z", TLS: TLSPolicy{rootCAs: pool}},
		map[string]backend.Backend{}, map[string]string{}, "")

	require.Error(t, err)
	assert.Contains(t, logs.String(), "ca_bundle")
	assert.NotContains(t, logs.String(), "hunter2")
	assert.NotContains(t, err.Error(), "hunter2")
}

// strictPolicy is the policy of a Fleet source with a ca_bundle.
func strictPolicy(t *testing.T) TLSPolicy {
	t.Helper()
	_, pool := privateCA(t)
	return TLSPolicy{rootCAs: pool}
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// The zero policy is a Fleet source with neither option: the system roots,
// and nothing asked of the URLs.
func TestTLSPolicy_ZeroValueAsksNothingOfTheURLs(t *testing.T) {
	var policy TLSPolicy

	assert.NoError(t, policy.CheckTokenURL("http://fleet.example.com/token"))
	assert.NoError(t, policy.CheckBrokerURL("mqtt://fleet.example.com:1883"))
	cfg := policy.ClientConfig()
	assert.False(t, cfg.InsecureSkipVerify)
	assert.Nil(t, cfg.RootCAs)
}

func TestNewTLSPolicy_BundleMakesItStrict(t *testing.T) {
	server := tokenServer(t)

	policy, err := NewTLSPolicy(false, writeCABundle(t, server.Certificate()), quietLogger())

	require.NoError(t, err)
	assert.NotNil(t, policy.ClientConfig().RootCAs)
	assert.Error(t, policy.CheckTokenURL("http://fleet.example.com/token"))
	assert.Error(t, policy.CheckBrokerURL("mqtt://fleet.example.com:1883"))
	assert.NoError(t, policy.CheckTokenURL("https://fleet.example.com/token"))
	assert.NoError(t, policy.CheckBrokerURL("mqtts://fleet.example.com:8883"))
}

// skip_tls verifies nothing, so a bundle set with it is dropped, and with it
// what the bundle asks of the URLs; the policy says so in the log.
func TestNewTLSPolicy_SkipTLSDropsTheBundle(t *testing.T) {
	server := tokenServer(t)
	var logs bytes.Buffer

	policy, err := NewTLSPolicy(true, writeCABundle(t, server.Certificate()), slog.New(slog.NewTextHandler(&logs, nil)))

	require.NoError(t, err)
	cfg := policy.ClientConfig()
	assert.True(t, cfg.InsecureSkipVerify)
	assert.Nil(t, cfg.RootCAs)
	assert.NoError(t, policy.CheckTokenURL("http://fleet.example.com/token"))
	assert.NoError(t, policy.CheckBrokerURL("mqtt://fleet.example.com:1883"))
	assert.Contains(t, logs.String(), "ca_bundle is ignored")
}

// A bundle that cannot be read is a fault with skip_tls too.
func TestNewTLSPolicy_UnreadableBundleIsAnErrorEvenWithSkipTLS(t *testing.T) {
	for _, skipTLS := range []bool{false, true} {
		_, err := NewTLSPolicy(skipTLS, filepath.Join(t.TempDir(), "absent.pem"), quietLogger())

		require.Error(t, err)
		assert.Contains(t, err.Error(), "ca_bundle")
	}
}

// A refresh that names a broker a strict policy refuses is turned away before
// the working session is closed for it: Connect would refuse it too, but only
// after Reconnect had disconnected.
func TestReconnect_RefusedBrokerURLKeepsTheWorkingSession(t *testing.T) {
	withGroupMembershipsRequestDelay(t, 10*time.Millisecond)
	b := startTestBroker(t)
	conn, details, _ := newBrokerConnection(t, b)
	connectToBroker(t, conn, b, details)
	connected := b.connections()
	refreshed := details
	refreshed.TLS = strictPolicy(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := conn.Reconnect(context.Background(), ctx, refreshed, map[string]backend.Backend{}, map[string]string{}, "", time.Second)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "ca_bundle")
	assert.True(t, conn.managerOpen(), "the working session must stay open")
	assert.Equal(t, connected, b.connections(), "the broker must see no new connection")
}

// redirectingTokenServer is a TLS token endpoint that answers the token
// request with a 307 to location, and a pool that trusts it.
func redirectingTokenServer(t *testing.T, location func(self *httptest.Server) string) (*httptest.Server, TLSPolicy) {
	t.Helper()
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "token", ExpiresIn: 3600})
			return
		}
		w.Header().Set("Location", location(server))
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	t.Cleanup(server.Close)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return server, TLSPolicy{rootCAs: pool}
}

// A 307 carries the request body, the client secret in it, to wherever it
// points. Under a bundle that is the token endpoint's own origin or nowhere:
// another origin the bundle happens to trust is still not the one configured.
func TestGetToken_RootCAs_RefusesRedirectToAnotherOrigin(t *testing.T) {
	var otherRequests atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherRequests.Add(1)
		_ = json.NewEncoder(w).Encode(TokenResponse{AccessToken: "token", ExpiresIn: 3600})
	}))
	t.Cleanup(other.Close)
	server, policy := redirectingTokenServer(t, func(*httptest.Server) string { return other.URL + "/token" })
	manager := NewAuthTokenManager(quietLogger())

	_, err := manager.GetToken(context.Background(), server.URL, policy, 5*time.Second, "id", "secret")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "ca_bundle")
	assert.Zero(t, otherRequests.Load(), "the client secret must not follow a redirect to another origin")
}

func TestGetToken_RootCAs_FollowsRedirectWithinTheTokenEndpointsOrigin(t *testing.T) {
	server, policy := redirectingTokenServer(t, func(self *httptest.Server) string { return self.URL + "/moved" })
	manager := NewAuthTokenManager(quietLogger())

	token, err := manager.GetToken(context.Background(), server.URL, policy, 5*time.Second, "id", "secret")

	require.NoError(t, err)
	assert.Equal(t, "token", token.AccessToken)
}

// A refused redirect says nothing of either URL: not of the destination, a
// part of which Go takes for the scheme when it has none, nor of the
// configured token URL.
func TestGetToken_RootCAs_RefusedRedirectRepeatsNeitherURL(t *testing.T) {
	for _, location := range []string{
		"hunter2:pw@fleet.example.com/token",
		"https:///token?key=hunter2",
		"http://fleet.example.com/token?key=hunter2",
	} {
		server, policy := redirectingTokenServer(t, func(*httptest.Server) string { return location })
		var logs bytes.Buffer
		manager := NewAuthTokenManager(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))

		_, err := manager.GetToken(context.Background(), server.URL+"/token?key=tokensecret", policy, 5*time.Second, "id", "secret")

		require.Error(t, err, location)
		assert.Contains(t, err.Error(), "ca_bundle", location)
		for _, secret := range []string{"hunter2", "tokensecret"} {
			assert.NotContains(t, err.Error(), secret, location)
			assert.NotContains(t, logs.String(), secret, location)
		}
	}
}

// A token URL the policy refuses is refused before GetToken logs it or hands
// it to the HTTP client, whose errors quote it.
func TestGetToken_RootCAs_RefusedTokenURLIsNotLogged(t *testing.T) {
	var logs bytes.Buffer
	manager := NewAuthTokenManager(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	_, err := manager.GetToken(context.Background(), "https://user:hunter2@fleet.example.com:bad/token", strictPolicy(t), 5*time.Second, "id", "secret")

	require.Error(t, err)
	assert.NotContains(t, err.Error(), "hunter2")
	assert.NotContains(t, logs.String(), "hunter2")
}

// Hosts are the same only when their bytes are, give or take ASCII case:
// Unicode folding calls some names equal that the transport dials apart.
func TestSameOrigin(t *testing.T) {
	parse := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		return u
	}
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"https://fleet.example.com/a", "https://FLEET.example.com:443/b", true},
		{"https://fleet.example.com:8443/a", "https://fleet.example.com:8443/b", true},
		{"https://fleet.example.com/a", "https://fleet.example.com:8443/b", false},
		{"https://fleet.example.com/a", "https://other.example.com/b", false},
		{"https://Kexample.com/a", "https://kexample.com/b", false}, // KELVIN SIGN folds to k
		{"https:///a", "https:///b", false},
	} {
		assert.Equal(t, tc.want, sameOrigin(parse(tc.a), parse(tc.b)), "%s vs %s", tc.a, tc.b)
	}
}
