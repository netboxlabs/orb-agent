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

	err := brokerHandshake(t, addr, handshakes, ConnectionDetails{SkipTLS: true})

	assert.NoError(t, err, "skip_tls must reach the MQTT connection, not just the token request")
}

func TestConnect_RootCAs_AcceptsBrokerCertificateTheBundleSigned(t *testing.T) {
	cert, pool := privateCA(t)
	addr, handshakes := tlsOnlyBroker(t, cert)

	err := brokerHandshake(t, addr, handshakes, ConnectionDetails{RootCAs: pool})

	assert.NoError(t, err, "the CA bundle is what the broker's certificate is verified against")
}

func TestLoadCABundle_EmptyPathMeansSystemRoots(t *testing.T) {
	pool, err := LoadCABundle("")

	require.NoError(t, err)
	assert.Nil(t, pool)
}

func TestLoadCABundle_MissingFile(t *testing.T) {
	_, err := LoadCABundle(filepath.Join(t.TempDir(), "absent.pem"))

	require.Error(t, err)
	assert.Contains(t, err.Error(), "ca_bundle")
}

func TestLoadCABundle_NoCertificates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, []byte("not a certificate"), 0o600))

	_, err := LoadCABundle(path)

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
	pool, err := LoadCABundle(writeCABundle(t, server.Certificate()))
	require.NoError(t, err)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError + 1}))
	manager := NewAuthTokenManager(logger)
	manager.SetRootCAs(pool)

	token, err := manager.GetToken(context.Background(), server.URL, false, 5*time.Second, "id", "secret")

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

	_, err := manager.GetToken(context.Background(), server.URL, false, 5*time.Second, "id", "secret")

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
			ConnectionDetails{MQTTURL: scheme + "://" + listener.Addr().String(), Token: "t", AgentID: "a", ClientID: "a", Zone: "z", RootCAs: pool},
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
	manager.SetRootCAs(pool)

	_, err := manager.GetToken(context.Background(), server.URL, false, 5*time.Second, "id", "secret")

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
	manager.SetRootCAs(pool)

	_, err := manager.GetToken(context.Background(), redirecting.URL, false, 5*time.Second, "id", "secret")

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

	err := brokerHandshake(t, addr, handshakes, ConnectionDetails{RootCAs: unrelatedRoots(t)})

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
	manager.SetRootCAs(unrelatedRoots(t))

	_, err := manager.GetToken(context.Background(), server.URL, false, 5*time.Second, "id", "secret")

	require.Error(t, err)
	assert.Zero(t, requests.Load(), "the client secret must not reach a token endpoint the bundle did not sign")
}

// A token URL with no host is a config fault the transport would refuse on
// every attempt.
func TestRequireTLSTokenURL_RefusesURLWithoutHost(t *testing.T) {
	for _, tokenURL := range []string{"https:///token", "https://", "https://:8443/token"} {
		err := RequireTLSTokenURL(tokenURL)

		require.Error(t, err, tokenURL)
		assert.Contains(t, err.Error(), "host", tokenURL)
	}
	assert.NoError(t, RequireTLSTokenURL("https://fleet.example.com/token"))
}

// A token URL can carry credentials or query values, which a start-up error
// must not repeat.
func TestRequireTLSTokenURL_ErrorsDoNotRepeatTheURL(t *testing.T) {
	for _, tokenURL := range []string{
		"http://user:hunter2@fleet.example.com/token?key=hunter2",
		"https://user:hunter2@/token?key=hunter2",
		"https://user:hunter2@fleet.example.com:bad/token",
	} {
		err := RequireTLSTokenURL(tokenURL)

		require.Error(t, err, tokenURL)
		assert.Contains(t, err.Error(), "token_url")
		assert.NotContains(t, err.Error(), "hunter2")
	}
}

// A broker URL with no host cannot be dialed, with TLS or not.
func TestRequireTLSBrokerURL_RefusesURLWithoutHost(t *testing.T) {
	for _, brokerURL := range []string{"mqtts:///", "mqtts://:8883", "wss:///mqtt"} {
		err := RequireTLSBrokerURL(brokerURL)

		require.Error(t, err, brokerURL)
		assert.Contains(t, err.Error(), "host", brokerURL)
	}
	assert.NoError(t, RequireTLSBrokerURL("mqtts://broker.example.com:8883"))
}

// The broker's name goes into the TLS config, not left for the dialer to
// fill: autopaho's dial through all_proxy fills none, which sends no SNI and,
// with verification on, has no name to verify.
func TestBrokerTLSConfig_NamesTheBrokerHost(t *testing.T) {
	_, pool := privateCA(t)
	for rawURL, want := range map[string]string{
		"mqtts://fleet.example.com:8883": "fleet.example.com",
		"wss://fleet.example.com/mqtt":   "fleet.example.com",
		"mqtts://[::1]:8883":             "::1",
	} {
		serverURL, err := url.Parse(rawURL)
		require.NoError(t, err)

		cfg := brokerTLSConfig(serverURL, ConnectionDetails{SkipTLS: true, RootCAs: pool})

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
	manager.SetRootCAs(pool)

	_, err := manager.GetToken(context.Background(), redirecting.URL, false, 5*time.Second, "id", "secret")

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
		ConnectionDetails{MQTTURL: "mqtt://user:hunter2@127.0.0.1:1/?key=hunter2", Token: "t", AgentID: "a", ClientID: "a", Zone: "z", RootCAs: pool},
		map[string]backend.Backend{}, map[string]string{}, "")

	require.Error(t, err)
	assert.Contains(t, logs.String(), "ca_bundle")
	assert.NotContains(t, logs.String(), "hunter2")
	assert.NotContains(t, err.Error(), "hunter2")
}
