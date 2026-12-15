package fleet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
