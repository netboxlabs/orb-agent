package configmgr

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse/paho.golang/autopaho"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/agent/backend"
	"github.com/netboxlabs/orb-agent/agent/config"
	"github.com/netboxlabs/orb-agent/agent/configmgr/fleet"
	"github.com/netboxlabs/orb-agent/agent/otlpbridge"
	"github.com/netboxlabs/orb-agent/agent/policies"
	"github.com/netboxlabs/orb-agent/agent/policymgr"
)

// mockPolicyManagerForFleet implements the PolicyManager interface for fleet testing
type mockPolicyManagerForFleet struct {
	mock.Mock
}

func (m *mockPolicyManagerForFleet) ManagePolicy(payload config.PolicyPayload) {
	m.Called(payload)
}

func (m *mockPolicyManagerForFleet) RemovePolicyDataset(policyID string, datasetID string, beName string, be backend.Backend) {
	m.Called(policyID, datasetID, beName, be)
}

func (m *mockPolicyManagerForFleet) GetPolicyState() ([]policies.PolicyData, error) {
	args := m.Called()
	return args.Get(0).([]policies.PolicyData), args.Error(1)
}

func (m *mockPolicyManagerForFleet) GetRepo() policies.PolicyRepo {
	args := m.Called()
	val := args.Get(0)
	if val == nil {
		return nil
	}
	return val.(policies.PolicyRepo)
}

func (m *mockPolicyManagerForFleet) ApplyBackendPolicies(_ context.Context, name string, be backend.Backend) error {
	args := m.Called(name, be)
	return args.Error(0)
}

func (m *mockPolicyManagerForFleet) RemoveBackendPolicies(_ string, be backend.Backend, permanently bool) error {
	args := m.Called(be, permanently)
	return args.Error(0)
}

func (m *mockPolicyManagerForFleet) RemovePolicy(policyID string, policyName string, beName string) error {
	args := m.Called(policyID, policyName, beName)
	return args.Error(0)
}

func (m *mockPolicyManagerForFleet) SetStarter(_ policymgr.BackendStarter) {}

func (m *mockPolicyManagerForFleet) BackendProcessReplaced(string) {}

type mockBackendState struct {
	mock.Mock
}

func (m *mockBackendState) Get() map[string]*backend.State {
	return m.Called().Get(0).(map[string]*backend.State)
}

// findAvailablePort finds an available port by listening on port 0 and returning the assigned port
func findAvailablePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", ":0")
	require.NoError(t, err, "failed to find available port")
	defer func() {
		_ = listener.Close()
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return addr.Port
}

func TestFleetConfigManager_Start_TokenError(t *testing.T) {
	// Arrange
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Create config with invalid token URL
	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						TokenURL:     "http://invalid.nonexistent.url:99999",
						ClientID:     "test_client",
						ClientSecret: "test_secret",
					},
				},
			},
		},
	}

	backends := make(map[string]backend.Backend)

	// Use a short-lived context so the startup retry loop exits quickly.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Act
	err := fleetManager.Start(ctx, cfg, backends)

	// Assert
	assert.Error(t, err)
}

func TestFleetConfigManager_Start_ConnectError(t *testing.T) {
	// Arrange
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)

	// Create mock MQTT connection that returns a connection error immediately
	mockConn := &fleet.MockMQTTConnection{
		ConnectError: fmt.Errorf("mqtt connection failed: invalid URL"),
	}
	fleetManager := newFleetConfigManagerWithConnection(logger, mockPMgr, &mockBackendState{}, mockConn)

	// Create mock HTTP server for token endpoint
	// Use a valid JWT token so parsing succeeds and we reach the connection step
	validJWT := fleet.RawJWTWithClaims(map[string]any{
		"orb:org_id":   "test-org",
		"orb:zone":     "default",
		"orb:agent_id": "test-agent",
		"client_id":    "test-client",
		"iat":          1516239022,
		"ext": map[string]any{
			"orb:mqtt_url": "mqtt://test.example.com:1883",
		},
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		response := fleet.TokenResponse{
			AccessToken: validJWT,
			MQTTURL:     "mqtt://test.example.com:1883",
			ExpiresIn:   3600,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						TokenURL:     server.URL,
						SkipTLS:      true, // Skip TLS verification for test server
						ClientID:     "test_client",
						ClientSecret: "test_secret",
					},
				},
			},
		},
	}

	backends := make(map[string]backend.Backend)

	// Use a short-lived context so the startup retry loop exits quickly.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Act
	err := fleetManager.Start(ctx, cfg, backends)

	// Assert
	assert.Error(t, err)
}

func TestFleetConfigManager_GetContext(t *testing.T) {
	// Arrange
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	originalCtx := context.Background()
	type contextKey string
	const testKey contextKey = "test_key"
	testCtx := context.WithValue(originalCtx, testKey, "test_value")

	// Act
	resultCtx := fleetManager.GetContext(testCtx)

	// Assert
	assert.Equal(t, testCtx, resultCtx, "GetContext should return the context as-is")

	// Verify the context value is preserved
	assert.Equal(t, "test_value", resultCtx.Value(testKey))
}

func TestFleetConfigManager_Start_WithJWTTopicGeneration(t *testing.T) {
	// This test verifies that the Start method correctly generates topics from JWT claims

	mqttURL := "mqtt://test.example.com:1883"
	// Create a valid JWT token with orb-prefixed claims used by parseJWTClaims
	validJWT := fleet.RawJWTWithClaims(map[string]any{
		"orb:org_id":   "integration-org",
		"orb:zone":     "default",
		"orb:agent_id": "test-agent",
		"client_id":    "test-client",
		"iat":          1516239022,
		"ext": map[string]any{
			"orb:mqtt_url": mqttURL,
		},
	})

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)

	// Create mock MQTT connection that returns a connection error
	mockConn := &fleet.MockMQTTConnection{
		ConnectError: fmt.Errorf("mqtt connection failed: connection refused"),
	}
	fleetManager := newFleetConfigManagerWithConnection(logger, mockPMgr, &mockBackendState{}, mockConn)

	// Create mock HTTP server that returns a JWT token
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		response := fleet.TokenResponse{
			AccessToken: validJWT,
			MQTTURL:     mqttURL,
			ExpiresIn:   3600,
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	// Create test config with ephemeral port (0) to avoid port conflicts
	ephemeralPort := 0
	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						TokenURL:           server.URL,
						SkipTLS:            true,
						ClientID:           "test_client_id",
						ClientSecret:       "test_client_secret",
						OTLPBridgeGRPCPort: &ephemeralPort,
						OTLPBridgeHTTPPort: &ephemeralPort,
					},
				},
			},
		},
	}

	// Mock backends
	backends := make(map[string]backend.Backend)

	// Use a short-lived context so the startup retry loop exits quickly.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// The Start method should succeed in generating topics from JWT claims,
	// but fail at the MQTT connection step (which is mocked to return an error)
	err := fleetManager.Start(ctx, cfg, backends)

	// We expect an error because the mock connection returns an error,
	// but we want to verify that topic generation succeeded
	// (The error should be related to MQTT connection, not JWT parsing)
	require.Error(t, err)
	// The error may be the mocked connection error or context cancellation from the retry loop.
	errorMsg := strings.ToLower(err.Error())
	assert.True(t,
		strings.Contains(errorMsg, "mqtt") ||
			strings.Contains(errorMsg, "connection") ||
			strings.Contains(errorMsg, "cancelled") ||
			strings.Contains(errorMsg, "deadline"),
		"Expected connection-related or cancellation error, got: %s", err.Error())
}

func TestFleetConfigManager_configToSafeString(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	tests := []struct {
		name         string
		clientSecret string
		wantSecret   string
		wantErr      bool
		checkInYAML  bool
	}{
		{
			name:         "sanitizes non-empty client secret",
			clientSecret: "my-super-secret-password",
			wantSecret:   "********",
			wantErr:      false,
			checkInYAML:  true,
		},
		{
			name:         "empty client secret remains empty",
			clientSecret: "",
			wantSecret:   "",
			wantErr:      false,
			checkInYAML:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			cfg := config.Config{
				Version: 1.0,
				OrbAgent: config.OrbAgent{
					ConfigManager: config.ManagerConfig{
						Active: "orb",
						Sources: config.Sources{
							Fleet: config.FleetManager{
								TokenURL:     "https://example.com/token",
								ClientID:     "test-client-id",
								ClientSecret: tt.clientSecret,
								SkipTLS:      false,
							},
						},
					},
				},
			}

			// Act
			result, err := fleetManager.configToSafeString(cfg)

			// Assert
			if tt.wantErr {
				assert.Error(t, err)
				return
			}

			require.NoError(t, err)
			assert.NotEmpty(t, result)

			// Verify the original secret is not in the output
			if tt.clientSecret != "" {
				assert.NotContains(t, result, tt.clientSecret, "original secret should not be in output")
			}

			// Verify the expected secret is in the YAML output
			if tt.checkInYAML {
				assert.Contains(t, result, tt.wantSecret, "sanitized secret should be in output")
				// YAML can use either single or double quotes, so check for either
				assert.True(t,
					strings.Contains(result, "client_secret: '********'") ||
						strings.Contains(result, "client_secret: \"********\"") ||
						strings.Contains(result, "client_secret: ********"),
					"client_secret should be masked in YAML output")
			}
		})
	}
}

// TestFleetConfigManager_configToSafeString_MasksEveryCredential gives each
// credential the agent's config can hold for its secrets managers and config
// sources a value of its own. The config is reported to Fleet in the agent's
// capabilities, which Fleet stores and shows to anyone in the org who can read
// the agent, and logged at DEBUG, so none of the values may be in it. Every
// value of a Vault login's auth_args is masked but those of the fields that
// name no credential, whatever the login method: a method the agent has no
// names for is masked whole.
func TestFleetConfigManager_configToSafeString_MasksEveryCredential(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	fleetManager := newFleetConfigManager(logger, &mockPolicyManagerForFleet{}, &mockBackendState{}, nil)

	for _, tc := range []struct {
		name        string
		credentials []string
		// kept are lines of the reported config that stay as configured.
		kept      []string
		configure func(*config.OrbAgent)
	}{{
		name:        "vault approle",
		credentials: []string{"approle-role-id-value", "approle-secret-id-value"},
		kept:        []string{"mount_path: approle", "wrapping_token: true"},
		configure: func(a *config.OrbAgent) {
			a.SecretsManager.Sources.Vault.Auth = "approle"
			a.SecretsManager.Sources.Vault.AuthArgs = map[string]any{
				"role_id": "approle-role-id-value", "secret_id": "approle-secret-id-value", "mount_path": "approle", "wrapping_token": true,
			}
		},
	}, {
		name:        "vault login method the agent has no names for",
		credentials: []string{"aws-access-key-value", "aws-secret-key-value", "aws-session-value", "nested-credential-value", "listed-credential-value"},
		kept:        []string{"mount_path: aws"},
		configure: func(a *config.OrbAgent) {
			a.SecretsManager.Sources.Vault.Auth = "aws"
			a.SecretsManager.Sources.Vault.AuthArgs = map[string]any{
				"access_key": "aws-access-key-value", "secret_key": "aws-secret-key-value", "session": "aws-session-value",
				"mount_path": "aws",
				"options":    map[string]any{"header": "nested-credential-value"},
				"values":     []any{"listed-credential-value"},
			}
		},
	}, {
		// A proxy that asks for basic auth in front of Vault.
		name:        "vault address with a user and password",
		credentials: []string{"proxyuser", "Pr0xy-pa55word"},
		kept:        []string{"address: https://********@vault.example.com:8200"},
		configure: func(a *config.OrbAgent) {
			a.SecretsManager.Sources.Vault.Address = "https://proxyuser:Pr0xy-pa55word@vault.example.com:8200"
			a.SecretsManager.Sources.Vault.Auth = "token"
			a.SecretsManager.Sources.Vault.AuthArgs = map[string]any{"token": "vault-token-value"}
		},
	}, {
		name: "vault kubernetes",
		kept: []string{"role: orb-agent", "service_account_file: /var/run/secrets/kubernetes.io/serviceaccount/token", "mount_path: kubernetes"},
		configure: func(a *config.OrbAgent) {
			a.SecretsManager.Sources.Vault.Auth = "kubernetes"
			a.SecretsManager.Sources.Vault.AuthArgs = map[string]any{
				"role": "orb-agent", "service_account_file": "/var/run/secrets/kubernetes.io/serviceaccount/token", "mount_path": "kubernetes",
			}
		},
	}, {
		// A custom role_id or secret_id can be all digits; written unquoted,
		// YAML decodes it into auth_args as a number, and the login still
		// sends it as a string.
		name:        "vault approle written as numbers",
		credentials: []string{"4242424242", "8675309123"},
		configure: func(a *config.OrbAgent) {
			a.SecretsManager.Sources.Vault.Auth = "approle"
			a.SecretsManager.Sources.Vault.AuthArgs = map[string]any{"role_id": 4242424242, "secret_id": uint64(8675309123), "wrapping_token": false}
		},
	}, {
		name:        "vault userpass password written as a number",
		credentials: []string{"135792468"},
		configure: func(a *config.OrbAgent) {
			a.SecretsManager.Sources.Vault.Auth = "userpass"
			a.SecretsManager.Sources.Vault.AuthArgs = map[string]any{"username": "agent", "password": 135792468}
		},
	}, {
		name:        "vault token",
		credentials: []string{"vault-token-value"},
		configure: func(a *config.OrbAgent) {
			a.SecretsManager.Sources.Vault.Auth = "token"
			a.SecretsManager.Sources.Vault.AuthArgs = map[string]any{"token": "vault-token-value"}
		},
	}, {
		name:        "vault userpass",
		credentials: []string{"userpass-password-value"},
		kept:        []string{"username: agent"},
		configure: func(a *config.OrbAgent) {
			a.SecretsManager.Sources.Vault.Auth = "userpass"
			a.SecretsManager.Sources.Vault.AuthArgs = map[string]any{"username": "agent", "password": "userpass-password-value"}
		},
	}, {
		name:        "vault ldap",
		credentials: []string{"ldap-password-value"},
		configure: func(a *config.OrbAgent) {
			a.SecretsManager.Sources.Vault.Auth = "ldap"
			a.SecretsManager.Sources.Vault.AuthArgs = map[string]any{"username": "agent", "password": "ldap-password-value"}
		},
	}, {
		name:        "delinea, doppler and dsv",
		credentials: []string{"delinea-password-value", "doppler-token-value", "dsv-client-secret-value"},
		configure: func(a *config.OrbAgent) {
			a.SecretsManager.Sources.Delinea.Password = "delinea-password-value"
			a.SecretsManager.Sources.Doppler.Token = "doppler-token-value"
			a.SecretsManager.Sources.DSV.ClientSecret = "dsv-client-secret-value"
		},
	}, {
		name:        "git and fleet config sources",
		credentials: []string{"git-password-value", "git-private-key-value", "github-app-private-key-value", "fleet-client-secret-value"},
		configure: func(a *config.OrbAgent) {
			a.ConfigManager.Sources.Git.Password = "git-password-value"
			a.ConfigManager.Sources.Git.PrivateKey = "git-private-key-value"
			a.ConfigManager.Sources.Git.GitHubApp.PrivateKey = "github-app-private-key-value"
			a.ConfigManager.Sources.Fleet.ClientSecret = "fleet-client-secret-value"
		},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Config{Version: 1.0}
			tc.configure(&cfg.OrbAgent)

			result, err := fleetManager.configToSafeString(cfg)
			require.NoError(t, err)
			for _, credential := range tc.credentials {
				assert.NotContains(t, result, credential)
			}
			if len(tc.credentials) > 0 {
				assert.Contains(t, result, "'********'")
			}
			for _, line := range tc.kept {
				assert.Contains(t, result, line)
			}
		})
	}
}

// TestFleetConfigManager_ReportsTheConfigAsWritten reports the config the
// agent handed it as written, with its secret references, not the one it
// starts with, in which the agent resolved them; without one, the config it
// starts with.
func TestFleetConfigManager_ReportsTheConfigAsWritten(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	fleetManager := newFleetConfigManager(logger, &mockPolicyManagerForFleet{}, &mockBackendState{}, nil)
	withTarget := func(target string) config.Config {
		return config.Config{OrbAgent: config.OrbAgent{Backends: map[string]any{
			"common": map[string]any{"diode": map[string]any{"target": target}},
		}}}
	}
	resolved := withTarget("grpcs://resolved.example.com")

	reported, err := fleetManager.configToSafeString(resolved)
	require.NoError(t, err)
	assert.Contains(t, reported, "grpcs://resolved.example.com", "without a config as written, the one it starts with")

	fleetManager.ReportConfig(withTarget("${vault://secret/diode/target}"))
	reported, err = fleetManager.configToSafeString(resolved)
	require.NoError(t, err)
	assert.Contains(t, reported, "${vault://secret/diode/target}")
	assert.NotContains(t, reported, "resolved.example.com")
}

func TestFleetConfigManager_configToSafeString_DoesNotModifyOriginal(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Arrange
	originalSecret := "my-secret-password"
	cfg := config.Config{
		Version: 1.0,
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						TokenURL:     "https://example.com/token",
						ClientID:     "test-client-id",
						ClientSecret: originalSecret,
					},
				},
			},
		},
	}

	// Act
	_, err := fleetManager.configToSafeString(cfg)

	// Assert
	require.NoError(t, err)
	// The original config should not be modified (we're modifying a copy)
	// Note: Due to Go's pass-by-value semantics, the original is preserved
	assert.Equal(t, originalSecret, cfg.OrbAgent.ConfigManager.Sources.Fleet.ClientSecret,
		"original config should not be modified")
}

func TestFleetConfigManager_MonitorTokenExpiry_Configuration(t *testing.T) {
	// Test that monitorTokenExpiry uses default values when config is not set
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Set config with no monitoring settings (should use defaults)
	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						TokenURL:     "https://example.com/token",
						ClientID:     "test-client-id",
						ClientSecret: "test-secret",
					},
				},
			},
		},
	}
	fleetManager.config = cfg

	// Initialize monitor context
	fleetManager.monitorCtx, fleetManager.monitorCancel = context.WithCancel(context.Background())

	// Start monitor in a goroutine
	done := make(chan bool)
	go func() {
		fleetManager.monitorTokenExpiry()
		done <- true
	}()

	// Cancel monitor context to stop the monitor
	fleetManager.monitorCancel()

	// Wait for monitor to stop
	select {
	case <-done:
		// Monitor stopped successfully
	case <-time.After(100 * time.Millisecond):
		t.Fatal("monitor did not stop within timeout")
	}
}

func TestFleetConfigManager_MonitorTokenExpiry_CustomConfiguration(t *testing.T) {
	// Test that monitorTokenExpiry uses custom config values
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Set config with custom monitoring settings
	checkInterval := 60
	reconnectBuffer := 180
	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						TokenURL:                 "https://example.com/token",
						ClientID:                 "test-client-id",
						ClientSecret:             "test-secret",
						TokenExpiryCheckInterval: &checkInterval,
						TokenReconnectBuffer:     &reconnectBuffer,
					},
				},
			},
		},
	}
	fleetManager.config = cfg

	// Initialize monitor context
	fleetManager.monitorCtx, fleetManager.monitorCancel = context.WithCancel(context.Background())

	// Start monitor in a goroutine
	done := make(chan bool)
	go func() {
		fleetManager.monitorTokenExpiry()
		done <- true
	}()

	// Cancel monitor context to stop the monitor
	fleetManager.monitorCancel()

	// Wait for monitor to stop
	select {
	case <-done:
		// Monitor stopped successfully
	case <-time.After(100 * time.Millisecond):
		t.Fatal("monitor did not stop within timeout")
	}
}

func TestFleetConfigManager_Stop_CancelsMonitor(t *testing.T) {
	// Test that Stop() properly cancels the token expiry monitor
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Initialize monitor context
	fleetManager.monitorCtx, fleetManager.monitorCancel = context.WithCancel(context.Background())

	// Verify monitor context is not cancelled initially
	select {
	case <-fleetManager.monitorCtx.Done():
		t.Fatal("monitor context should not be cancelled initially")
	default:
		// Good, context is not cancelled
	}

	// Call Stop()
	ctx := context.Background()
	err := fleetManager.Stop(ctx)

	// Assert
	require.NoError(t, err)

	// Verify monitor context is now cancelled
	select {
	case <-fleetManager.monitorCtx.Done():
		// Good, context is cancelled
	case <-time.After(50 * time.Millisecond):
		t.Fatal("monitor context should be cancelled after Stop()")
	}
}

func TestFleetConfigManager_Stop_HandlesNilMonitorCancel(t *testing.T) {
	// Test that Stop() handles nil monitorCancel gracefully
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Don't initialize monitorCancel (should be nil)
	fleetManager.monitorCancel = nil

	// Call Stop() - should not panic
	ctx := context.Background()
	err := fleetManager.Stop(ctx)

	// Assert
	require.NoError(t, err)
}

func TestFleetConfigManager_MonitorTokenExpiry_DetectsExpiredToken(t *testing.T) {
	// Test that monitor detects expired token and triggers reconnection
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Set up config
	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						TokenURL:     "https://example.com/token",
						ClientID:     "test-client-id",
						ClientSecret: "test-secret",
					},
				},
			},
		},
	}
	fleetManager.config = cfg

	// Set up expired token by getting a token and then manually setting expiry to past
	// We'll use a test server to get a token first
	pastExpiry := time.Now().Add(-1 * time.Hour)
	jwtToken := fleet.RawJWTWithClaims(map[string]any{
		"exp": pastExpiry.Unix(),
		"iat": time.Now().Add(-2 * time.Hour).Unix(),
	})

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		response := fleet.TokenResponse{
			AccessToken: jwtToken,
			MQTTURL:     "mqtt://test.example.com:1883",
			ExpiresIn:   1,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	ctx := context.Background()
	_, err := fleetManager.authTokenManager.GetToken(ctx, server.URL, fleet.SkipVerifyTLSPolicyForTest(), 60*time.Second, "test_client_id", "test_client_secret")
	require.NoError(t, err)

	// Verify token is expired
	assert.True(t, fleetManager.authTokenManager.IsTokenExpired())

	// Create monitor context
	fleetManager.monitorCtx, fleetManager.monitorCancel = context.WithCancel(context.Background())
	defer fleetManager.monitorCancel()

	// Start monitor with short check interval for testing
	done := make(chan bool)
	go func() {
		// Use a very short check interval for testing
		checkInterval := 100 * time.Millisecond

		ticker := time.NewTicker(checkInterval)
		defer ticker.Stop()

		for {
			select {
			case <-fleetManager.monitorCtx.Done():
				done <- true
				return
			case <-ticker.C:
				if fleetManager.authTokenManager.IsTokenExpired() {
					// Signal reconnection
					select {
					case fleetManager.reconnectChan <- struct{}{}:
						// Reconnection triggered
					default:
						// Channel full, skip
					}
					done <- true
					return
				}
			}
		}
	}()

	// Wait for monitor to detect expired token
	// Allow at least one ticker interval (100ms) plus buffer
	select {
	case <-done:
		// Monitor detected expired token
	case <-time.After(200 * time.Millisecond):
		t.Fatal("monitor did not detect expired token within timeout")
	}

	// Verify reconnection was triggered
	select {
	case <-fleetManager.reconnectChan:
		// Reconnection signal received
	default:
		t.Fatal("reconnection signal should have been sent")
	}
}

func TestFleetConfigManager_MonitorTokenExpiry_DetectsExpiringSoonToken(t *testing.T) {
	// Test that monitor detects token expiring soon and triggers reconnection
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Set up config
	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						TokenURL:     "https://example.com/token",
						ClientID:     "test-client-id",
						ClientSecret: "test-secret",
					},
				},
			},
		},
	}
	fleetManager.config = cfg

	// Set up token expiring soon (within buffer) by getting a token with soon expiry
	soonExpiry := time.Now().Add(1 * time.Minute) // Expires in 1 minute
	jwtToken := fleet.RawJWTWithClaims(map[string]any{
		"exp": soonExpiry.Unix(),
		"iat": time.Now().Unix(),
	})

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		response := fleet.TokenResponse{
			AccessToken: jwtToken,
			MQTTURL:     "mqtt://test.example.com:1883",
			ExpiresIn:   60,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	ctx := context.Background()
	_, err := fleetManager.authTokenManager.GetToken(ctx, server.URL, fleet.SkipVerifyTLSPolicyForTest(), 60*time.Second, "test_client_id", "test_client_secret")
	require.NoError(t, err)

	// Verify token is expiring soon with 2 minute buffer
	reconnectBuffer := 2 * time.Minute
	assert.True(t, fleetManager.authTokenManager.IsTokenExpiringSoon(reconnectBuffer))

	// Create monitor context
	fleetManager.monitorCtx, fleetManager.monitorCancel = context.WithCancel(context.Background())
	defer fleetManager.monitorCancel()

	// Start monitor with short check interval for testing
	done := make(chan bool)
	go func() {
		checkInterval := 100 * time.Millisecond

		ticker := time.NewTicker(checkInterval)
		defer ticker.Stop()

		for {
			select {
			case <-fleetManager.monitorCtx.Done():
				done <- true
				return
			case <-ticker.C:
				if fleetManager.authTokenManager.IsTokenExpiringSoon(reconnectBuffer) {
					// Signal reconnection
					select {
					case fleetManager.reconnectChan <- struct{}{}:
						// Reconnection triggered
					default:
						// Channel full, skip
					}
					done <- true
					return
				}
			}
		}
	}()

	// Wait for monitor to detect expiring token
	// Allow at least one ticker interval (100ms) plus buffer
	select {
	case <-done:
		// Monitor detected expiring token
	case <-time.After(200 * time.Millisecond):
		t.Fatal("monitor did not detect expiring token within timeout")
	}

	// Verify reconnection was triggered
	select {
	case <-fleetManager.reconnectChan:
		// Reconnection signal received
	default:
		t.Fatal("reconnection signal should have been sent")
	}
}

// TestFleetConfigManager_MonitorTokenExpiry_NoSpuriousReconnectForShortLivedToken verifies that
// the monitor does NOT trigger a reconnect for a short-lived but valid token where the effective
// lifetime (after the proportional buffer) is greater than the reconnect buffer.
//
// Scenario (reproduces OBS-2248 at the monitor layer):
//   - Token TTL = 5 minutes → after proportional buffer (30s) → ~4m30s effective lifetime
//   - Configured reconnectBuffer = 2 minutes
//   - 4m30s remaining > 2m reconnect buffer → IsTokenExpiringSoon(2m) is FALSE → no reconnect
//
// The ticker interval is set to 1 second so the monitor loop actually executes within the test
// window. We wait 1.5 seconds to guarantee at least one full tick fires before asserting.
func TestFleetConfigManager_MonitorTokenExpiry_NoSpuriousReconnectForShortLivedToken(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Use a 1-second check interval so the ticker fires within the test window.
	// The default is 30 seconds which would never tick during a short test.
	checkInterval := 1
	reconnectBuffer := 120 // 2 minutes in seconds
	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						TokenURL:                 "https://example.com/token",
						ClientID:                 "test-client-id",
						ClientSecret:             "test-secret",
						TokenExpiryCheckInterval: &checkInterval,
						TokenReconnectBuffer:     &reconnectBuffer,
					},
				},
			},
		},
	}
	fleetManager.config = cfg

	// Token expires in 5 minutes; proportional buffer = 10% of 5m = 30s → effective lifetime ≈ 4m30s.
	// This is well above the 2-minute reconnect buffer, so IsTokenExpiringSoon must return false.
	fiveMinExpiry := time.Now().Add(5 * time.Minute)
	jwtToken := fleet.RawJWTWithClaims(map[string]any{
		"exp": fiveMinExpiry.Unix(),
		"iat": time.Now().Unix(),
	})

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		response := fleet.TokenResponse{
			AccessToken: jwtToken,
			MQTTURL:     "mqtt://test.example.com:1883",
			ExpiresIn:   300,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	ctx := context.Background()
	_, err := fleetManager.authTokenManager.GetToken(ctx, server.URL, fleet.SkipVerifyTLSPolicyForTest(), 60*time.Second, "test_client_id", "test_client_secret")
	require.NoError(t, err)

	// Pre-flight: confirm the auth manager state is correct before starting the monitor.
	assert.False(t, fleetManager.authTokenManager.IsTokenExpired(), "token should not be expired")
	assert.False(t, fleetManager.authTokenManager.IsTokenExpiringSoon(2*time.Minute),
		"5-minute token with ~4m30s effective lifetime should not be expiring soon with 2m buffer")

	// Start the monitor and wait 1.5 seconds — enough for at least one 1-second tick to fire.
	// If the monitor loop is broken and emits a reconnect, the test will catch it.
	fleetManager.monitorCtx, fleetManager.monitorCancel = context.WithCancel(context.Background())
	defer fleetManager.monitorCancel()

	go fleetManager.monitorTokenExpiry()

	select {
	case <-fleetManager.reconnectChan:
		t.Fatal("reconnect was triggered spuriously for a healthy 5-minute token after at least one monitor tick")
	case <-time.After(1500 * time.Millisecond):
		// At least one tick fired with no spurious reconnect — correct behaviour
	}
}

func TestFleetConfigManager_OnReadyHook_InitializesBridgeOnFirstCall(t *testing.T) {
	// Test that OnReadyHook initializes the bridge when called the first time
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Verify bridge is nil initially
	assert.Nil(t, fleetManager.otlpBridge, "bridge should be nil initially")

	// Create the hook function (simulating what Start does)
	hookFunc := func(cm *autopaho.ConnectionManager, topics fleet.TokenResponseTopics) {
		if fleetManager.otlpBridge == nil {
			fleetManager.logger.Info("MQTT connection ready, initializing OTLP bridge")
			bridgeConfig := otlpbridge.BridgeConfig{
				ListenAddr: ":0",
				Encoding:   "protobuf",
			}
			var err error
			fleetManager.otlpBridge, err = otlpbridge.NewBridgeServer(bridgeConfig, fleetManager.policyManager.GetRepo(), fleetManager.logger)
			if err != nil {
				fleetManager.logger.Error("failed to create OTLP bridge", slog.Any("error", err))
				return
			}
			if err := fleetManager.otlpBridge.Start(context.Background()); err != nil {
				fleetManager.logger.Error("failed to start OTLP bridge", slog.Any("error", err))
				return
			}
		} else {
			fleetManager.logger.Info("OTLP bridge already initialized, skipping initialization")
		}

		pub := otlpbridge.NewCMAdapterPublisher(cm)
		fleetManager.otlpBridge.SetPublisher(pub)
		fleetManager.otlpBridge.SetIngestTopic(topics.Ingest)
		fleetManager.otlpBridge.SetTelemetryTopic(topics.Telemetry)
		fleetManager.logger.Info("OTLP bridge bound to Fleet MQTT",
			slog.String("ingest_topic", topics.Ingest),
			slog.String("telemetry_topic", topics.Telemetry))
	}

	// Register the hook
	fleetManager.connection.AddOnReadyHook(hookFunc)

	// Simulate first connection ready event
	topics := fleet.TokenResponseTopics{
		Ingest:    "test/otlp/topic",
		Telemetry: "test/telemetry/topic",
	}

	// Call the hook manually (simulating first connection)
	hookFunc(&autopaho.ConnectionManager{}, topics)

	// Verify bridge was initialized
	require.NotNil(t, fleetManager.otlpBridge, "bridge should be initialized after first hook call")
	assert.Equal(t, "test/otlp/topic", fleetManager.otlpBridge.GetIngestTopic(), "bridge should have correct ingest topic")
	assert.Equal(t, "test/telemetry/topic", fleetManager.otlpBridge.GetTelemetryTopic(), "bridge should have correct telemetry topic")

	// Cleanup
	if fleetManager.otlpBridge != nil {
		_ = fleetManager.otlpBridge.Stop(context.Background())
	}
}

func TestFleetConfigManager_OnReadyHook_SkipsInitializationOnReconnect(t *testing.T) {
	// Test that OnReadyHook skips initialization when bridge already exists (reconnection scenario)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Pre-initialize the bridge (simulating it was already created)
	bridgeConfig := otlpbridge.BridgeConfig{
		ListenAddr: ":0",
		Encoding:   "protobuf",
	}
	bridge, err := otlpbridge.NewBridgeServer(bridgeConfig, nil, logger)
	require.NoError(t, err)
	err = bridge.Start(context.Background())
	require.NoError(t, err)
	fleetManager.otlpBridge = bridge

	// Store the original bridge pointer to verify it's not recreated
	originalBridge := fleetManager.otlpBridge

	// Create the hook function
	hookFunc := func(cm *autopaho.ConnectionManager, topics fleet.TokenResponseTopics) {
		if fleetManager.otlpBridge == nil {
			fleetManager.logger.Info("MQTT connection ready, initializing OTLP bridge")
			bridgeConfig := otlpbridge.BridgeConfig{
				ListenAddr: ":0",
				Encoding:   "protobuf",
			}
			var err error
			fleetManager.otlpBridge, err = otlpbridge.NewBridgeServer(bridgeConfig, fleetManager.policyManager.GetRepo(), fleetManager.logger)
			if err != nil {
				fleetManager.logger.Error("failed to create OTLP bridge", slog.Any("error", err))
				return
			}
			if err := fleetManager.otlpBridge.Start(context.Background()); err != nil {
				fleetManager.logger.Error("failed to start OTLP bridge", slog.Any("error", err))
				return
			}
		} else {
			fleetManager.logger.Info("OTLP bridge already initialized, skipping initialization")
		}

		pub := otlpbridge.NewCMAdapterPublisher(cm)
		fleetManager.otlpBridge.SetPublisher(pub)
		fleetManager.otlpBridge.SetIngestTopic(topics.Ingest)
		fleetManager.otlpBridge.SetTelemetryTopic(topics.Telemetry)
		fleetManager.logger.Info("OTLP bridge bound to Fleet MQTT",
			slog.String("ingest_topic", topics.Ingest),
			slog.String("telemetry_topic", topics.Telemetry))
	}

	// Register the hook
	fleetManager.connection.AddOnReadyHook(hookFunc)

	// Simulate reconnection ready event
	topics := fleet.TokenResponseTopics{
		Ingest:    "test/otlp/topic/reconnect",
		Telemetry: "test/telemetry/topic/reconnect",
	}

	// Call the hook manually (simulating reconnection)
	hookFunc(&autopaho.ConnectionManager{}, topics)

	// Verify bridge was NOT recreated (same instance)
	assert.Equal(t, originalBridge, fleetManager.otlpBridge, "bridge should not be recreated on reconnect")
	assert.Equal(t, "test/otlp/topic/reconnect", fleetManager.otlpBridge.GetIngestTopic(), "bridge should have updated ingest topic")
	assert.Equal(t, "test/telemetry/topic/reconnect", fleetManager.otlpBridge.GetTelemetryTopic(), "bridge should have updated telemetry topic")

	// Cleanup
	if fleetManager.otlpBridge != nil {
		_ = fleetManager.otlpBridge.Stop(context.Background())
	}
}

func TestFleetConfigManager_OnReadyHook_UsesConfiguredGRPCPort(t *testing.T) {
	// Test that OnReadyHook uses the configured gRPC port from config
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Create config with custom gRPC port
	customPort := 9999
	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						OTLPBridgeGRPCPort: &customPort,
					},
				},
			},
		},
	}
	fleetManager.config = cfg

	// Create the hook function that uses config (simulating what Start does)
	hookFunc := func(cm *autopaho.ConnectionManager, topics fleet.TokenResponseTopics) {
		if fleetManager.otlpBridge == nil {
			fleetManager.logger.Info("MQTT connection ready, initializing OTLP bridge")
			// Get gRPC port from config, defaulting to 4317 if not specified
			grpcPort := 4317
			if fleetManager.config.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeGRPCPort != nil {
				grpcPort = *fleetManager.config.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeGRPCPort
			}
			bridgeConfig := otlpbridge.BridgeConfig{
				ListenAddr: fmt.Sprintf(":%d", grpcPort),
				Encoding:   "json",
			}
			var err error
			fleetManager.otlpBridge, err = otlpbridge.NewBridgeServer(bridgeConfig, fleetManager.policyManager.GetRepo(), fleetManager.logger)
			if err != nil {
				fleetManager.logger.Error("failed to create OTLP bridge", slog.Any("error", err))
				return
			}
			if err := fleetManager.otlpBridge.Start(context.Background()); err != nil {
				fleetManager.logger.Error("failed to start OTLP bridge", slog.Any("error", err))
				return
			}
		} else {
			fleetManager.logger.Info("OTLP bridge already initialized, skipping initialization")
		}

		pub := otlpbridge.NewCMAdapterPublisher(cm)
		fleetManager.otlpBridge.SetPublisher(pub)
		fleetManager.otlpBridge.SetIngestTopic(topics.Ingest)
		fleetManager.otlpBridge.SetTelemetryTopic(topics.Telemetry)
		fleetManager.logger.Info("OTLP bridge bound to Fleet MQTT",
			slog.String("ingest_topic", topics.Ingest),
			slog.String("telemetry_topic", topics.Telemetry))
	}

	// Register the hook
	fleetManager.connection.AddOnReadyHook(hookFunc)

	// Simulate connection ready event
	topics := fleet.TokenResponseTopics{
		Ingest:    "test/otlp/topic",
		Telemetry: "test/telemetry/topic",
	}

	// Call the hook manually
	hookFunc(&autopaho.ConnectionManager{}, topics)

	// Verify bridge was initialized
	require.NotNil(t, fleetManager.otlpBridge, "bridge should be initialized")
	// Verify the bridge is listening on the configured port
	// We can't directly check the port, but we can verify the bridge started successfully
	// The actual port verification would require inspecting the listener, which is not exposed
	// So we just verify the bridge exists and started without error

	// Cleanup
	if fleetManager.otlpBridge != nil {
		_ = fleetManager.otlpBridge.Stop(context.Background())
	}
}

func TestFleetConfigManager_OnReadyHook_UsesDefaultGRPCPort(t *testing.T) {
	// Test that OnReadyHook uses the default gRPC port (4317) when not configured
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	fleetManager := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	// Create config without gRPC port configured (should use default)
	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						// OTLPBridgeGRPCPort is nil, should use default 4317
					},
				},
			},
		},
	}
	fleetManager.config = cfg

	// Create the hook function that uses config (simulating what Start does)
	hookFunc := func(cm *autopaho.ConnectionManager, topics fleet.TokenResponseTopics) {
		if fleetManager.otlpBridge == nil {
			fleetManager.logger.Info("MQTT connection ready, initializing OTLP bridge")
			// Get gRPC port from config, defaulting to 4317 if not specified
			grpcPort := 4317
			if fleetManager.config.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeGRPCPort != nil {
				grpcPort = *fleetManager.config.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeGRPCPort
			}
			bridgeConfig := otlpbridge.BridgeConfig{
				ListenAddr: fmt.Sprintf(":%d", grpcPort),
				Encoding:   "json",
			}
			var err error
			fleetManager.otlpBridge, err = otlpbridge.NewBridgeServer(bridgeConfig, fleetManager.policyManager.GetRepo(), fleetManager.logger)
			if err != nil {
				fleetManager.logger.Error("failed to create OTLP bridge", slog.Any("error", err))
				return
			}
			if err := fleetManager.otlpBridge.Start(context.Background()); err != nil {
				fleetManager.logger.Error("failed to start OTLP bridge", slog.Any("error", err))
				return
			}
		} else {
			fleetManager.logger.Info("OTLP bridge already initialized, skipping initialization")
		}

		pub := otlpbridge.NewCMAdapterPublisher(cm)
		fleetManager.otlpBridge.SetPublisher(pub)
		fleetManager.otlpBridge.SetIngestTopic(topics.Ingest)
		fleetManager.otlpBridge.SetTelemetryTopic(topics.Telemetry)
		fleetManager.logger.Info("OTLP bridge bound to Fleet MQTT",
			slog.String("ingest_topic", topics.Ingest),
			slog.String("telemetry_topic", topics.Telemetry))
	}

	// Register the hook
	fleetManager.connection.AddOnReadyHook(hookFunc)

	// Simulate connection ready event
	topics := fleet.TokenResponseTopics{
		Ingest:    "test/otlp/topic",
		Telemetry: "test/telemetry/topic",
	}

	// Call the hook manually
	hookFunc(&autopaho.ConnectionManager{}, topics)

	// Verify bridge was initialized (should use default port 4317)
	require.NotNil(t, fleetManager.otlpBridge, "bridge should be initialized with default port")

	// Cleanup
	if fleetManager.otlpBridge != nil {
		_ = fleetManager.otlpBridge.Stop(context.Background())
	}
}

func TestFleetConfigManager_Start_OTLPBridgePortInUse(t *testing.T) {
	// Test that Start() fails with a clear error when the OTLP bridge port is already in use
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)

	// Pre-occupy a port with a test listener on loopback, where the bridge binds
	// by default. (A wildcard listener would not conflict on macOS, where
	// SO_REUSEADDR lets 127.0.0.1:port bind next to :port.)
	testPort := findAvailablePort(t)
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", testPort))
	require.NoError(t, err, "failed to create test listener")
	defer func() {
		_ = listener.Close()
	}()

	// Create mock HTTP server for token endpoint
	validJWT := fleet.RawJWTWithClaims(map[string]any{
		"orb:org_id":   "test-org",
		"orb:zone":     "default",
		"orb:agent_id": "test-agent",
		"client_id":    "test-client",
		"iat":          1516239022,
		"ext": map[string]any{
			"orb:mqtt_url": "mqtt://test.example.com:1883",
		},
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		response := fleet.TokenResponse{
			AccessToken: validJWT,
			MQTTURL:     "mqtt://test.example.com:1883",
			ExpiresIn:   3600,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	// Create config with the pre-occupied port
	ephemeralHTTPPort := 0
	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						TokenURL:           server.URL,
						SkipTLS:            true,
						ClientID:           "test_client",
						ClientSecret:       "test_secret",
						OTLPBridgeGRPCPort: &testPort,
						OTLPBridgeHTTPPort: &ephemeralHTTPPort,
					},
				},
			},
		},
	}

	backends := make(map[string]backend.Backend)
	// Use mock connection so we don't try to actually connect to MQTT
	mockConn := &fleet.MockMQTTConnection{
		ConnectError: fmt.Errorf("mqtt connection failed"),
	}
	fleetManager := newFleetConfigManagerWithConnection(logger, mockPMgr, &mockBackendState{}, mockConn)

	// Act — port binding is before the retry loop, so this fails immediately.
	err = fleetManager.Start(context.Background(), cfg, backends)

	// Assert
	require.Error(t, err, "Start() should fail when port is in use")
	assert.Contains(t, err.Error(), "failed to start OTLP bridge", "error should mention OTLP bridge failure")
	assert.Contains(t, err.Error(), fmt.Sprintf("%d", testPort), "error should mention the port number")
}

func TestFleetConfigManager_Start_OTLPBridgeStartsBeforeMQTT(t *testing.T) {
	// Test that OTLP bridge starts before MQTT connection attempt
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)

	// Create a mock MQTT connection that tracks when Connect() is called
	mockConn := &fleet.MockMQTTConnection{
		ConnectError: fmt.Errorf("mqtt connection failed"),
	}
	fleetManager := newFleetConfigManagerWithConnection(logger, mockPMgr, &mockBackendState{}, mockConn)

	// Create mock HTTP server for token endpoint
	validJWT := fleet.RawJWTWithClaims(map[string]any{
		"orb:org_id":   "test-org",
		"orb:zone":     "default",
		"orb:agent_id": "test-agent",
		"client_id":    "test-client",
		"iat":          1516239022,
		"ext": map[string]any{
			"orb:mqtt_url": "mqtt://test.example.com:1883",
		},
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		response := fleet.TokenResponse{
			AccessToken: validJWT,
			MQTTURL:     "mqtt://test.example.com:1883",
			ExpiresIn:   3600,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()

	// Use ephemeral port (0) to avoid port conflicts with other tests
	ephemeralPort := 0
	cfg := config.Config{
		OrbAgent: config.OrbAgent{
			ConfigManager: config.ManagerConfig{
				Sources: config.Sources{
					Fleet: config.FleetManager{
						TokenURL:           server.URL,
						SkipTLS:            true,
						ClientID:           "test_client",
						ClientSecret:       "test_secret",
						OTLPBridgeGRPCPort: &ephemeralPort,
						OTLPBridgeHTTPPort: &ephemeralPort,
					},
				},
			},
		},
	}

	backends := make(map[string]backend.Backend)

	// Use a short-lived context so the startup retry loop exits quickly.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Act
	err := fleetManager.Start(ctx, cfg, backends)

	// Assert
	// Even though MQTT connection fails, we should verify that:
	// 1. Connect() was called (indicating we got past OTLP bridge startup)
	// 2. The bridge is torn down when startup is cancelled by context timeout
	require.Error(t, err, "Start() should fail due to MQTT connection error")
	assert.True(t, mockConn.ConnectCalled(), "MQTT Connect() should have been called")
	assert.Nil(t, fleetManager.otlpBridge, "OTLP bridge should be stopped when startup is cancelled")
}

// When the connection comes up, the bridge is bound to it with the broker's
// maximum packet size from the CONNACK, so its messages are cut to fit under
// it from the first publish.
func TestFleetConfigManager_ReadyHookHandsTheBridgeTheBrokersLimit(t *testing.T) {
	mockConn := &fleet.MockMQTTConnection{MaxPacketSize: 1 << 20}
	fleetManager := startedOnMockConnection(t, mockConn)
	assert.Zero(t, fleetManager.otlpBridge.BrokerMaxPacketSize(), "nothing is known before the connection is up")

	mockConn.TriggerOnReadyHook(&autopaho.ConnectionManager{}, fleet.TokenResponseTopics{Ingest: "ingest", Telemetry: "telemetry"})
	assert.Equal(t, uint32(1<<20), fleetManager.otlpBridge.BrokerMaxPacketSize())
	assert.Equal(t, "telemetry", fleetManager.otlpBridge.GetTelemetryTopic())
}

// A connection the client lost takes the bridge's publisher with it, so the
// bridge holds its messages until the next connection's ready hook has
// installed that broker's limit and a new publisher.
func TestFleetConfigManager_ALostConnectionPausesTheBridgeUntilTheNextIsReady(t *testing.T) {
	mockConn := &fleet.MockMQTTConnection{MaxPacketSize: 1 << 20}
	fleetManager := startedOnMockConnection(t, mockConn)
	topics := fleet.TokenResponseTopics{Ingest: "ingest", Telemetry: "telemetry"}
	mockConn.TriggerOnReadyHook(&autopaho.ConnectionManager{}, topics)
	require.True(t, fleetManager.otlpBridge.HasPublisher())

	mockConn.TriggerOnDownHook()
	assert.False(t, fleetManager.otlpBridge.HasPublisher(), "nothing is published while the connection is down")

	mockConn.MaxPacketSize = 64 << 10
	mockConn.TriggerOnReadyHook(&autopaho.ConnectionManager{}, topics)
	assert.Equal(t, uint32(64<<10), fleetManager.otlpBridge.BrokerMaxPacketSize(), "the next broker's limit")
	assert.True(t, fleetManager.otlpBridge.HasPublisher())
}

// The agent takes the bridge's publisher away before it closes a connection, and
// not only once that has ended, which is when the down hooks run.
func TestFleetConfigManager_AClosedConnectionPausesTheBridge(t *testing.T) {
	for name, closing := range map[string]func(*FleetConfigManager) error{
		"by a reset": func(mgr *FleetConfigManager) error {
			mgr.resetConnection(time.Second)
			return nil
		},
		"by a refresh": func(mgr *FleetConfigManager) error {
			return mgr.refreshAndReconnect(context.Background(), time.Second)
		},
		"after a refresh that failed": func(mgr *FleetConfigManager) error {
			return mgr.disconnectAfterFailedRefresh(context.Background(), time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			mockConn := &fleet.MockMQTTConnection{}
			mgr := startedOnMockConnection(t, mockConn)
			mockConn.TriggerOnReadyHook(&autopaho.ConnectionManager{}, fleet.TokenResponseTopics{Ingest: "ingest", Telemetry: "telemetry"})
			require.True(t, mgr.otlpBridge.HasPublisher())
			closed := 0
			check := func() {
				closed++
				assert.False(t, mgr.otlpBridge.HasPublisher())
			}
			mockConn.OnDisconnect = func(context.Context) { check() }
			mockConn.OnReconnect = func(fleet.ConnectionDetails) { check() }

			require.NoError(t, closing(mgr))

			assert.Equal(t, 1, closed)
			mockConn.OnDisconnect = nil // the cleanup stops the manager
		})
	}
}

// startedOnMockConnection is a fleet manager started on mockConn, with a token
// server that grants a valid token and the bridge on ephemeral ports. It is
// stopped when the test ends.
func startedOnMockConnection(t *testing.T, mockConn *fleet.MockMQTTConnection) *FleetConfigManager {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	fleetManager := newFleetConfigManagerWithConnection(logger, mockPMgr, &mockBackendState{}, mockConn)

	validJWT := fleet.RawJWTWithClaims(map[string]any{
		"orb:org_id": "test-org", "orb:zone": "default", "orb:agent_id": "test-agent",
		"client_id": "test-client", "iat": 1516239022,
		"ext": map[string]any{"orb:mqtt_url": "mqtt://test.example.com:1883"},
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fleet.TokenResponse{AccessToken: validJWT, MQTTURL: "mqtt://test.example.com:1883", ExpiresIn: 3600})
	}))
	t.Cleanup(server.Close)
	ephemeralPort := 0
	cfg := config.Config{OrbAgent: config.OrbAgent{ConfigManager: config.ManagerConfig{Sources: config.Sources{Fleet: config.FleetManager{
		TokenURL: server.URL, SkipTLS: true, ClientID: "test_client", ClientSecret: "test_secret",
		OTLPBridgeGRPCPort: &ephemeralPort, OTLPBridgeHTTPPort: &ephemeralPort,
	}}}}}

	// The deadline ends Start's retries if skip_tls does not reach the token request.
	startCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, fleetManager.Start(startCtx, cfg, map[string]backend.Backend{}))
	t.Cleanup(func() { _ = fleetManager.Stop(context.Background()) })
	require.NotNil(t, fleetManager.otlpBridge)
	return fleetManager
}

// controlledTokenServer is a test HTTP server whose response can switch from failure to success
// after a configurable number of requests. Thread-safe.
type controlledTokenServer struct {
	t            *testing.T
	mu           sync.Mutex
	failForCount int // requests 1..failForCount return failStatus; subsequent requests return a valid token
	failStatus   int // the status a failing request gets; 500 when zero
	// script, when set, replaces failForCount: the statuses of the requests
	// after the priming one, the last repeated; 200 answers a valid token.
	script       []int
	requestCount int
	requestTimes []time.Time
	validJWT     string
	mqttURL      string
}

func (s *controlledTokenServer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	s.requestCount++
	s.requestTimes = append(s.requestTimes, time.Now())
	count := s.requestCount
	failStatus := s.failStatus
	script := s.script
	validJWT := s.validJWT
	s.mu.Unlock()

	// Request 1 is the credential-priming GetToken call — always succeed.
	// Requests 2..failForCount+1 fail; requests failForCount+2 onward succeed again.
	switch {
	case count > 1 && script != nil:
		if status := script[min(count-2, len(script)-1)]; status != http.StatusOK {
			http.Error(w, http.StatusText(status), status)
			return
		}
	case count > 1 && count <= s.failForCount+1:
		if failStatus == 0 {
			failStatus = http.StatusInternalServerError
		}
		http.Error(w, http.StatusText(failStatus), failStatus)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(fleet.TokenResponse{
		AccessToken: validJWT,
		MQTTURL:     s.mqttURL,
		ExpiresIn:   3600,
	})
}

func (s *controlledTokenServer) RequestCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requestCount
}

// RequestTimes returns when each request arrived, the priming request first.
func (s *controlledTokenServer) RequestTimes() []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Time(nil), s.requestTimes...)
}

// newControlledTokenServer wraps a controlledTokenServer in a TLS httptest.Server.
// failForCount requests will return HTTP 500 before switching to valid responses.
func newControlledTokenServer(t *testing.T, failForCount int) (*httptest.Server, *controlledTokenServer) {
	t.Helper()
	mqttURL := "mqtt://test.example.com:1883"
	validJWT := fleet.RawJWTWithClaims(map[string]any{
		"orb:org_id":   "test-org",
		"orb:zone":     "default",
		"orb:agent_id": "test-agent",
		"client_id":    "test-client",
		"iat":          1516239022,
		"ext": map[string]any{
			"orb:mqtt_url": mqttURL,
		},
	})
	handler := &controlledTokenServer{
		t:            t,
		failForCount: failForCount,
		validJWT:     validJWT,
		mqttURL:      mqttURL,
	}
	return httptest.NewTLSServer(handler), handler
}

// newReconnectWorkerManager creates a FleetConfigManager wired with a mock MQTT connection and a
// pre-fetched valid token so that runReconnectWorker can be invoked directly in tests.
func newReconnectWorkerManager(t *testing.T, mockConn *fleet.MockMQTTConnection, tokenServerURL string) *FleetConfigManager {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}

	resetChan := make(chan struct{}, 1)
	reconnectChan := make(chan struct{}, 1)
	mgr := &FleetConfigManager{
		logger:           logger,
		connection:       mockConn,
		authTokenManager: fleet.NewAuthTokenManager(logger),
		resetChan:        resetChan,
		reconnectChan:    reconnectChan,
		policyManager:    mockPMgr,
		config: config.Config{
			OrbAgent: config.OrbAgent{
				ConfigManager: config.ManagerConfig{
					Sources: config.Sources{
						Fleet: config.FleetManager{
							TokenURL:     tokenServerURL,
							SkipTLS:      true,
							ClientID:     "test_client",
							ClientSecret: "test_secret",
						},
					},
				},
			},
		},
	}

	// Pre-fetch a token so the manager has stored credentials for RefreshToken.
	ctx := context.Background()
	_, err := mgr.authTokenManager.GetToken(ctx, tokenServerURL, fleet.SkipVerifyTLSPolicyForTest(), 10*time.Second, "test_client", "test_secret")
	require.NoError(t, err, "initial GetToken must succeed to prime credentials")

	// Set a heartbeat topic so Disconnect has a valid topic string.
	mgr.connectionDetails = fleet.ConnectionDetails{
		TokenExpiresAt: mgr.authTokenManager.GetTokenExpiryTime(),
		Topics: fleet.TokenResponseTopics{
			Heartbeat: "agents/test-agent/heartbeat",
		},
	}

	// connCtx is normally created by Start(); initialise it here so
	// runReconnectWorker can use it as the Disconnect timeout parent.
	mgr.connCtx, mgr.connCancel = context.WithCancel(context.Background())
	t.Cleanup(mgr.connCancel)

	return mgr
}

// TestFleetConfigManager_ReconnectWorker_RetriesOnTransientFailure verifies that when the token
// endpoint fails for fewer attempts than maxRetries, refreshAndReconnect eventually succeeds,
// Disconnect is NOT called, and no re-signal timer is scheduled.
func TestFleetConfigManager_ReconnectWorker_RetriesOnTransientFailure(t *testing.T) {
	// Token server fails for the first 2 requests, then succeeds.
	// With maxRetries=5 the worker should succeed on attempt 3.
	server, handler := newControlledTokenServer(t, 2)
	defer server.Close()

	mockConn := &fleet.MockMQTTConnection{
		ReconnectError: nil, // Reconnect succeeds after token refresh
	}
	mgr := newReconnectWorkerManager(t, mockConn, server.URL)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Run worker with very short backoffs so the test completes quickly.
	go mgr.runReconnectWorker(ctx, 10*time.Second, 5, 10*time.Millisecond, 50*time.Millisecond, 50*time.Millisecond, time.Minute)

	// Trigger one reconnect.
	mgr.reconnectChan <- struct{}{}

	// Wait long enough for 2 failures + backoffs + 1 success (generous upper bound).
	time.Sleep(300 * time.Millisecond)

	assert.False(t, mockConn.DisconnectCalled(), "Disconnect should NOT be called when refresh eventually succeeds")
	// Request 1 = prime, requests 2-3 = failures, request 4 = success → at least 4 total.
	assert.GreaterOrEqual(t, handler.RequestCount(), 4, "token endpoint should have been called at least 4 times (1 prime + 2 failures + 1 success)")

	// reconnectChan should be empty (no re-signal scheduled).
	select {
	case <-mgr.reconnectChan:
		t.Fatal("reconnectChan should be empty after a successful retry")
	default:
	}
}

// TestFleetConfigManager_ReconnectWorker_DisconnectsAfterAllRetriesFail verifies that when the
// token endpoint fails on every request and the agent's token expires soon, the worker calls
// Disconnect after exhausting maxRetries.
func TestFleetConfigManager_ReconnectWorker_DisconnectsAfterAllRetriesFail(t *testing.T) {
	// Token server always fails (failForCount > maxRetries).
	server, _ := newControlledTokenServer(t, 100)
	defer server.Close()

	mockConn := &fleet.MockMQTTConnection{}
	mgr := newReconnectWorkerManager(t, mockConn, server.URL)
	withExpiringToken(mgr)

	// Override the token URL with the always-failing server AFTER priming credentials,
	// so RefreshToken uses this URL.
	mgr.config.OrbAgent.ConfigManager.Sources.Fleet.TokenURL = server.URL

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// maxRetries=3, very short backoffs to keep test fast.
	const testMaxRetries = 3
	go mgr.runReconnectWorker(ctx, 10*time.Second, testMaxRetries, 10*time.Millisecond, 50*time.Millisecond, 5*time.Second, time.Minute)

	mgr.reconnectChan <- struct{}{}

	// Wait long enough for 3 attempts + backoffs + disconnect.
	// 3 attempts: 10ms + 20ms backoffs between them = ~50ms total; add generous buffer.
	require.Eventually(t, func() bool {
		return mockConn.DisconnectCalled()
	}, 2*time.Second, 20*time.Millisecond, "Disconnect should be called after all retries are exhausted")
}

// TestFleetConfigManager_ReconnectWorker_ExitsOnContextCancel verifies that runReconnectWorker
// exits promptly when its context is cancelled, even while idle waiting for a signal.
func TestFleetConfigManager_ReconnectWorker_ExitsOnContextCancel(t *testing.T) {
	server, _ := newControlledTokenServer(t, 0)
	defer server.Close()

	mockConn := &fleet.MockMQTTConnection{}
	mgr := newReconnectWorkerManager(t, mockConn, server.URL)

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		mgr.runReconnectWorker(ctx, 10*time.Second, 3, 10*time.Millisecond, 50*time.Millisecond, 50*time.Millisecond, time.Minute)
		close(done)
	}()

	// Cancel the context — worker should exit without any signal on reconnectChan.
	cancel()

	select {
	case <-done:
		// Worker exited as expected.
	case <-time.After(500 * time.Millisecond):
		t.Fatal("runReconnectWorker did not exit after context cancellation")
	}
}

// TestFleetConfigManager_ReconnectWorker_ReschedulesAfterExhaustion verifies that after all retries
// fail, the worker schedules a re-signal on reconnectChan so recovery does not depend solely on the
// 30-second monitor tick.
func TestFleetConfigManager_ReconnectWorker_ReschedulesAfterExhaustion(t *testing.T) {
	// Token server always fails.
	server, _ := newControlledTokenServer(t, 100)
	defer server.Close()

	mockConn := &fleet.MockMQTTConnection{}
	mgr := newReconnectWorkerManager(t, mockConn, server.URL)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// maxRetries=2, very short retry delay (50ms) so the re-signal arrives quickly.
	const testMaxRetries = 2
	const testRetryDelay = 50 * time.Millisecond
	go mgr.runReconnectWorker(ctx, 10*time.Second, testMaxRetries, 10*time.Millisecond, 50*time.Millisecond, testRetryDelay, time.Minute)

	// Send first signal; the worker will exhaust retries and schedule a re-signal.
	mgr.reconnectChan <- struct{}{}

	// Drain the first signal that was consumed by the worker (it's already gone).
	// Now wait for the re-signal to arrive within retryDelay + a generous buffer.
	select {
	case <-mgr.reconnectChan:
		// Re-signal received — correct behaviour.
	case <-time.After(2 * time.Second):
		t.Fatal("expected a re-signal on reconnectChan after retry exhaustion but none arrived")
	}
}

// TestFleetConfigManager_ReconnectWorker_AfterFuncSuppressedOnContextCancel verifies that
// when the context is cancelled before the retryDelay elapses, the time.AfterFunc callback
// does not send a re-signal on reconnectChan.
func TestFleetConfigManager_ReconnectWorker_AfterFuncSuppressedOnContextCancel(t *testing.T) {
	// Token server always fails so the worker exhausts retries and schedules a re-signal.
	server, _ := newControlledTokenServer(t, 100)
	defer server.Close()

	mockConn := &fleet.MockMQTTConnection{}
	mgr := newReconnectWorkerManager(t, mockConn, server.URL)

	ctx, cancel := context.WithCancel(context.Background())

	const testMaxRetries = 2
	const testRetryDelay = 200 * time.Millisecond

	go mgr.runReconnectWorker(ctx, 10*time.Second, testMaxRetries, 5*time.Millisecond, 20*time.Millisecond, testRetryDelay, time.Minute)

	// Trigger one reconnect attempt.
	mgr.reconnectChan <- struct{}{}

	// Wait for retries to exhaust (2 attempts with tiny backoffs take ~25ms).
	// Then cancel the context before retryDelay (200ms) elapses.
	time.Sleep(50 * time.Millisecond)
	cancel()

	// Now wait past the retryDelay and verify no re-signal was sent.
	select {
	case <-mgr.reconnectChan:
		t.Fatal("AfterFunc callback should have been suppressed by context cancellation")
	case <-time.After(testRetryDelay + 100*time.Millisecond):
		// No re-signal — correct behaviour.
	}
}

// TestFleetConfigManager_ResetGoroutine_UsesLatestConnectionDetails verifies that the reset
// goroutine reads the current fleetManager.connectionDetails rather than the values it had
// when Start() ran.
func TestFleetConfigManager_ResetGoroutine_UsesLatestConnectionDetails(t *testing.T) {
	mockConn := &fleet.MockMQTTConnection{}
	mgr := newResetHandlerManager(t, mockConn)
	mgr.connectionDetails.Token = "initial-token"
	go mgr.runResetHandler(5 * time.Second)

	// What a token refresh stores.
	mgr.connMu.Lock()
	mgr.connectionDetails.Token = "refreshed-token"
	mgr.connMu.Unlock()

	// Signal a reset and wait for the goroutine to call Connect.
	mgr.resetChan <- struct{}{}

	require.Eventually(t, func() bool {
		return mockConn.ConnectCalled()
	}, time.Second, 10*time.Millisecond, "Connect should have been called by the reset goroutine")

	assert.Equal(t, "refreshed-token", mockConn.LastConnectDetails().Token,
		"reset goroutine should use the refreshed token, not the stale initial token")
}

// stubManagerResetter is a minimal fleet.Resetter used only to prove identity
// through FleetConfigManager.SetResetter.
type stubManagerResetter struct{}

func (*stubManagerResetter) RestartAll(_ context.Context, _ string) error { return nil }

// TestFleetConfigManager_SetResetter_ReachesTheConnection verifies that
// FleetConfigManager.SetResetter passes its argument through to the
// underlying connection's SetResetter instead of discarding it.
func TestFleetConfigManager_SetResetter_ReachesTheConnection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockConn := &fleet.MockMQTTConnection{}
	mgr := newFleetConfigManagerWithConnection(logger, mockPMgr, &mockBackendState{}, mockConn)

	stub := &stubManagerResetter{}
	mgr.SetResetter(stub)

	require.NotNil(t, mockConn.ResetterForTest(), "SetResetter on the manager must reach the connection's SetResetter")
	assert.Same(t, stub, mockConn.ResetterForTest(),
		"SetResetter on the manager must reach the connection's SetResetter")
}

// newResetHandlerManager creates a FleetConfigManager wired with a mock MQTT connection and
// pre-initialised contexts so that runResetHandler can be invoked directly in tests.
func newResetHandlerManager(t *testing.T, mockConn *fleet.MockMQTTConnection) *FleetConfigManager {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mgr := newFleetConfigManagerWithConnection(logger, nil, &mockBackendState{}, mockConn)

	mgr.monitorCtx, mgr.monitorCancel = context.WithCancel(context.Background())
	mgr.connCtx, mgr.connCancel = context.WithCancel(context.Background())
	t.Cleanup(mgr.monitorCancel)
	t.Cleanup(mgr.connCancel)

	mgr.connectionDetails = fleet.ConnectionDetails{
		TokenExpiresAt: time.Now().Add(time.Hour),
		Topics: fleet.TokenResponseTopics{
			Heartbeat: "agents/test/heartbeat",
		},
	}
	mgr.backends = make(map[string]backend.Backend)
	return mgr
}

// TestFleetConfigManager_ResetHandler_DisconnectsAndReconnectsOnReset verifies that when a
// reset signal is received, runResetHandler calls Disconnect then Connect using the stored
// connection details.
func TestFleetConfigManager_ResetHandler_DisconnectsAndReconnectsOnReset(t *testing.T) {
	mockConn := &fleet.MockMQTTConnection{}
	mgr := newResetHandlerManager(t, mockConn)

	go mgr.runResetHandler(5 * time.Second)

	mgr.resetChan <- struct{}{}

	require.Eventually(t, mockConn.ConnectCalled, time.Second, 10*time.Millisecond,
		"runResetHandler should call Connect after receiving a reset signal")
	assert.True(t, mockConn.DisconnectCalled(),
		"runResetHandler should call Disconnect before reconnecting")
}

// TestFleetConfigManager_ResetHandler_ExitsOnMonitorCtxCancel verifies that runResetHandler
// returns promptly when monitorCtx is cancelled, even when idle waiting for a signal.
func TestFleetConfigManager_ResetHandler_ExitsOnMonitorCtxCancel(t *testing.T) {
	mockConn := &fleet.MockMQTTConnection{}
	mgr := newResetHandlerManager(t, mockConn)

	done := make(chan struct{})
	go func() {
		mgr.runResetHandler(5 * time.Second)
		close(done)
	}()

	mgr.monitorCancel()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("runResetHandler did not exit after monitorCtx was cancelled")
	}
}

// TestFleetConfigManager_ResetHandler_StopAfterResetNoDeadlock verifies that calling Stop()
// after a reset completes does not deadlock. connCtx must remain alive during the reset so the
// offline heartbeat can publish, and must be cancelled only after Stop() finishes its own
// Disconnect call.
func TestFleetConfigManager_ResetHandler_StopAfterResetNoDeadlock(t *testing.T) {
	mockConn := &fleet.MockMQTTConnection{}
	mgr := newResetHandlerManager(t, mockConn)
	mgr.connected.Store(true)

	mgr.goroutinesWg.Add(1)
	go func() {
		defer mgr.goroutinesWg.Done()
		mgr.runResetHandler(5 * time.Second)
	}()

	// Trigger and wait for a reset to complete before calling Stop.
	mgr.resetChan <- struct{}{}
	require.Eventually(t, mockConn.ConnectCalled, time.Second, 10*time.Millisecond,
		"reset should complete before Stop() is called")

	stopDone := make(chan error, 1)
	go func() { stopDone <- mgr.Stop(context.Background()) }()

	select {
	case err := <-stopDone:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("Stop() deadlocked after a reset")
	}

	assert.ErrorIs(t, mgr.connCtx.Err(), context.Canceled,
		"connCtx should be cancelled after Stop() completes")
}

func TestFleetOTLPBridgePort(t *testing.T) {
	configured := 4337
	for name, tc := range map[string]struct {
		configured *int
		bindHost   string
		want       int
	}{
		"configured port is kept":                     {&configured, "localhost", 4337},
		"configured port is kept when exposed":        {&configured, "0.0.0.0", 4337},
		"loopback bridge picks a port":                {nil, "localhost", 0},
		"loopback IPv4 bridge picks a port":           {nil, "127.0.0.1", 0},
		"loopback IPv6 bridge picks a port":           {nil, "::1", 0},
		"exposed bridge keeps the default":            {nil, "0.0.0.0", 4317},
		"exposed dual-stack bridge keeps the default": {nil, "::", 4317},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, fleetOTLPBridgePort(tc.configured, tc.bindHost, 4317))
		})
	}
}

// A bridge left without ports on loopback, the default, binds two ports
// picked free, which it reports for the backends' URLs, so agents sharing a
// host network do not collide on fixed ones.
func TestStartOTLPBridge_PicksFreePorts(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	fm := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	var cfg config.Config
	require.NoError(t, fm.StartOTLPBridge(context.Background(), cfg))
	t.Cleanup(func() { _ = fm.StopOTLPBridge(context.Background()) })

	grpcPort, httpPort := fm.OTLPBridgePorts()
	assert.NotZero(t, grpcPort)
	assert.NotZero(t, httpPort)
	assert.NotEqual(t, grpcPort, httpPort)
	for port, bound := range map[int]string{grpcPort: fm.otlpBridge.ListenAddr(), httpPort: fm.otlpBridge.HTTPListenAddr()} {
		_, boundPort, err := net.SplitHostPort(bound)
		require.NoError(t, err)
		assert.Equal(t, strconv.Itoa(port), boundPort, "the reported port is the one bound")
		assert.NoError(t, checkBridgeReachable(context.Background(), bound), "backends dial localhost:%d", port)
	}
}

// The backends were handed the bridge's ports once, so a bridge started
// again binds the ports it picked the first time.
func TestStartOTLPBridge_KeepsPickedPortsAcrossRestart(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	fm := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	var cfg config.Config
	require.NoError(t, fm.StartOTLPBridge(context.Background(), cfg))
	grpcPort, httpPort := fm.OTLPBridgePorts()
	require.NoError(t, fm.StopOTLPBridge(context.Background()))

	require.NoError(t, fm.StartOTLPBridge(context.Background(), cfg))
	t.Cleanup(func() { _ = fm.StopOTLPBridge(context.Background()) })
	gotGRPC, gotHTTP := fm.OTLPBridgePorts()
	assert.Equal(t, grpcPort, gotGRPC)
	assert.Equal(t, httpPort, gotHTTP)
}

// A configured port is bound as it is, and the port picked for the other
// listener is never that one.
func TestStartOTLPBridge_PicksAroundAConfiguredPort(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	fm := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

	grpcPort, otherPort := findAvailablePort(t), findAvailablePort(t)
	require.NotEqual(t, grpcPort, otherPort)
	// The first pick hands back the configured port, as a released port can
	// be handed back.
	picks := []string{strconv.Itoa(grpcPort), strconv.Itoa(otherPort)}
	orig := backend.PickListenPort
	backend.PickListenPort = func(context.Context, string) (string, error) {
		require.NotEmpty(t, picks, "more picks than expected")
		picked := picks[0]
		picks = picks[1:]
		return picked, nil
	}
	t.Cleanup(func() { backend.PickListenPort = orig })

	var cfg config.Config
	cfg.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeGRPCPort = &grpcPort
	require.NoError(t, fm.StartOTLPBridge(context.Background(), cfg))
	t.Cleanup(func() { _ = fm.StopOTLPBridge(context.Background()) })

	gotGRPC, gotHTTP := fm.OTLPBridgePorts()
	assert.Equal(t, grpcPort, gotGRPC)
	assert.Equal(t, otherPort, gotHTTP, "the pick that matched the configured port is passed over")
	assert.Empty(t, picks)
}

// stubBridgePick answers the nth pick with pick(n), counting from 1, and
// returns the number of picks made.
func stubBridgePick(t *testing.T, pick func(call int) (string, error)) *int {
	t.Helper()
	var calls int
	orig := backend.PickListenPort
	backend.PickListenPort = func(context.Context, string) (string, error) {
		calls++
		return pick(calls)
	}
	t.Cleanup(func() { backend.PickListenPort = orig })
	return &calls
}

// A pick that fails fails the bridge start, binding nothing and remembering
// no ports for a later start, not even the one picked before it.
func TestStartOTLPBridge_PickFailureStartsNothing(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	fm := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)
	calls := stubBridgePick(t, func(call int) (string, error) {
		if call == 1 {
			return "40001", nil
		}
		return "", fmt.Errorf("%w: nothing free", backend.ErrListenAddrInUse)
	})

	err := fm.StartOTLPBridge(context.Background(), config.Config{})
	require.Error(t, err)
	assert.ErrorIs(t, err, backend.ErrListenAddrInUse)
	assert.Equal(t, 2, *calls, "the gRPC pick succeeded and the HTTP pick failed")
	assert.Nil(t, fm.otlpBridge)
	grpcPort, httpPort := fm.OTLPBridgePorts()
	assert.Zero(t, grpcPort)
	assert.Zero(t, httpPort)
}

func TestPickOTLPBridgePort_GivesUpWhenEveryPickIsTaken(t *testing.T) {
	calls := stubBridgePick(t, func(int) (string, error) { return "40001", nil })

	_, err := pickOTLPBridgePort(context.Background(), 40001)
	require.Error(t, err)
	assert.Equal(t, 3, *calls)
}

func TestStartOTLPBridge_BindHost(t *testing.T) {
	for name, bindHost := range map[string]string{"default is loopback": "", "explicit loopback with spaces": " 127.0.0.1 "} {
		bindHost := bindHost
		t.Run(name, func(t *testing.T) {
			logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
			mockPMgr := &mockPolicyManagerForFleet{}
			mockPMgr.On("GetRepo").Return(nil)
			fm := newFleetConfigManager(logger, mockPMgr, &mockBackendState{}, nil)

			ephemeral := 0
			var cfg config.Config
			cfg.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeGRPCPort = &ephemeral
			cfg.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeHTTPPort = &ephemeral
			cfg.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeBindHost = bindHost

			require.NoError(t, fm.StartOTLPBridge(context.Background(), cfg))
			t.Cleanup(func() { _ = fm.StopOTLPBridge(context.Background()) })

			for _, addr := range []string{fm.otlpBridge.ListenAddr(), fm.otlpBridge.HTTPListenAddr()} {
				host, _, err := net.SplitHostPort(addr)
				require.NoError(t, err)
				ip := net.ParseIP(host)
				require.NotNil(t, ip, "listener %s must be bound to an IP", addr)
				assert.True(t, ip.IsLoopback(), "listener %s must be on loopback", addr)
				if bindHost != "" {
					assert.Equal(t, "127.0.0.1", host)
				}
				assert.NoError(t, checkBridgeReachable(context.Background(), addr), "backends dial localhost:<port>; it must reach %s", addr)
			}
		})
	}
}

func TestCheckBridgeReachable_ReportsClosedPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, checkBridgeReachable(context.Background(), addr))
	require.NoError(t, l.Close())
	require.Error(t, checkBridgeReachable(context.Background(), addr), "a closed port must be reported")
	require.Error(t, checkBridgeReachable(context.Background(), "not-an-address"))
}

func TestFleetOTLPBindHost_Validation(t *testing.T) {
	for _, ok := range []string{"localhost", "127.0.0.1", "::1", "0.0.0.0", "::", " LocalHost "} {
		var cfg config.Config
		cfg.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeBindHost = ok
		_, err := fleetOTLPBindHost(cfg)
		assert.NoError(t, err, "%q must be accepted", ok)
	}
	for _, empty := range []string{"", "   "} {
		var cfg config.Config
		cfg.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeBindHost = empty
		host, err := fleetOTLPBindHost(cfg)
		require.NoError(t, err)
		assert.Equal(t, "localhost", host, "unset bind host must default to loopback by name")
	}
	for _, bad := range []string{"10.0.0.5", "192.168.1.1", "example.com", "agent.internal", "127.0.0.2", "[::1]"} {
		var cfg config.Config
		cfg.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeBindHost = bad
		_, err := fleetOTLPBindHost(cfg)
		require.Error(t, err, "%q must be rejected: backends dial localhost", bad)
		assert.Contains(t, err.Error(), "localhost")
	}
}

// The bridge's size settings are read as set, zero when unset for the bridge
// to default, and refused outside their bounds: a cap too small to hold a
// device's scope or past what the listeners receive, and a queue bound that
// could not hold one message at the cap.
func TestFleetOTLPBridgeLimits(t *testing.T) {
	limits := func(message, pending *int) (int, int64, error) {
		var cfg config.Config
		cfg.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeMaxMessageBytes = message
		cfg.OrbAgent.ConfigManager.Sources.Fleet.OTLPBridgeMaxPendingBytes = pending
		return fleetOTLPBridgeLimits(cfg)
	}
	intp := func(n int) *int { return &n }

	message, pending, err := limits(nil, nil)
	require.NoError(t, err)
	assert.Zero(t, message, "unset is left to the bridge's default")
	assert.Zero(t, pending)

	message, pending, err = limits(intp(2<<20), intp(32<<20))
	require.NoError(t, err)
	assert.Equal(t, 2<<20, message)
	assert.Equal(t, int64(32<<20), pending)

	for _, bad := range []int{0, 1, 64<<10 - 1, 64<<20 + 1} {
		_, _, err := limits(intp(bad), nil)
		require.Error(t, err, "message cap %d must be refused", bad)
		assert.Contains(t, err.Error(), "otlp_bridge_max_message_bytes")
	}
	_, _, err = limits(intp(64<<10), intp(64<<10))
	assert.NoError(t, err, "a queue bound of exactly one message at the cap is enough")
	_, _, err = limits(intp(4<<20), intp(4<<20-1))
	require.Error(t, err, "a queue bound under the cap could hold no message")
	assert.Contains(t, err.Error(), "otlp_bridge_max_pending_bytes")
	_, _, err = limits(nil, intp(100000))
	require.Error(t, err, "with the cap unset, the bound is checked against the bridge's default cap, not the smallest one a config may set")
	assert.Contains(t, err.Error(), fmt.Sprint(otlpbridge.DefaultMaxMessageBytes))
	_, pending, err = limits(nil, intp(otlpbridge.DefaultMaxMessageBytes))
	require.NoError(t, err, "exactly one message at the default cap is enough")
	assert.Equal(t, int64(otlpbridge.DefaultMaxMessageBytes), pending)

	cfg := fleetOTLPBridgeConfig("localhost", 4317, 4318, 2<<20, 32<<20, false)
	assert.Equal(t, 2<<20, cfg.MaxMessageBytes)
	assert.Equal(t, int64(32<<20), cfg.MaxPendingBytes)
	assert.False(t, cfg.ForwardLogs)
	assert.True(t, fleetOTLPBridgeConfig("localhost", 4317, 4318, 2<<20, 32<<20, true).ForwardLogs)
}

// A reconnect signal that is already queued when shutdown begins is dropped:
// the handler must not start a disconnect and reconnect during teardown,
// whichever of its two ready cases the select picks. Stop's own disconnect
// follows. Repeated because the select between a cancelled context and a
// buffered signal is random.
func TestFleetConfigManager_ResetHandler_DropsASignalOnceShutdownBegan(t *testing.T) {
	for i := 0; i < 50; i++ {
		mockConn := &fleet.MockMQTTConnection{}
		mgr := newResetHandlerManager(t, mockConn)
		mgr.resetChan <- struct{}{}
		mgr.monitorCancel()

		done := make(chan struct{})
		go func() {
			mgr.runResetHandler(5 * time.Second)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("runResetHandler did not exit after monitorCtx was cancelled")
		}
		require.False(t, mockConn.DisconnectCalled(), "iteration %d: a signal received once shutdown began must not disconnect", i)
		require.False(t, mockConn.ConnectCalled(), "iteration %d: nor reconnect", i)
	}
}

// A disconnect the handler is running when shutdown begins is cut short:
// Stop cancels monitorCtx and waits for the handler, so the disconnect must
// observe that cancellation instead of running to its own timeout, and
// Stop's own disconnect takes over.
func TestFleetConfigManager_ResetHandler_DisconnectIsCutShortByShutdown(t *testing.T) {
	entered := make(chan struct{})
	observed := make(chan error, 1)
	mockConn := &fleet.MockMQTTConnection{OnDisconnect: func(ctx context.Context) {
		close(entered)
		<-ctx.Done()
		observed <- ctx.Err()
	}}
	mgr := newResetHandlerManager(t, mockConn)

	done := make(chan struct{})
	go func() {
		mgr.runResetHandler(time.Minute)
		close(done)
	}()
	mgr.resetChan <- struct{}{}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("the handler never entered Disconnect")
	}
	mgr.monitorCancel()

	select {
	case err := <-observed:
		require.ErrorIs(t, err, context.Canceled, "the disconnect's context is cancelled by shutdown, not by its own timeout")
	case <-time.After(time.Second):
		t.Fatal("the disconnect did not observe shutdown; Stop would wait for the disconnect timeout")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runResetHandler did not exit after shutdown cut the disconnect short")
	}
	assert.False(t, mockConn.ConnectCalled(), "no reconnect after a disconnect that shutdown cut short: the connection would be created during teardown")
}

// skip_tls covers the MQTT broker as well as the token endpoint: both are
// Fleet's, and a deployment with a private CA serves both from it.
func TestFleetConfigManager_Start_PassesSkipTLSToMQTTConnection(t *testing.T) {
	mockConn := &fleet.MockMQTTConnection{}

	startedOnMockConnection(t, mockConn)

	assert.True(t, mockConn.LastConnectDetails().TLS.ClientConfig().InsecureSkipVerify,
		"Start should connect to MQTT with the Fleet source's skip_tls")
}

func TestFleetConfigManager_RefreshAndReconnect_KeepsSkipTLS(t *testing.T) {
	mockConn := &fleet.MockMQTTConnection{}
	fleetManager := startedOnMockConnection(t, mockConn)

	require.NoError(t, fleetManager.refreshAndReconnect(context.Background(), time.Second))

	fleetManager.connMu.Lock()
	defer fleetManager.connMu.Unlock()
	assert.True(t, fleetManager.connectionDetails.TLS.ClientConfig().InsecureSkipVerify,
		"a token refresh should reconnect to MQTT with the Fleet source's skip_tls")
}

// fleetConfigWithCABundle is a Fleet source for a token server whose
// certificate only the bundle at caBundle vouches for.
func fleetConfigWithCABundle(tokenURL string, caBundle string) config.Config {
	ephemeralPort := 0
	return config.Config{OrbAgent: config.OrbAgent{ConfigManager: config.ManagerConfig{Sources: config.Sources{Fleet: config.FleetManager{
		TokenURL: tokenURL, CABundle: caBundle, ClientID: "test_client", ClientSecret: "test_secret",
		OTLPBridgeGRPCPort: &ephemeralPort, OTLPBridgeHTTPPort: &ephemeralPort,
	}}}}}
}

// ca_bundle is one setting for the token endpoint and the MQTT broker: the
// token is fetched from a server only the bundle vouches for, and the same
// roots go to the MQTT connection, on the first connect and after a refresh.
func TestFleetConfigManager_CABundle_CoversTokenEndpointAndMQTT(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	mockConn := &fleet.MockMQTTConnection{}
	fleetManager := newFleetConfigManagerWithConnection(logger, mockPMgr, &mockBackendState{}, mockConn)

	validJWT := fleet.RawJWTWithClaims(map[string]any{
		"orb:org_id": "test-org", "orb:zone": "default", "orb:agent_id": "test-agent",
		"client_id": "test-client", "iat": 1516239022,
		"ext": map[string]any{"orb:mqtt_url": "mqtts://test.example.com:8883"},
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fleet.TokenResponse{AccessToken: validJWT, ExpiresIn: 3600})
	}))
	t.Cleanup(server.Close)
	caBundle := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caBundle,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))

	// The deadline ends Start's retries if the bundle does not reach the token request.
	startCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, fleetManager.Start(startCtx, fleetConfigWithCABundle(server.URL, caBundle), map[string]backend.Backend{}))
	t.Cleanup(func() { _ = fleetManager.Stop(context.Background()) })

	tlsConfig := mockConn.LastConnectDetails().TLS.ClientConfig()
	require.NotNil(t, tlsConfig.RootCAs, "Start should connect to MQTT with the bundle's roots")
	assert.False(t, tlsConfig.InsecureSkipVerify)
	_, err := server.Certificate().Verify(x509.VerifyOptions{Roots: tlsConfig.RootCAs})
	assert.NoError(t, err, "the MQTT roots should be the bundle's")

	require.NoError(t, fleetManager.refreshAndReconnect(context.Background(), time.Second))
	fleetManager.connMu.Lock()
	defer fleetManager.connMu.Unlock()
	assert.NotNil(t, fleetManager.connectionDetails.TLS.ClientConfig().RootCAs, "a token refresh should keep the bundle's roots")
}

// A bundle that cannot be read is a configuration fault, so Start fails with
// it at once instead of retrying a token fetch that can never verify.
func TestFleetConfigManager_CABundle_UnreadableFailsStart(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	fleetManager := newFleetConfigManagerWithConnection(logger, mockPMgr, &mockBackendState{}, &fleet.MockMQTTConnection{})

	// The deadline ends Start's retries if the bundle is not checked first.
	startCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := fleetManager.Start(startCtx,
		fleetConfigWithCABundle("https://fleet.example.com/token", filepath.Join(t.TempDir(), "absent.pem")),
		map[string]backend.Backend{})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "ca_bundle")
}

// privateCATokenServer is a TLS token server that grants a valid token, and
// the path of a bundle with the CA of its certificate.
func privateCATokenServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	validJWT := fleet.RawJWTWithClaims(map[string]any{
		"orb:org_id": "test-org", "orb:zone": "default", "orb:agent_id": "test-agent",
		"client_id": "test-client", "iat": 1516239022,
		"ext": map[string]any{"orb:mqtt_url": "mqtts://test.example.com:8883"},
	})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fleet.TokenResponse{AccessToken: validJWT, ExpiresIn: 3600})
	}))
	t.Cleanup(server.Close)
	caBundle := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caBundle,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))
	return server, caBundle
}

// A bundle says the token endpoint is to be verified, which a plain one
// cannot be, so Start fails with the config fault instead of sending the
// client secret in clear.
func TestFleetConfigManager_CABundle_PlaintextTokenURLFailsStart(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	fleetManager := newFleetConfigManagerWithConnection(logger, &mockPolicyManagerForFleet{}, &mockBackendState{}, &fleet.MockMQTTConnection{})
	_, caBundle := privateCATokenServer(t)
	var requests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	t.Cleanup(plain.Close)

	startCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := fleetManager.Start(startCtx, fleetConfigWithCABundle(plain.URL, caBundle), map[string]backend.Backend{})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "ca_bundle")
	assert.Contains(t, err.Error(), "https")
	assert.Zero(t, requests.Load(), "the client secret must not go to a plain token endpoint")
}

// skip_tls verifies nothing, so a bundle set with it is not used: the agent
// starts, as the rest of the agent does with both, and says so.
func TestFleetConfigManager_SkipTLSWithCABundle_WarnsBundleIsIgnored(t *testing.T) {
	var logs syncBuffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	mockConn := &fleet.MockMQTTConnection{}
	fleetManager := newFleetConfigManagerWithConnection(logger, mockPMgr, &mockBackendState{}, mockConn)
	server, caBundle := privateCATokenServer(t)
	cfg := fleetConfigWithCABundle(server.URL, caBundle)
	cfg.OrbAgent.ConfigManager.Sources.Fleet.SkipTLS = true

	startCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, fleetManager.Start(startCtx, cfg, map[string]backend.Backend{}))
	t.Cleanup(func() { _ = fleetManager.Stop(context.Background()) })

	assert.Contains(t, logs.String(), "ca_bundle is ignored")
	assert.True(t, mockConn.LastConnectDetails().TLS.ClientConfig().InsecureSkipVerify)
}

// syncBuffer is a log sink the manager's goroutines can write while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A bundle that skip_tls makes unused asks nothing of the URLs either: the
// source behaves as it does with skip_tls alone.
func TestFleetConfigManager_SkipTLSWithCABundle_AsksNoTLSOfTheURLs(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	mockConn := &fleet.MockMQTTConnection{}
	fleetManager := newFleetConfigManagerWithConnection(logger, mockPMgr, &mockBackendState{}, mockConn)
	_, caBundle := privateCATokenServer(t)
	validJWT := fleet.RawJWTWithClaims(map[string]any{
		"orb:org_id": "test-org", "orb:zone": "default", "orb:agent_id": "test-agent",
		"client_id": "test-client", "iat": 1516239022,
		"ext": map[string]any{"orb:mqtt_url": "mqtt://test.example.com:1883"},
	})
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fleet.TokenResponse{AccessToken: validJWT, ExpiresIn: 3600})
	}))
	t.Cleanup(plain.Close)
	cfg := fleetConfigWithCABundle(plain.URL, caBundle)
	cfg.OrbAgent.ConfigManager.Sources.Fleet.SkipTLS = true

	startCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, fleetManager.Start(startCtx, cfg, map[string]backend.Backend{}))
	t.Cleanup(func() { _ = fleetManager.Stop(context.Background()) })

	details := mockConn.LastConnectDetails()
	assert.True(t, details.TLS.ClientConfig().InsecureSkipVerify)
	assert.NoError(t, details.TLS.CheckBrokerURL(details.MQTTURL), "an ignored bundle must not make the MQTT connection refuse a plain broker URL")
}

// A refresh that names a broker the bundle refuses changes nothing the
// manager holds: the session it has stays up, so its details and its
// telemetry publisher stay those of that session.
func TestFleetConfigManager_RefreshAndReconnect_CABundle_RefusedBrokerKeepsConnectionDetails(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError + 1}))
	mockPMgr := &mockPolicyManagerForFleet{}
	mockPMgr.On("GetRepo").Return(nil)
	fleetManager := newFleetConfigManagerWithConnection(logger, mockPMgr, &mockBackendState{}, &fleet.MockMQTTConnection{})

	jwtFor := func(mqttURL string) string {
		return fleet.RawJWTWithClaims(map[string]any{
			"orb:org_id": "test-org", "orb:zone": "default", "orb:agent_id": "test-agent",
			"client_id": "test-client", "iat": 1516239022,
			"ext": map[string]any{"orb:mqtt_url": mqttURL},
		})
	}
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mqttURL := "mqtts://test.example.com:8883"
		if requests.Add(1) > 1 {
			mqttURL = "mqtt://test.example.com:1883"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fleet.TokenResponse{AccessToken: jwtFor(mqttURL), ExpiresIn: 3600})
	}))
	t.Cleanup(server.Close)
	caBundle := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caBundle,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600))

	startCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	require.NoError(t, fleetManager.Start(startCtx, fleetConfigWithCABundle(server.URL, caBundle), map[string]backend.Backend{}))
	t.Cleanup(func() { _ = fleetManager.Stop(context.Background()) })

	err := fleetManager.refreshAndReconnect(context.Background(), time.Second)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "ca_bundle")
	fleetManager.connMu.Lock()
	defer fleetManager.connMu.Unlock()
	assert.Equal(t, "mqtts://test.example.com:8883", fleetManager.connectionDetails.MQTTURL,
		"the connection details stay those of the working session")
}
