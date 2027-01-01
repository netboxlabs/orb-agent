package snmp_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"maps"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/netboxlabs/diode-sdk-go/diode/v1/diodepb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/mapping"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/snmp"
)

// MockSNMP is a mock for Walker
type MockSNMP struct {
	mock.Mock
}

// Connect implements Walker interface
func (m *MockSNMP) Connect() error {
	args := m.Called()
	return args.Error(0)
}

// Close implements Walker interface
func (m *MockSNMP) Close() error {
	args := m.Called()
	return args.Error(0)
}

// Walk implements Walker interface
func (m *MockSNMP) Walk(_ context.Context, oid string, identifierSize int) (map[string]snmp.PDU, error) {
	args := m.Called(oid, identifierSize)
	return args.Get(0).(map[string]snmp.PDU), args.Error(1)
}

// MockConn is a mock for the connection
type MockConn struct {
	mock.Mock
}

func (m *MockConn) Close() error {
	args := m.Called()
	return args.Error(0)
}

// MockClient mocks the diode.Client
type MockClient struct {
	mock.Mock
}

// Close implements diode.Client.
func (m *MockClient) Close() error {
	panic("unimplemented")
}

// Ingest implements diode.Client.
func (m *MockClient) Ingest(context.Context, []diode.Entity) (*diodepb.IngestResponse, error) {
	panic("unimplemented")
}

func TestSNMPHost(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))
	const ipAddressObjectID = "1.3.6.1.2.1.4.20.1.1"
	const interfaceNameOID = "1.3.6.1.2.1.2.2.1.2"
	const interfaceSpeedOID = "1.3.6.1.2.1.2.2.1.5"
	objectIDsToQuery := make(map[string]int)
	objectIDsToQuery[ipAddressObjectID] = 4
	objectIDsToQuery[interfaceNameOID] = 1
	objectIDsToQuery[interfaceSpeedOID] = 1

	t.Run("Successfully walks a host", func(t *testing.T) {
		// Setup
		snmpClientFactory := func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, logger *slog.Logger) (snmp.Walker, error) {
			fakeWalker, _ := snmp.NewFakeSNMPWalker("192.168.1.1", 161, 3, 1*time.Second, nil, logger)
			return fakeWalker, nil
		}
		host := snmp.NewHost("192.168.1.1", 161, 3, 1*time.Second, nil, logger, snmpClientFactory)

		// Execute
		oids, err := host.Walk(context.Background(), map[string]int{
			ipAddressObjectID: 4,
		})

		// Assert
		assert.NoError(t, err)
		assert.Equal(t, 1, len(oids))
		assert.Equal(t, mapping.Value{Value: "192.168.1.1", Type: mapping.Asn1BER(mapping.IPAddress)}, oids[ipAddressObjectID])
	})

	t.Run("Handles multiple OIDs with different types", func(t *testing.T) {
		// Setup
		mockWalker := &MockSNMP{}
		mockWalker.On("Connect").Return(nil)
		mockWalker.On("Close").Return(nil)
		mockWalker.On("Walk", ipAddressObjectID, 4).Return(map[string]snmp.PDU{
			ipAddressObjectID: {Value: "192.168.1.1", Type: gosnmp.IPAddress, IdentifierSize: 4},
		}, nil)
		mockWalker.On("Walk", interfaceNameOID, 1).Return(map[string]snmp.PDU{
			interfaceNameOID + ".1": {Value: "GigabitEthernet1/0/1", Type: gosnmp.OctetString, IdentifierSize: 1},
		}, nil)
		mockWalker.On("Walk", interfaceSpeedOID, 1).Return(map[string]snmp.PDU{
			interfaceSpeedOID + ".1": {Value: 1000000, Type: gosnmp.Integer, IdentifierSize: 1},
		}, nil)

		snmpClientFactory := func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
			return mockWalker, nil
		}
		host := snmp.NewHost("192.168.1.1", 161, 3, 1*time.Second, nil, logger, snmpClientFactory)

		// Execute
		oids, err := host.Walk(context.Background(), objectIDsToQuery)

		// Assert
		assert.NoError(t, err)
		assert.Equal(t, 3, len(oids))
		assert.Equal(t, mapping.Value{Value: "192.168.1.1", Type: mapping.Asn1BER(mapping.IPAddress), IdentifierSize: 4}, oids[ipAddressObjectID])
		assert.Equal(t, mapping.Value{Value: "GigabitEthernet1/0/1", Type: mapping.Asn1BER(mapping.OctetString), IdentifierSize: 1}, oids[interfaceNameOID+".1"])
		assert.Equal(t, mapping.Value{Value: "1000000", Type: mapping.Asn1BER(mapping.Integer), IdentifierSize: 1}, oids[interfaceSpeedOID+".1"])
		mockWalker.AssertExpectations(t)
	})

	t.Run("Handles connection close errors", func(t *testing.T) {
		// Setup
		mockWalker := &MockSNMP{}
		mockWalker.On("Connect").Return(nil)
		mockWalker.On("Close").Return(fmt.Errorf("close error"))
		mockWalker.On("Walk", ipAddressObjectID, 4).Return(map[string]snmp.PDU{
			ipAddressObjectID: {Value: "192.168.1.1", Type: gosnmp.IPAddress, IdentifierSize: 4},
		}, nil)

		snmpClientFactory := func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
			return mockWalker, nil
		}
		host := snmp.NewHost("192.168.1.1", 161, 3, 1*time.Second, nil, logger, snmpClientFactory)

		// Execute
		oids, err := host.Walk(context.Background(), map[string]int{
			ipAddressObjectID: 4,
		})

		// Assert
		assert.NoError(t, err) // Close error should be logged but not returned
		assert.Equal(t, 1, len(oids))
		assert.Equal(t, mapping.Value{Value: "192.168.1.1", Type: mapping.Asn1BER(mapping.IPAddress), IdentifierSize: 4}, oids[ipAddressObjectID])
		mockWalker.AssertExpectations(t)
	})

	t.Run("Handles SNMP connection error", func(t *testing.T) {
		// Setup
		mockWalker := &MockSNMP{}
		mockWalker.On("Connect").Return(assert.AnError)
		mockWalker.On("Close").Return(nil)
		snmpClientFactory := func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
			return mockWalker, nil
		}
		host := snmp.NewHost("192.168.1.1", 161, 3, 1*time.Second, nil, logger, snmpClientFactory)

		// Execute
		oids, err := host.Walk(context.Background(), objectIDsToQuery)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, oids)
		mockWalker.AssertExpectations(t)
	})

	t.Run("Handles SNMP walk error", func(t *testing.T) {
		// Setup
		mockWalker := &MockSNMP{}
		mockWalker.On("Connect").Return(nil)
		mockWalker.On("Close").Return(nil)
		mockWalker.On("Walk", mock.Anything, mock.Anything).Return(make(map[string]snmp.PDU), assert.AnError)
		snmpClientFactory := func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
			return mockWalker, nil
		}
		host := snmp.NewHost("192.168.1.1", 161, 3, 1*time.Second, nil, logger, snmpClientFactory)

		// Execute
		oids, err := host.Walk(context.Background(), objectIDsToQuery)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, oids)
		mockWalker.AssertExpectations(t)
	})

	t.Run("Handles PDU mapping error", func(t *testing.T) {
		// Setup
		mockWalker := &MockSNMP{}
		mockWalker.On("Connect").Return(nil)
		mockWalker.On("Close").Return(nil)
		mockWalker.On("Walk", ipAddressObjectID, 4).Return(map[string]snmp.PDU{
			ipAddressObjectID: {Value: "192.168.1.1", Type: gosnmp.IPAddress, IdentifierSize: 4},
		}, nil)
		mockWalker.On("Walk", interfaceNameOID, 1).Return(map[string]snmp.PDU{
			interfaceNameOID + ".1": {Value: "GigabitEthernet1/0/1", Type: gosnmp.OctetString, IdentifierSize: 1},
		}, nil)
		mockWalker.On("Walk", interfaceSpeedOID, 1).Return(map[string]snmp.PDU{
			interfaceSpeedOID + ".1": {Value: "invalid", Type: gosnmp.Asn1BER(255), IdentifierSize: 1}, // Invalid type
		}, nil)

		snmpClientFactory := func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
			return mockWalker, nil
		}
		host := snmp.NewHost("192.168.1.1", 161, 3, 1*time.Second, nil, logger, snmpClientFactory)

		// Execute
		oids, err := host.Walk(context.Background(), objectIDsToQuery)

		// Assert
		assert.NoError(t, err)        // Walk should continue despite PDU mapping error
		assert.Equal(t, 2, len(oids)) // Should have 2 valid PDUs
		assert.Equal(t, mapping.Value{Value: "192.168.1.1", Type: mapping.Asn1BER(mapping.IPAddress), IdentifierSize: 4}, oids[ipAddressObjectID])
		assert.Equal(t, mapping.Value{Value: "GigabitEthernet1/0/1", Type: mapping.Asn1BER(mapping.OctetString), IdentifierSize: 1}, oids[interfaceNameOID+".1"])
		// The invalid PDU should be skipped
		_, exists := oids[interfaceSpeedOID+".1"]
		assert.False(t, exists)
		mockWalker.AssertExpectations(t)
	})

	t.Run("Handles SNMP client creation error", func(t *testing.T) {
		// Setup
		mockWalker := &MockSNMP{}
		mockWalker.On("Connect").Return(nil)
		mockWalker.On("Close").Return(nil)
		mockWalker.On("Walk", mock.Anything, mock.Anything).Return(nil, assert.AnError)
		snmpClientFactory := func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
			return nil, fmt.Errorf("error creating client")
		}
		host := snmp.NewHost("192.168.1.1", 161, 3, 1*time.Second, nil, logger, snmpClientFactory)

		// Execute
		oids, err := host.Walk(context.Background(), objectIDsToQuery)

		// Assert
		assert.Error(t, err)
		assert.Nil(t, oids)
	})
}

func TestNewClient(t *testing.T) {
	testCases := []struct {
		name                string
		auth                *config.Authentication
		expectError         bool
		expectedErrMsg      string
		expectedContextName string
		// checkContextWire additionally encodes a packet and asserts the
		// context name is (or isn't) present on the wire. Only exercised for
		// the context-name-specific rows below: it requires SecurityLevel to
		// be unset (msgFlags == NoAuthNoPriv), since authPriv needs a
		// discovered engine and fails with "invalid key size 0", and relying
		// on bytes.Contains with an empty expected value would always match.
		checkContextWire bool
	}{
		{
			name: "Creates SNMPv1 client successfully",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion1,
				Community:       "public",
			},
			expectError: false,
		},
		{
			name: "Creates SNMPv3 client with context name",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "MD5",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "AES",
				PrivPassphrase:  "testpass",
				ContextName:     "mfpdirect",
			},
			expectError:         false,
			expectedContextName: "mfpdirect",
			checkContextWire:    true,
		},
		{
			name: "Creates SNMPv3 client without context name",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "MD5",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "AES",
				PrivPassphrase:  "testpass",
			},
			expectError:         false,
			expectedContextName: "",
		},
		{
			name: "SNMPv2c ignores context name field",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion2c,
				Community:       "public",
				ContextName:     "mfpdirect",
			},
			expectError:         false,
			expectedContextName: "",
		},
		{
			name: "Creates SNMPv2c client successfully",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion2c,
				Community:       "public",
			},
			expectError: false,
		},
		{
			name: "Creates SNMPv3 client successfully with SHA/AES",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "SHA",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "AES",
				PrivPassphrase:  "testpass",
			},
			expectError: false,
		},
		{
			name: "Creates SNMPv3 client successfully with SHA224/AES",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "SHA224",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "AES",
				PrivPassphrase:  "testpass",
			},
			expectError: false,
		},
		{
			name: "Creates SNMPv3 client successfully with SHA256/AES",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "SHA256",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "AES",
				PrivPassphrase:  "testpass",
			},
			expectError: false,
		},
		{
			name: "Creates SNMPv3 client successfully with SHA384/AES",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "SHA384",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "AES",
				PrivPassphrase:  "testpass",
			},
			expectError: false,
		},
		{
			name: "Creates SNMPv3 client successfully with SHA512/AES",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "SHA512",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "AES",
				PrivPassphrase:  "testpass",
			},
			expectError: false,
		},
		{
			name: "Creates SNMPv3 client successfully with MD5/DES",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "MD5",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "DES",
				PrivPassphrase:  "testpass",
				SecurityLevel:   "authPriv",
			},
			expectError: false,
		},
		{
			name: "Creates SNMPv3 client successfully with MD5/AES192",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "MD5",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "AES192",
				PrivPassphrase:  "testpass",
				SecurityLevel:   "authPriv",
			},
			expectError: false,
		},
		{
			name: "Creates SNMPv3 client successfully with MD5/AES256",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "MD5",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "AES256",
				PrivPassphrase:  "testpass",
				SecurityLevel:   "authPriv",
			},
			expectError: false,
		},
		{
			name: "Creates SNMPv3 client successfully with MD5/AES192C",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "MD5",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "AES192C",
				PrivPassphrase:  "testpass",
				SecurityLevel:   "authPriv",
			},
			expectError: false,
		},
		{
			name: "Creates SNMPv3 client successfully with MD5/AES256C",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "MD5",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "AES256C",
				PrivPassphrase:  "testpass",
				SecurityLevel:   "authPriv",
			},
			expectError: false,
		},
		{
			name: "Invalid SNMPv3 auth protocol",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "InvalidProtocol",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "DES",
				PrivPassphrase:  "testpass",
				SecurityLevel:   "authPriv",
			},
			expectError:    true,
			expectedErrMsg: "unsupported authentication protocol: InvalidProtocol",
		},
		{
			name: "Invalid SNMPv3 priv protocol",
			auth: &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    "MD5",
				AuthPassphrase:  "testpass",
				PrivProtocol:    "InvalidProtocol",
				PrivPassphrase:  "testpass",
				SecurityLevel:   "authPriv",
			},
			expectError:    true,
			expectedErrMsg: "unsupported privacy protocol: InvalidProtocol",
		},
		{
			name: "Returns error for unsupported protocol version",
			auth: &config.Authentication{
				ProtocolVersion: "SNMPv4",
			},
			expectError:    true,
			expectedErrMsg: "unsupported protocol version: SNMPv4",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))
			client, err := snmp.NewClient("192.168.1.1", 161, 3, 1*time.Second, tc.auth, logger)

			if tc.expectError {
				assert.Error(t, err)
				assert.Nil(t, client)
				assert.Equal(t, tc.expectedErrMsg, err.Error())
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, client)

				typed, ok := client.(*snmp.Client)
				assert.True(t, ok)
				if ok {
					assert.Equal(t, tc.expectedContextName, typed.ContextName)

					if tc.checkContextWire {
						// Assert at the wire, not just on the struct: SnmpEncodePacket runs
						// the same mkSnmpPacket -> marshalMsg -> prepareV3ScopedPDU path as a
						// live send, with no Connect() and no socket.
						out, err := typed.SnmpEncodePacket(gosnmp.GetRequest,
							[]gosnmp.SnmpPDU{{Name: "1.3.6.1.2.1.1.1.0", Type: gosnmp.Null}}, 0, 0)
						require.NoError(t, err)
						assert.Equal(t, tc.expectedContextName != "",
							bytes.Contains(out, []byte(tc.expectedContextName)))
					}
				}
			}
		})
	}
}

func TestNewClientSecurityLevelMsgFlags(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))
	testCases := []struct {
		name          string
		securityLevel string
		authProtocol  string
		privProtocol  string
		expectedFlag  gosnmp.SnmpV3MsgFlags
	}{
		{
			name:          "noAuthNoPriv sets NoAuthNoPriv flags",
			securityLevel: "noAuthNoPriv",
			authProtocol:  "NoAuth",
			privProtocol:  "NoPriv",
			expectedFlag:  gosnmp.NoAuthNoPriv,
		},
		{
			name:          "authNoPriv sets AuthNoPriv flags",
			securityLevel: "authNoPriv",
			authProtocol:  "SHA",
			privProtocol:  "NoPriv",
			expectedFlag:  gosnmp.AuthNoPriv,
		},
		{
			name:          "authPriv sets AuthPriv flags",
			securityLevel: "authPriv",
			authProtocol:  "SHA",
			privProtocol:  "AES",
			expectedFlag:  gosnmp.AuthPriv,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			auth := &config.Authentication{
				ProtocolVersion: snmp.ProtocolVersion3,
				Username:        "testuser",
				AuthProtocol:    tc.authProtocol,
				AuthPassphrase:  "testpass",
				PrivProtocol:    tc.privProtocol,
				PrivPassphrase:  "testpass",
				SecurityLevel:   tc.securityLevel,
			}

			client, err := snmp.NewClient("192.168.1.1", 161, 3, 1*time.Second, auth, logger)

			assert.NoError(t, err)
			typed, ok := client.(*snmp.Client)
			assert.True(t, ok)
			if ok {
				assert.Equal(t, tc.expectedFlag, typed.MsgFlags)
			}
		})
	}
}

func TestMapPDU(t *testing.T) {
	testCases := []struct {
		name          string
		pdu           snmp.PDU
		expectedValue mapping.Value
		expectError   bool
	}{
		{
			name: "OctetString as string",
			pdu: snmp.PDU{
				Name:  "test.1",
				Type:  gosnmp.OctetString,
				Value: "test string",
			},
			expectedValue: mapping.Value{
				Type:  mapping.Asn1BER(gosnmp.OctetString),
				Value: "test string",
			},
			expectError: false,
		},
		{
			name: "OctetString as bytes",
			pdu: snmp.PDU{
				Name:  "test.2",
				Type:  gosnmp.OctetString,
				Value: []byte("\xF4\x7F\x35\x93\xAF\xC0"),
			},
			expectedValue: mapping.Value{
				Type:  mapping.Asn1BER(gosnmp.OctetString),
				Value: string([]byte("\xF4\x7F\x35\x93\xAF\xC0")),
			},
			expectError: false,
		},
		{
			name: "Integer",
			pdu: snmp.PDU{
				Name:  "test.3",
				Type:  gosnmp.Integer,
				Value: 42,
			},
			expectedValue: mapping.Value{
				Type:  mapping.Asn1BER(gosnmp.Integer),
				Value: "42",
			},
			expectError: false,
		},
		{
			name: "IPAddress",
			pdu: snmp.PDU{
				Name:  "test.4",
				Type:  gosnmp.IPAddress,
				Value: "192.168.1.1",
			},
			expectedValue: mapping.Value{
				Type:  mapping.Asn1BER(gosnmp.IPAddress),
				Value: "192.168.1.1",
			},
			expectError: false,
		},
		{
			name: "ObjectIdentifier",
			pdu: snmp.PDU{
				Name:  "test.5",
				Type:  gosnmp.ObjectIdentifier,
				Value: "1.3.6.1.2.1.1.1.0",
			},
			expectedValue: mapping.Value{
				Type:  mapping.Asn1BER(gosnmp.ObjectIdentifier),
				Value: "1.3.6.1.2.1.1.1.0",
			},
			expectError: false,
		},
		{
			name: "TimeTicks",
			pdu: snmp.PDU{
				Name:  "test.6",
				Type:  gosnmp.TimeTicks,
				Value: uint32(123456),
			},
			expectedValue: mapping.Value{
				Type:  mapping.Asn1BER(gosnmp.TimeTicks),
				Value: "123456",
			},
			expectError: false,
		},
		{
			name: "Counter32",
			pdu: snmp.PDU{
				Name:  "test.7",
				Type:  gosnmp.Counter32,
				Value: uint(4294967295),
			},
			expectedValue: mapping.Value{
				Type:  mapping.Asn1BER(gosnmp.Counter32),
				Value: "4294967295",
			},
			expectError: false,
		},
		{
			name: "Gauge32",
			pdu: snmp.PDU{
				Name:  "test.8",
				Type:  gosnmp.Gauge32,
				Value: uint(4294967295),
			},
			expectedValue: mapping.Value{
				Type:  mapping.Asn1BER(gosnmp.Gauge32),
				Value: "4294967295",
			},
			expectError: false,
		},
		{
			name: "Counter64",
			pdu: snmp.PDU{
				Name:  "test.9",
				Type:  gosnmp.Counter64,
				Value: uint(18446744073709551615),
			},
			expectedValue: mapping.Value{
				Type:  mapping.Asn1BER(gosnmp.Counter64),
				Value: "18446744073709551615",
			},
			expectError: false,
		},
		{
			name: "Unhandled type",
			pdu: snmp.PDU{
				Name:  "test.10",
				Type:  gosnmp.Asn1BER(255), // Invalid type
				Value: "test",
			},
			expectedValue: mapping.Value{},
			expectError:   true,
		},
		{
			name: "Empty OctetString",
			pdu: snmp.PDU{
				Name:  "test.11",
				Type:  gosnmp.OctetString,
				Value: "",
			},
			expectedValue: mapping.Value{
				Type:  mapping.Asn1BER(gosnmp.OctetString),
				Value: "",
			},
			expectError: false,
		},
		{
			name: "Zero Integer",
			pdu: snmp.PDU{
				Name:  "test.12",
				Type:  gosnmp.Integer,
				Value: 0,
			},
			expectedValue: mapping.Value{
				Type:  mapping.Asn1BER(gosnmp.Integer),
				Value: "0",
			},
			expectError: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := snmp.MapPDU(tc.pdu)

			if tc.expectError {
				assert.Error(t, err)
				assert.Empty(t, result)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tc.expectedValue.Type, result.Type)
				assert.Equal(t, tc.expectedValue.Value, result.Value)
				assert.Equal(t, tc.pdu.IdentifierSize, result.IdentifierSize)
			}
		})
	}
}

func TestClientEngineDiscoveredReflectsAuthoritativeEngineID(t *testing.T) {
	// The v3 probe cannot authenticate, so a learned engine ID is the only
	// thing that separates a live agent from an address holding nothing.
	client := &snmp.Client{GoSNMP: &gosnmp.GoSNMP{
		Version:       gosnmp.Version3,
		SecurityModel: gosnmp.UserSecurityModel,
		SecurityParameters: &gosnmp.UsmSecurityParameters{
			UserName: "orb-probe",
		},
	}}

	assert.False(t, client.EngineDiscovered(), "nothing answered yet")

	client.SecurityParameters.(*gosnmp.UsmSecurityParameters).AuthoritativeEngineID = "\x80\x00\x1f\x88"
	assert.True(t, client.EngineDiscovered(), "a learned engine ID means an agent answered")
}

func TestClientEngineDiscoveredIsFalseForV2c(t *testing.T) {
	// v2c has no USM parameters at all, so the assertion must not panic and
	// must not claim presence: v2c admission stays the walk result.
	client := &snmp.Client{GoSNMP: &gosnmp.GoSNMP{
		Version:   gosnmp.Version2c,
		Community: "public",
	}}

	assert.False(t, client.EngineDiscovered())
}

// Every client is built with gosnmp's ordering check off: an agent that
// returns a table out of index order is a quirk no operator can correct, and
// the walk guards itself against the loop the check existed to prevent.
func TestNewClientDoesNotCheckOIDOrdering(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, auth := range []*config.Authentication{
		{ProtocolVersion: snmp.ProtocolVersion1, Community: "public"},
		{ProtocolVersion: snmp.ProtocolVersion2c, Community: "public"},
		{ProtocolVersion: snmp.ProtocolVersion3, Username: "u", AuthProtocol: "MD5", AuthPassphrase: "p", PrivProtocol: "AES", PrivPassphrase: "p"},
	} {
		client, err := snmp.NewClient("192.0.2.1", 161, 1, time.Second, auth, logger)
		require.NoError(t, err, auth.ProtocolVersion)
		c, ok := client.(*snmp.Client)
		require.True(t, ok)
		_, tolerant := c.AppOpts["c"]
		assert.True(t, tolerant, "%s: the ordering check is off", auth.ProtocolVersion)
	}
}

// A table the walk cannot finish fails the target, as it always did: the
// errors that reach here are transport and decode failures, a device whose
// agent restarted or answered with something other than SNMP, and a device
// missing the tables it lost is not a discovered device. Only an SNMP error
// status, which ends the table without an error, and the two bounds below
// leave a table short without failing the target.
func TestSNMPHostFailsTheTargetOnAFailedTable(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const good, bad = "1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.17.7.1.4.5.1.1"
	mockWalker := &MockSNMP{}
	mockWalker.On("Connect").Return(nil)
	mockWalker.On("Close").Return(nil)
	mockWalker.On("Walk", good, 1).Return(map[string]snmp.PDU{good + ".1": {Value: "eth0", Type: gosnmp.OctetString, IdentifierSize: 1}}, nil).Maybe()
	mockWalker.On("Walk", bad, 1).Return(map[string]snmp.PDU(nil), errors.New("error parsing SNMP packet version: unknown field type: ff"))
	factory := func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
		return mockWalker, nil
	}
	host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, logger, factory)

	oids, err := host.Walk(context.Background(), map[string]int{good: 1, bad: 1})
	require.Error(t, err, "a table the walk cannot finish fails the target")
	assert.Contains(t, err.Error(), "unknown field type")
	assert.Nil(t, oids, "nothing of a failed target is returned")
}

// A timeout is the device going silent, not a table the agent cannot serve:
// it fails the target at once, whatever other tables remain, so a device that
// stops answering costs one timeout rather than one per table.
func TestSNMPHostFailsTheTargetOnATimeout(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const good, silent = "1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.17.7.1.4.5.1.1"
	mockWalker := &MockSNMP{}
	mockWalker.On("Connect").Return(nil)
	mockWalker.On("Close").Return(nil)
	mockWalker.On("Walk", good, 1).Return(map[string]snmp.PDU{good + ".1": {Value: "eth0", Type: gosnmp.OctetString, IdentifierSize: 1}}, nil).Maybe()
	mockWalker.On("Walk", silent, 1).Return(map[string]snmp.PDU(nil), errors.New("request timeout (after 0 retries)"))
	host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, logger, func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
		return mockWalker, nil
	})
	_, err := host.Walk(context.Background(), map[string]int{good: 1, silent: 1})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "timeout")
}

// A table that hit the row cap is kept as collected: the truncation is a
// warning, not a failure of the table or the target.
func TestSNMPHostKeepsATruncatedTable(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const big = "1.3.6.1.2.1.17.4.3.1.2"
	mockWalker := &MockSNMP{}
	mockWalker.On("Connect").Return(nil)
	mockWalker.On("Close").Return(nil)
	mockWalker.On("Walk", big, 1).Return(map[string]snmp.PDU{big + ".1": {Value: 3, Type: gosnmp.Integer, IdentifierSize: 1}}, snmp.ErrWalkTruncated)
	host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, logger, func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
		return mockWalker, nil
	})
	oids, err := host.Walk(context.Background(), map[string]int{big: 1})
	require.NoError(t, err)
	assert.Equal(t, "3", oids[big+".1"].Value)
}

// A table that ended at a repeated OID is kept as collected, like a
// truncated one: the repeat is a warning, not a failure of the target.
func TestSNMPHostKeepsARepeatedTable(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const looping = "1.3.6.1.2.1.17.4.3.1.2"
	mockWalker := &MockSNMP{}
	mockWalker.On("Connect").Return(nil)
	mockWalker.On("Close").Return(nil)
	mockWalker.On("Walk", looping, 1).Return(map[string]snmp.PDU{looping + ".1": {Value: 3, Type: gosnmp.Integer, IdentifierSize: 1}}, snmp.ErrWalkRepeated)
	host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, logger, func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
		return mockWalker, nil
	})
	oids, err := host.Walk(context.Background(), map[string]int{looping: 1})
	require.NoError(t, err)
	assert.Equal(t, "3", oids[looping+".1"].Value)
}

// WalkComplete refuses a table ended short by one of the walk's bounds, which
// Walk keeps: its caller needs every row or none. A whole table is the same
// from both.
func TestHostWalkCompleteRefusesShortTables(t *testing.T) {
	const table = "1.3.6.1.2.1.17.4.3.1.2"
	rows := map[string]snmp.PDU{
		table + ".1": {Value: 3, Type: gosnmp.Integer, IdentifierSize: 1},
		table + ".2": {Value: 4, Type: gosnmp.Integer, IdentifierSize: 1},
	}
	hostWith := func(walkErr error) (*snmp.Host, *bytes.Buffer) {
		var logs bytes.Buffer
		mockWalker := &MockSNMP{}
		mockWalker.On("Connect").Return(nil)
		mockWalker.On("Close").Return(nil)
		mockWalker.On("Walk", table, 1).Return(rows, walkErr)
		logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		return snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, logger, func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
			return mockWalker, nil
		}), &logs
	}

	for _, short := range []error{snmp.ErrWalkTruncated, snmp.ErrWalkRepeated} {
		t.Run(short.Error(), func(t *testing.T) {
			host, logs := hostWith(short)
			oids, err := host.Walk(context.Background(), map[string]int{table: 1})
			require.NoError(t, err)
			assert.Len(t, oids, 2)
			assert.Contains(t, logs.String(), "keeping what was collected")

			host, logs = hostWith(short)
			oids, err = host.WalkComplete(context.Background(), map[string]int{table: 1})
			require.ErrorIs(t, err, short)
			assert.Nil(t, oids)
			assert.NotContains(t, logs.String(), "keeping what was collected")
			assert.NotContains(t, logs.String(), "scanning")
		})
	}

	t.Run("a whole table", func(t *testing.T) {
		host, _ := hostWith(nil)
		walked, err := host.Walk(context.Background(), map[string]int{table: 1})
		require.NoError(t, err)
		host, _ = hostWith(nil)
		complete, err := host.WalkComplete(context.Background(), map[string]int{table: 1})
		require.NoError(t, err)
		assert.Len(t, complete, 2)
		assert.Equal(t, walked, complete)
	})
}

// WalkAgain gives the rows Walk gave when a table ends as it did then: at a row
// the agent repeats, at the row cap, or with a value that has no SNMP type. An
// SNMP error or no answer fails it, since rows can be missing.
func TestHostWalkAgainKeepsWhatWalkKeeps(t *testing.T) {
	const table = "1.3.6.1.2.1.31.1.1.1.1"
	timeout := errors.New("request timeout (after 0 retries)")
	rows := map[string]snmp.PDU{
		table + ".1": {Value: "Ethernet1", Type: gosnmp.OctetString, IdentifierSize: 1},
		table + ".2": {Type: gosnmp.Null, IdentifierSize: 1},
	}
	for _, tt := range []struct {
		ended    error
		inPart   []string
		repeated []string
		wantErr  bool
	}{
		{ended: nil},
		{ended: snmp.ErrWalkRepeated, repeated: []string{table}},
		{ended: snmp.ErrWalkTruncated},
		{ended: snmp.ErrWalkErrored, inPart: []string{table}, wantErr: true},
		{ended: timeout, wantErr: true},
	} {
		t.Run(fmt.Sprint(tt.ended), func(t *testing.T) {
			walker := &MockSNMP{}
			walker.On("Connect").Return(nil)
			walker.On("Close").Return(nil)
			walker.On("Walk", table, 1).Return(rows, tt.ended)
			host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, slog.New(slog.DiscardHandler), func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
				return walker, nil
			})
			walked, err := host.Walk(t.Context(), map[string]int{table: 1})
			assert.Equal(t, tt.inPart, host.InPart())
			assert.Equal(t, tt.repeated, host.Repeated())
			again, againErr := host.WalkAgain(t.Context(), table, 1)
			if tt.wantErr {
				require.ErrorIs(t, againErr, tt.ended)
				assert.Nil(t, again)
				return
			}
			require.NoError(t, err)
			require.NoError(t, againErr)
			assert.Len(t, again, 1)
			assert.Equal(t, walked, again)
		})
	}
}

// Walk reads the tables it is told to read first ahead of the others, and each
// of its tables once. One it was not given to walk is not read.
func TestHostWalkReadsTheseTablesFirst(t *testing.T) {
	objects := map[string]int{}
	for i := range 40 {
		objects[fmt.Sprintf(".1.3.6.1.2.1.%d", i)] = i
	}
	var asked []string
	mockWalker := &MockSNMP{}
	mockWalker.On("Connect").Return(nil)
	mockWalker.On("Close").Return(nil)
	mockWalker.On("Walk", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		asked = append(asked, args.String(0))
		assert.Equal(t, objects[args.String(0)], args.Int(1), "the index size of %s", args.String(0))
	}).Return(map[string]snmp.PDU{}, nil)
	host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, slog.New(slog.DiscardHandler), func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
		return mockWalker, nil
	})

	_, err := host.Walk(context.Background(), objects, ".1.3.6.1.2.1.23", ".1.3.6.1.2.1.99", ".1.3.6.1.2.1.7")
	require.NoError(t, err)
	assert.ElementsMatch(t, slices.Collect(maps.Keys(objects)), asked)
	assert.Equal(t, []string{".1.3.6.1.2.1.23", ".1.3.6.1.2.1.7"}, asked[:2])
}

// A mapping can leave Walk no table to read. It then reads nothing, not even what it is
// told to read first.
func TestHostWalkOfNoTables(t *testing.T) {
	walker := &MockSNMP{}
	walker.On("Connect").Return(nil)
	walker.On("Close").Return(nil)
	host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, slog.New(slog.DiscardHandler), func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
		return walker, nil
	})

	rows, err := host.Walk(snmp.WithEveryRow(t.Context()), map[string]int{}, ".1.3.6.1.2.1.1.5.0")
	require.NoError(t, err)
	assert.Empty(t, rows)
	assert.NoError(t, host.Changed())
	walker.AssertNotCalled(t, "Walk", mock.Anything, mock.Anything)
}

// Under WithEveryRow, Walk reads the very first object it is told to read once
// more at its end. Changed tells when that gave another value, none or no
// answer. What Walk returns is what it read before.
func TestHostWalkTellsWhenItsFirstObjectChanged(t *testing.T) {
	const name, table = ".1.3.6.1.2.1.1.5.0", ".1.3.6.1.2.1.2.2.1.2"
	sysName := func(value string) map[string]snmp.PDU {
		return map[string]snmp.PDU{name: {Value: value, Type: gosnmp.OctetString}}
	}
	timeout := errors.New("request timeout (after 0 retries)")
	twice := []string{name, table, name}
	for _, tt := range []struct {
		name     string
		first    []string
		once     bool // not under WithEveryRow
		was, now map[string]snmp.PDU
		err      error
		asked    []string
		changed  string
	}{
		{name: "the same value", first: []string{name}, was: sysName("sw-a"), now: sysName("sw-a"), asked: twice},
		{name: "another value", first: []string{name}, was: sysName("sw-a"), now: sysName("sw-b"), asked: twice, changed: `another device answered: .1.3.6.1.2.1.1.5.0 is "sw-b" after "sw-a"`},
		{name: "no value any more", first: []string{name}, was: sysName("sw-a"), asked: twice, changed: `another device answered: .1.3.6.1.2.1.1.5.0 is "" after "sw-a"`},
		{name: "a value only then", first: []string{name}, now: sysName("sw-b"), asked: twice, changed: `another device answered: .1.3.6.1.2.1.1.5.0 is "sw-b" after ""`},
		{name: "never a value", first: []string{name}, asked: twice},
		{name: "no answer", first: []string{name}, was: sysName("sw-a"), err: timeout, asked: twice, changed: timeout.Error()},
		{name: "a walk that keeps what an agent gives", first: []string{name}, once: true, was: sysName("sw-a"), now: sysName("sw-b"), asked: []string{name, table}},
		{name: "a first object it is not to walk", first: []string{".1.3.6.1.2.1.1.9.0", name}, was: sysName("sw-a"), now: sysName("sw-b"), asked: []string{name, table}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var asked []string
			record := func(args mock.Arguments) { asked = append(asked, args.String(0)) }
			walker := &MockSNMP{}
			walker.On("Connect").Return(nil)
			walker.On("Close").Return(nil)
			walker.On("Walk", name, 1).Run(record).Return(tt.was, nil).Once()
			walker.On("Walk", name, 1).Run(record).Return(tt.now, tt.err)
			walker.On("Walk", table, 1).Run(record).Return(map[string]snmp.PDU{table + ".1": {Value: "Ethernet1", Type: gosnmp.OctetString}}, nil)
			host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, slog.New(slog.DiscardHandler), func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
				return walker, nil
			})
			ctx := snmp.WithEveryRow(t.Context())
			if tt.once {
				ctx = t.Context()
			}
			rows, err := host.Walk(ctx, map[string]int{name: 1, table: 1}, tt.first...)
			require.NoError(t, err)
			assert.Equal(t, "Ethernet1", rows[table+".1"].Value)
			was, _ := tt.was[name].Value.(string)
			assert.Equal(t, was, rows[name].Value)
			assert.Equal(t, tt.asked, asked)
			if tt.changed == "" {
				assert.NoError(t, host.Changed())
			} else {
				assert.EqualError(t, host.Changed(), tt.changed)
			}
		})
	}
}

// A Walk of other tables, such as the vendor's, can ask again for the object the
// first Walk began with. It is then one of its tables like any other: Walk reads
// them all, and what Changed tells is still of the first.
func TestHostWalkOfMoreTablesReadsThemAll(t *testing.T) {
	const name = ".1.3.6.1.2.1.1.5.0"
	many := map[string]int{name: 1}
	for i := range 20 {
		many[fmt.Sprintf(".1.3.6.1.4.1.%d", i)] = 1
	}
	for _, tt := range []struct {
		before string // the name, in the first Walk's first read
		more   map[string]int
	}{
		{before: "sw-a", more: many},
		{before: "sw-b", more: many},
		{before: "sw-a", more: map[string]int{name: 1}},
		{before: "sw-b", more: map[string]int{name: 1}},
	} {
		t.Run(fmt.Sprintf("%s and %d", tt.before, len(tt.more)), func(t *testing.T) {
			before, more := tt.before, tt.more
			var asked []string
			walker := &MockSNMP{}
			walker.On("Connect").Return(nil)
			walker.On("Close").Return(nil)
			walker.On("Walk", name, 1).Return(map[string]snmp.PDU{name: {Value: before, Type: gosnmp.OctetString}}, nil).Once()
			for objectID := range many {
				walker.On("Walk", objectID, mock.Anything).Run(func(args mock.Arguments) { asked = append(asked, args.String(0)) }).
					Return(map[string]snmp.PDU{objectID: {Value: "sw-a", Type: gosnmp.OctetString}}, nil)
			}
			host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, slog.New(slog.DiscardHandler), func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
				return walker, nil
			})
			ctx := snmp.WithEveryRow(t.Context())
			_, err := host.Walk(ctx, map[string]int{name: 1}, name)
			require.NoError(t, err)
			changed := host.Changed()
			assert.Equal(t, before != "sw-a", changed != nil)

			asked = nil
			rows, err := host.Walk(ctx, more)
			require.NoError(t, err)
			assert.ElementsMatch(t, slices.Collect(maps.Keys(more)), asked)
			assert.Len(t, rows, len(more))
			assert.Equal(t, changed, host.Changed())

			_, err = host.WalkAgain(ctx, ".1.3.6.1.4.1.1", 1)
			require.NoError(t, err)
			assert.Equal(t, before != "sw-a", host.Changed() != nil, "what WalkAgain compares with is the first Walk's")
		})
	}
}

// A second read is a session of its own, which another device may answer. So it
// ends with the object Walk read first too, and Changed tells of the last one.
func TestHostWalkAgainTellsWhenTheFirstObjectChanged(t *testing.T) {
	const name, table = ".1.3.6.1.2.1.1.5.0", ".1.3.6.1.2.1.2.2.1.2"
	sysName := func(value string) map[string]snmp.PDU {
		return map[string]snmp.PDU{name: {Value: value, Type: gosnmp.OctetString}}
	}
	timeout := errors.New("request timeout (after 0 retries)")
	for _, tt := range []struct {
		name     string
		first    []string // none when the Walk had no first object
		was, now map[string]snmp.PDU
		err      error
		changed  string
	}{
		{name: "the same value", first: []string{name}, was: sysName("sw-a"), now: sysName("sw-a")},
		{name: "never a value", first: []string{name}},
		{name: "another value", first: []string{name}, was: sysName("sw-a"), now: sysName("sw-b"), changed: `another device answered: .1.3.6.1.2.1.1.5.0 is "sw-b" after "sw-a"`},
		{name: "no value any more", first: []string{name}, was: sysName("sw-a"), changed: `another device answered: .1.3.6.1.2.1.1.5.0 is "" after "sw-a"`},
		{name: "a value only then", first: []string{name}, now: sysName("sw-b"), changed: `another device answered: .1.3.6.1.2.1.1.5.0 is "sw-b" after ""`},
		{name: "no answer", first: []string{name}, was: sysName("sw-a"), err: timeout, changed: timeout.Error()},
		{name: "a walk without a first object", was: sysName("sw-a"), now: sysName("sw-b")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var asked []string
			record := func(args mock.Arguments) { asked = append(asked, args.String(0)) }
			walker := &MockSNMP{}
			walker.On("Connect").Return(nil)
			walker.On("Close").Return(nil)
			walker.On("Walk", table, 1).Run(record).Return(map[string]snmp.PDU{table + ".1": {Value: "Ethernet1", Type: gosnmp.OctetString, IdentifierSize: 1}}, nil)
			reads := 1
			if tt.first != nil {
				reads = 2
			}
			walker.On("Walk", name, mock.Anything).Run(record).Return(tt.was, nil).Times(reads)
			walker.On("Walk", name, mock.Anything).Run(record).Return(tt.now, tt.err).Once()
			walker.On("Walk", name, mock.Anything).Run(record).Return(sysName("sw-c"), nil).Once()
			walker.On("Walk", name, mock.Anything).Run(record).Return(tt.was, nil)
			walker.On("Walk", ".1.3.6.1.2.1.1.4.0", 1).Return(map[string]snmp.PDU(nil), nil)
			host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, slog.New(slog.DiscardHandler), func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
				return walker, nil
			})
			ctx := snmp.WithEveryRow(t.Context())
			_, err := host.Walk(ctx, map[string]int{name: 1, table: 1}, tt.first...)
			require.NoError(t, err)
			require.NoError(t, host.Changed())

			asked = nil
			again, err := host.WalkAgain(ctx, table, 1)
			require.NoError(t, err)
			assert.Equal(t, append([]string{table}, tt.first...), asked)
			require.Len(t, again, 1, "the rows of the table alone")
			assert.Equal(t, "Ethernet1", again[table+".1"].Value)
			if tt.changed == "" {
				assert.NoError(t, host.Changed())
				return
			}
			assert.EqualError(t, host.Changed(), tt.changed)

			// The next one reaches the first device again. What a WalkComplete
			// read in between does not count.
			_, err = host.WalkComplete(ctx, map[string]int{name: 1, ".1.3.6.1.2.1.1.4.0": 1})
			require.NoError(t, err)
			_, err = host.WalkAgain(ctx, table, 1)
			require.NoError(t, err)
			assert.NoError(t, host.Changed())
		})
	}
}

// A policy that stops waiting fails the walk at its last read as at any other,
// and ahead of it, when nothing more is asked.
func TestHostWalkStoppedAtItsLastRead(t *testing.T) {
	const name = ".1.3.6.1.2.1.1.5.0"
	for _, reads := range []int{1, 2} { // it stops during the last of these
		t.Run(fmt.Sprint(reads), func(t *testing.T) {
			ctx, stop := context.WithCancel(snmp.WithEveryRow(t.Context()))
			defer stop()
			during := func(read int) func(mock.Arguments) {
				return func(mock.Arguments) {
					if read == reads {
						stop()
					}
				}
			}
			walker := &MockSNMP{}
			walker.On("Connect").Return(nil)
			walker.On("Close").Return(nil)
			walker.On("Walk", name, 1).Run(during(1)).Return(map[string]snmp.PDU{name: {Value: "sw-a", Type: gosnmp.OctetString}}, nil).Once()
			walker.On("Walk", name, 1).Run(during(2)).Return(map[string]snmp.PDU(nil), context.Canceled)
			host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, slog.New(slog.DiscardHandler), func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
				return walker, nil
			})
			_, err := host.Walk(ctx, map[string]int{name: 1}, name)
			require.ErrorIs(t, err, context.Canceled)
			walker.AssertNumberOfCalls(t, "Walk", reads)
		})
	}
}

// WalkComplete reads its tables in the order of their object IDs, so its caller
// knows which one it read last.
func TestHostWalkCompleteReadsItsTablesInOrder(t *testing.T) {
	want := []string{
		".1.0.8802.1.1.2.1.3.1", ".1.0.8802.1.1.2.1.3.2", ".1.0.8802.1.1.2.1.3.7.1.2", ".1.0.8802.1.1.2.1.3.7.1.3",
		".1.0.8802.1.1.2.1.4.1.1.4", ".1.0.8802.1.1.2.1.4.1.1.5", ".1.0.8802.1.1.2.1.4.1.1.6", ".1.0.8802.1.1.2.1.4.1.1.7",
		".1.3.6.1.2.1.1.5.0",
	}
	objects := map[string]int{}
	for i, objectID := range want {
		objects[objectID] = i + 1
	}
	var asked []string
	mockWalker := &MockSNMP{}
	mockWalker.On("Connect").Return(nil)
	mockWalker.On("Close").Return(nil)
	mockWalker.On("Walk", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		asked = append(asked, args.String(0))
		assert.Equal(t, objects[args.String(0)], args.Int(1), "the index size of %s", args.String(0))
	}).Return(map[string]snmp.PDU{}, nil)
	host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, slog.New(slog.DiscardHandler), func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
		return mockWalker, nil
	})

	_, err := host.WalkComplete(context.Background(), objects)
	require.NoError(t, err)
	assert.Equal(t, want, asked)
}

// Once the policy's context has ended, the host starts no further table:
// the runner has stopped waiting, and every request from here would be
// spent on a target nobody is listening for.
func TestSNMPHostStartsNoTableAfterTheContextEnds(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mockWalker := &MockSNMP{}
	mockWalker.On("Connect").Return(nil)
	mockWalker.On("Close").Return(nil)
	host := snmp.NewHost("192.0.2.1", 161, 1, time.Second, nil, logger, func(_ string, _ uint16, _ int, _ time.Duration, _ *config.Authentication, _ *slog.Logger) (snmp.Walker, error) {
		return mockWalker, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := host.Walk(ctx, map[string]int{"1.3.6.1.2.1.2.2.1.2": 1})
	require.ErrorIs(t, err, context.Canceled)
	mockWalker.AssertNotCalled(t, "Walk", mock.Anything, mock.Anything, mock.Anything)
}

// The walk's context bounds the request in flight as well: a target that
// goes silent after the policy deadline passes does not hold the walker
// through the SNMP timeout and its retries.
func TestClientWalkReturnsWhenTheContextEndsMidRequest(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = silent.Close() }()
	port := uint16(silent.LocalAddr().(*net.UDPAddr).Port)

	client, err := snmp.NewClient("127.0.0.1", port, 2, 5*time.Second, &config.Authentication{ProtocolVersion: snmp.ProtocolVersion2c, Community: "public"}, logger)
	require.NoError(t, err)
	require.NoError(t, client.Connect())
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = client.Walk(ctx, "1.3.6.1.2.1.2.2.1.2", 1)
	require.Error(t, err)
	assert.Less(t, time.Since(start), 2*time.Second, "the walk returns at the context deadline, not after the SNMP timeout and retries")
}

// A cancellation with no deadline interrupts the request in flight too: the
// backend's shutdown cancels the root context rather than letting a
// deadline pass, and a blocked read must not hold it through the SNMP
// timeout and its retries.
func TestClientWalkReturnsWhenTheContextIsCancelledMidRequest(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = silent.Close() }()
	port := uint16(silent.LocalAddr().(*net.UDPAddr).Port)

	client, err := snmp.NewClient("127.0.0.1", port, 2, 5*time.Second, &config.Authentication{ProtocolVersion: snmp.ProtocolVersion2c, Community: "public"}, logger)
	require.NoError(t, err)
	require.NoError(t, client.Connect())
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, err = client.Walk(ctx, "1.3.6.1.2.1.2.2.1.2", 1)
	require.Error(t, err)
	assert.Less(t, time.Since(start), 2*time.Second, "a cancellation interrupts the read in flight")
}

// MapPDU leaves reporting an unhandled type to its caller, which logs it with
// the target; it writes nothing to the process-wide logger, whose stderr the
// agent would log as an error.
func TestMapPDUUnhandledTypeWritesNothingToTheDefaultLogger(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(previous) })

	_, err := snmp.MapPDU(snmp.PDU{Name: ".1.3.6.1.2.1.2.2.1.4.1", Type: gosnmp.Opaque, Value: []byte{0x9f, 0x78}})

	require.Error(t, err)
	assert.Empty(t, buf.String())
}
