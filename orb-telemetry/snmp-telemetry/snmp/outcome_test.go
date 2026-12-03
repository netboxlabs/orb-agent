package snmp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/config"
)

// silentPort is a UDP port that is bound and reads nothing, so a request to
// it gets no reply: a device that is not there, and equally one that drops a
// request for its wrong SNMPv2c community.
func silentPort(t *testing.T) uint16 {
	t.Helper()
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	return udpPort(t, silent.LocalAddr())
}

// A request no reply comes to fails, once its retries are spent, with an
// error gosnmp builds as text. TimedOut tells it by that text, read here from
// a real client so that a gosnmp release rewording it fails this test rather
// than turning every timeout into an unnamed error.
func TestTimedOut_IsARequestNoReplyCameTo(t *testing.T) {
	w, err := NewClient(t.Context(), "127.0.0.1", silentPort(t), 1, 50*time.Millisecond,
		&config.Authentication{ProtocolVersion: ProtocolVersion2c, Community: "public"}, clientTestLogger)
	require.NoError(t, err)
	require.NoError(t, w.Connect())
	defer func() { _ = w.Close() }()

	_, err = w.Walk(sysObjectIDRoot)

	require.Error(t, err)
	assert.True(t, TimedOut(err), "%v", err)
	assert.True(t, TimedOut(fmt.Errorf("getting sysObjectID from 127.0.0.1: %w", err)), "as the collector wraps it")
	assert.False(t, CredentialRefused(err), "silence refuses nothing")
}

// A collection that reaches its deadline ends the attempt in flight, and the
// error is the deadline's.
func TestTimedOut_IsTheCollectionsDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	w, err := NewClient(ctx, "127.0.0.1", silentPort(t), 0, 5*time.Second,
		&config.Authentication{ProtocolVersion: ProtocolVersion2c, Community: "public"}, clientTestLogger)
	require.NoError(t, err)
	require.NoError(t, w.Connect())
	defer func() { _ = w.Close() }()

	_, err = w.Walk(sysObjectIDRoot)

	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.True(t, TimedOut(err))
}

// Every report a device refuses a credential with is a refusal and not a
// timeout, read here from the walk of a real client against a device sending
// what net-snmp sends.
func TestCredentialRefused_IsADeviceReportingThatItRefuses(t *testing.T) {
	for name, hexDump := range map[string]string{
		"wrong auth protocol or passphrase": netsnmpWrongDigest,
		"unknown user":                      netsnmpUnknownUser,
		"a level the user does not have":    netsnmpUnsupportedLevel,
		"a request it cannot decrypt":       netsnmpDecryption,
	} {
		t.Run(name, func(t *testing.T) {
			report := wire(t, hexDump)
			device := newV3Device(t, func(int, []byte, []byte, []byte) []byte { return report })

			_, err := v3Client(t, device, 0, SecurityLevelAuthPriv).Walk(sysObjectIDRoot)

			require.Error(t, err)
			assert.True(t, CredentialRefused(err), "%v", err)
			assert.True(t, CredentialRefused(fmt.Errorf("getting sysObjectID from 127.0.0.1: %w", err)), "as the collector wraps it")
			assert.False(t, TimedOut(err))
		})
	}
}

// A device that answers engine discovery and then not the request may have
// dropped a request it could not decrypt, and may only be slow. Nothing
// refused the credential, so it is the timeout it reads as.
func TestCredentialRefused_IsNotADeviceThatWentSilentAfterDiscovery(t *testing.T) {
	device := newV3Device(t, func(int, []byte, []byte, []byte) []byte { return nil })

	_, err := v3Client(t, device, 0, SecurityLevelAuthPriv).Walk(sysObjectIDRoot)

	var silent *NoAnswerAfterDiscoveryError
	require.ErrorAs(t, err, &silent)
	assert.False(t, CredentialRefused(err))
	assert.True(t, TimedOut(err))
}

// Neither names an error of another kind, or none.
func TestTimedOutAndCredentialRefused_AreNeitherForAnotherError(t *testing.T) {
	for _, err := range []error{
		nil,
		errors.New("read udp 127.0.0.1:40000->127.0.0.1:161: read: connection refused"),
		context.Canceled,
		net.ErrClosed,
	} {
		assert.False(t, TimedOut(err), "%v", err)
		assert.False(t, CredentialRefused(err), "%v", err)
	}
}
