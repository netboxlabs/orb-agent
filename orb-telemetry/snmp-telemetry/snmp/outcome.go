package snmp

import (
	"context"
	"errors"
	"strings"

	"github.com/gosnmp/gosnmp"
)

// requestTimeout is how gosnmp's error for a request that got no reply reads
// once the retries are spent: "request timeout (after 2 retries)". The error
// it wraps, gosnmp.ErrMaxRetriesExceeded, also ends a request whose retries
// failed for other reasons, so the text is what tells a timeout apart.
// TestTimedOut_IsARequestNoReplyCameTo reads it from a real client, so a
// gosnmp release that rewords it fails there.
const requestTimeout = "request timeout"

// TimedOut reports whether err, the error of a walk or of a collection, is of
// a request no reply came to in time: gosnmp's own error once the retries are
// spent, or the collection's deadline, which ends the attempt in flight and
// is the error gosnmp returns then.
func TimedOut(err error) bool {
	return err != nil && (errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), requestTimeout))
}

// CredentialRefused reports whether err, the error of a walk, is of an SNMPv3
// credential the device reported it does not accept: its user, its digest,
// its security level, or a request it cannot decrypt (see replyRecorder).
//
// A NoAnswerAfterDiscoveryError is not one. It hints at a wrong privacy
// passphrase, and a slow device or a lost reply reads the same, so it stays
// the timeout it wraps.
func CredentialRefused(err error) bool {
	return errors.Is(err, gosnmp.ErrUnknownUsername) ||
		errors.Is(err, gosnmp.ErrWrongDigest) ||
		errors.Is(err, gosnmp.ErrDecryption) ||
		errors.Is(err, gosnmp.ErrUnknownSecurityLevel)
}
