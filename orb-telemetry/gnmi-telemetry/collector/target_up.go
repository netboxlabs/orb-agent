package collector

import (
	"context"
	"errors"
	"net"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netboxlabs/orb-agent/orb-telemetry/gnmi-telemetry/gnmi"
)

// targetUpReasonAttr says why a target's last attempt failed, on a target_up
// point that is 0. It is one of the reasons below and never the error's text:
// a label value is a series, and an error's text is unbounded. A 0 before the
// target's first attempt has ended carries none: nothing has failed yet.
const targetUpReasonAttr = "reason"

// Why an attempt failed, as targetUpReasonAttr carries it. Every target is
// served by a profile, _base when no other matches, so unlike SNMP there is
// no reason for a device no profile matches.
const (
	// reasonUnreachable is a target the collector could not reach or that did
	// not answer in time: the connection refused, no route to it, a name that
	// does not resolve, a TLS handshake that failed, a stream whose initial
	// dump stalled or that served nothing in time, a stream the device ended,
	// or an answer that did not come within the attempt's deadline.
	reasonUnreachable = "unreachable"
	// reasonAuthFailed is a target that refused the credential: gRPC's
	// Unauthenticated or PermissionDenied.
	reasonAuthFailed = "auth_failed"
	// reasonError is every other failure: a target that answered and
	// refused what was asked of it, for example.
	reasonError = "error"
)

// failureReason is the targetUpReasonAttr value for an attempt that failed
// with err, under ctx. What the device answered comes first: a gRPC status
// says whether it refused the credential or could not be reached. An error
// with no status is the stream's, the dial's or the deadline's: a stream that
// stalled, served nothing in time or was ended by the target (the gnmi
// package's ErrStreamStalled, ErrStreamSilent, ErrStreamEnded), a network
// error, and an attempt whose deadline ended it are unreachable.
func failureReason(ctx context.Context, err error) string {
	if st, ok := status.FromError(err); ok && st.Code() != codes.Unknown {
		switch st.Code() {
		case codes.Unauthenticated, codes.PermissionDenied:
			return reasonAuthFailed
		case codes.Unavailable, codes.DeadlineExceeded:
			return reasonUnreachable
		default:
			return reasonError
		}
	}
	var netErr net.Error
	switch {
	case errors.Is(err, gnmi.ErrStreamStalled), errors.Is(err, gnmi.ErrStreamSilent), errors.Is(err, gnmi.ErrStreamEnded),
		errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded), errors.As(err, &netErr):
		return reasonUnreachable
	default:
		return reasonError
	}
}
