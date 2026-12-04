package secretsmgr

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"

	delinea "github.com/DelineaXPM/delinea-common/api"
	"github.com/DelineaXPM/tss-sdk-go/v3/server"
	vault "github.com/hashicorp/vault/api"
)

// A read of a secret either gets an answer about the secret, or about the
// agent's access to it, or gets none. With an answer the policies that use
// the secret stop, since the secret may be gone or no longer the agent's.
// Without one, the read tells the agent nothing new: the policies keep
// running with the value the agent already holds, until a read gets an
// answer. Every store follows the same rule.
//
// No answer is a request that could not be sent or completed (connection,
// DNS, TLS, a timeout, an answer cut short), or a status that reports the
// provider's own fault: 5xx, 408 and 429. An answer is every other status,
// and a success that does not carry the secret.

// statusError is a provider's answer with a status other than success, for
// the stores whose client gives no typed error of its own. Its message is the
// store's own.
type statusError struct {
	status int
	msg    string
}

func (e *statusError) Error() string { return e.msg }

// noAnswerError marks a failed read as one that got no answer about the
// secret where its status alone would say it did, such as CyberArk's 400 for
// a Vault the Credential Provider cannot reach.
type noAnswerError struct{ error }

func (e noAnswerError) Unwrap() error { return e.error }

// gotNoAnswer reports whether err, a failed read of a secret, got no answer
// about the secret or the agent's access to it.
func gotNoAnswer(err error) bool {
	if err == nil {
		return false
	}
	var marked noAnswerError
	if errors.As(err, &marked) {
		return true
	}
	if status, ok := answerStatus(err); ok {
		return status >= 500 || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests
	}
	var urlErr *url.Error
	var netErr net.Error
	switch {
	case errors.As(err, &urlErr), errors.As(err, &netErr):
		return true
	case errors.Is(err, delinea.ErrTransport), errors.Is(err, delinea.ErrTimeout):
		// Delinea's client reports a request it could not complete with these,
		// not always with the transport's own error.
		return true
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return true
	}
	return false
}

// answerStatus returns the status of the provider's answer err carries, when
// it carries one.
func answerStatus(err error) (int, bool) {
	var own *statusError
	var vaultErr *vault.ResponseError
	var delineaErr *server.HTTPError
	var dsvErr *dsvHTTPError
	switch {
	case errors.As(err, &own):
		return own.status, true
	case errors.As(err, &vaultErr):
		return vaultErr.StatusCode, true
	case errors.As(err, &delineaErr):
		return delineaErr.StatusCode, true
	case errors.As(err, &dsvErr):
		return dsvErr.StatusCode, true
	}
	return 0, false
}
