package fleet

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// LoadCABundle reads the PEM CA bundle at path into a pool that Fleet's
// certificates are verified against in place of the system roots. An empty
// path is no bundle: it returns a nil pool, which is the system roots.
func LoadCABundle(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("fleet: read ca_bundle %q: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("fleet: ca_bundle %q contains no parseable certificates", path)
	}
	return pool, nil
}

// RequireTLSTokenURL returns an error for a token URL that is not https, or
// that names no host. It is for a source with a ca_bundle: the bundle says
// the token endpoint is to be verified, and a plain one would get the client
// secret unverified. Its errors leave the URL out, which can carry
// credentials, and so they leave out url.Parse's error, which quotes it.
func RequireTLSTokenURL(tokenURL string) error {
	parsed, err := url.Parse(tokenURL)
	if err != nil {
		return errors.New("fleet: token_url is not a valid URL")
	}
	if parsed.Scheme != "https" {
		return fmt.Errorf("fleet: ca_bundle is set, so token_url must be https, not %q", parsed.Scheme)
	}
	if parsed.Hostname() == "" {
		return errors.New("fleet: ca_bundle is set, so token_url must name a host")
	}
	return nil
}

// RequireTLSBrokerURL is requireTLSBrokerURL for a broker URL not yet parsed,
// for a caller to check one before it gives up a working connection for it.
func RequireTLSBrokerURL(brokerURL string) error {
	parsed, err := url.Parse(brokerURL)
	if err != nil {
		return errors.New("fleet: the MQTT broker URL is not a valid URL")
	}
	return requireTLSBrokerURL(parsed)
}

// requireTLSBrokerURL is RequireTLSTokenURL for the MQTT broker, whose URL
// Fleet names in the token: with a bundle the access token goes only to a
// broker the bundle can vouch for, which takes a host to name. The schemes
// are the ones autopaho dials with TLS.
func requireTLSBrokerURL(brokerURL *url.URL) error {
	switch strings.ToLower(brokerURL.Scheme) {
	case "mqtts", "ssl", "tls", "mqtt+ssl", "tcps", "wss":
	default:
		return fmt.Errorf("fleet: ca_bundle is set, so the MQTT broker URL must use TLS, not %q", brokerURL.Scheme)
	}
	if brokerURL.Hostname() == "" {
		return errors.New("fleet: ca_bundle is set, so the MQTT broker URL must name a host")
	}
	return nil
}

// brokerTLSConfig is the TLS config for the MQTT broker at serverURL. It
// names the broker itself: autopaho's dial through all_proxy leaves the name
// empty, which sends no SNI and, with verification on, fails for want of a
// name to verify. A broker behind an SNI router is reached by that name.
func brokerTLSConfig(serverURL *url.URL, details ConnectionDetails) *tls.Config {
	return &tls.Config{
		ServerName:         serverURL.Hostname(),
		InsecureSkipVerify: details.SkipTLS, //nolint:gosec // opt-in via skip_tls
		RootCAs:            details.RootCAs,
	}
}

// redirectRefusedError is the token client refusing, under a ca_bundle, a
// redirect to an endpoint without TLS. It names the scheme and not the
// destination, which can carry credentials.
type redirectRefusedError struct{ scheme string }

func (e *redirectRefusedError) Error() string {
	return fmt.Sprintf("fleet: ca_bundle is set, so the token endpoint cannot redirect to %q", e.scheme)
}
