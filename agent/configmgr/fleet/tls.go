package fleet

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// TLSPolicy is how the Fleet source trusts Fleet: the token endpoint and the
// MQTT broker are verified the same way, so both take this one value. The
// zero value verifies against the system roots and asks nothing of the URLs.
//
// A policy with a ca_bundle is strict: the bundle says both connections are
// to be verified, which a plain one cannot be, so its checks refuse URLs
// without TLS. skip_tls verifies nothing, and a policy with it is never
// strict, bundle or not.
type TLSPolicy struct {
	skipVerify bool
	rootCAs    *x509.CertPool
}

// NewTLSPolicy makes the policy for a Fleet source's skip_tls and ca_bundle
// (a path to a PEM file; none when empty). A bundle that cannot be read or
// holds no certificate is an error, with skip_tls too: it is a fault in the
// config either way.
func NewTLSPolicy(skipTLS bool, caBundle string, logger *slog.Logger) (TLSPolicy, error) {
	rootCAs, err := loadCABundle(caBundle)
	if err != nil {
		return TLSPolicy{}, err
	}
	if skipTLS {
		logger.Warn("fleet: TLS certificate verification disabled via skip_tls, for the token endpoint and the MQTT broker")
		if rootCAs != nil {
			logger.Warn("fleet: ca_bundle is ignored while skip_tls is set; unset skip_tls to verify against the bundle")
			rootCAs = nil
		}
	}
	return TLSPolicy{skipVerify: skipTLS, rootCAs: rootCAs}, nil
}

// loadCABundle reads the PEM CA bundle at path into a pool that Fleet's
// certificates are verified against in place of the system roots. An empty
// path is no bundle: it returns a nil pool, which is the system roots.
func loadCABundle(path string) (*x509.CertPool, error) {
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

// strict is whether the policy refuses connections without TLS.
func (p TLSPolicy) strict() bool {
	return p.rootCAs != nil
}

// ClientConfig is the TLS config for a connection to Fleet.
func (p TLSPolicy) ClientConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: p.skipVerify, //nolint:gosec // opt-in via skip_tls
		RootCAs:            p.rootCAs,
	}
}

// brokerConfig is ClientConfig for the MQTT broker at serverURL. It names the
// broker itself: autopaho's dial through all_proxy leaves the name empty,
// which sends no SNI and, with verification on, fails for want of a name to
// verify. A broker behind an SNI router is reached by that name.
func (p TLSPolicy) brokerConfig(serverURL *url.URL) *tls.Config {
	cfg := p.ClientConfig()
	cfg.ServerName = serverURL.Hostname()
	return cfg
}

// CheckTokenURL returns an error for a token URL a strict policy refuses: one
// that is not https, or names no host. A plain one would get the client
// secret unverified. Its errors leave the URL out, which can carry
// credentials, and so they leave out url.Parse's error, which quotes it.
func (p TLSPolicy) CheckTokenURL(tokenURL string) error {
	if !p.strict() {
		return nil
	}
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

// CheckBrokerURL is CheckTokenURL for the MQTT broker, whose URL Fleet names
// in the token: under a strict policy the access token goes only to a broker
// the bundle can vouch for, which takes TLS and a host to name. The schemes
// are the ones autopaho dials with TLS.
func (p TLSPolicy) CheckBrokerURL(brokerURL string) error {
	if !p.strict() {
		return nil
	}
	parsed, err := url.Parse(brokerURL)
	if err != nil {
		return errors.New("fleet: the MQTT broker URL is not a valid URL")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "mqtts", "ssl", "tls", "mqtt+ssl", "tcps", "wss":
	default:
		return fmt.Errorf("fleet: ca_bundle is set, so the MQTT broker URL must use TLS, not %q", parsed.Scheme)
	}
	if parsed.Hostname() == "" {
		return errors.New("fleet: ca_bundle is set, so the MQTT broker URL must name a host")
	}
	return nil
}

// CheckRedirect is the token client's redirect rule: at most ten, as the
// default client allows, and under a strict policy none that leaves the token
// endpoint's own https origin. A 307 or 308 carries the request body, the
// client secret in it, to wherever it points, and the bundle vouching for
// another origin does not make that the endpoint the config names.
func (p TLSPolicy) CheckRedirect(req *http.Request, via []*http.Request) error {
	if p.strict() && (len(via) == 0 || req.URL.Scheme != "https" || !sameOrigin(req.URL, via[0].URL)) {
		return errRedirectRefused
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// errRedirectRefused is a strict policy refusing a redirect of the token
// request. It names no part of either URL, which can carry credentials: Go
// takes the start of a destination with no scheme for one.
var errRedirectRefused = errors.New("fleet: ca_bundle is set, so the token endpoint cannot redirect to another origin or to one without TLS")

// sameOrigin is whether two https URLs name the same host and port. Hosts are
// compared byte for byte but for ASCII case: Unicode case folding calls some
// names equal that the transport, after IDNA, dials as different hosts.
func sameOrigin(a, b *url.URL) bool {
	asciiLower := func(host string) string {
		return strings.Map(func(r rune) rune {
			if r >= 'A' && r <= 'Z' {
				return r + ('a' - 'A')
			}
			return r
		}, host)
	}
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		return "443"
	}
	return a.Hostname() != "" && asciiLower(a.Hostname()) == asciiLower(b.Hostname()) && port(a) == port(b)
}
