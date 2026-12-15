package fleet

import (
	"crypto/x509"
	"fmt"
	"os"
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
