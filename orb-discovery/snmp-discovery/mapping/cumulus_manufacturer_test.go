package mapping

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
)

// entPhysicalMfgName is walked only on Cumulus Linux: no other target pays
// for the column, and the generic walk set never carries it.
func TestCumulusMfgName_WalkedOnlyUnderItsVendorGate(t *testing.T) {
	cfg := newTestMappingConfig(t, slog.Default())
	const mfgName = ".1.3.6.1.2.1.47.1.1.1.1.12"

	_, ok := cfg.VendorObjectIDs("cumulus")[mfgName]
	assert.True(t, ok, "entPhysicalMfgName in the cumulus walk set")
	_, ok = cfg.GenericObjectIDs()[mfgName]
	assert.False(t, ok, "entPhysicalMfgName must not be in the generic walk set")
	_, ok = cfg.VendorObjectIDs("juniper")[mfgName]
	assert.False(t, ok, "entPhysicalMfgName must not be walked on Juniper")
}
