package data

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"
)

func TestNewManufacturerLookup(t *testing.T) {
	tests := []struct {
		name    string
		wantErr bool
	}{
		{
			name:    "successful creation",
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lookup, err := NewManufacturerLookup()
			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, lookup)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, lookup)
				assert.NotNil(t, lookup.data)
			}
		})
	}
}

func TestManufacturerLookup_GetManufacturer(t *testing.T) {
	// Create a manufacturer lookup instance
	lookup, err := NewManufacturerLookup()
	require.NoError(t, err)
	require.NotNil(t, lookup)

	tests := []struct {
		name    string
		id      string
		want    string
		wantErr bool
	}{
		{
			name:    "existing manufacturer - Reserved",
			id:      "0",
			want:    "Reserved",
			wantErr: false,
		},
		{
			name:    "existing manufacturer - IBM",
			id:      "2",
			want:    "IBM httpsw3ibmcomstandards",
			wantErr: false,
		},
		{
			name:    "existing manufacturer - Cisco Systems",
			id:      "9",
			want:    "ciscoSystems",
			wantErr: false,
		},
		{
			name:    "existing manufacturer - Hewlett Packard",
			id:      "11",
			want:    "HewlettPackard",
			wantErr: false,
		},
		{
			name:    "existing manufacturer - Apple Computer Inc",
			id:      "63",
			want:    "Apple Computer Inc",
			wantErr: false,
		},
		{
			name:    "non-existing manufacturer - negative ID",
			id:      "-1",
			want:    "",
			wantErr: true,
		},
		{
			name:    "non-existing manufacturer - large ID",
			id:      "999999",
			want:    "",
			wantErr: true,
		},
		{
			name:    "non-existing manufacturer - zero ID that doesn't exist",
			id:      "100000",
			want:    "",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := lookup.GetManufacturer(tt.id)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Equal(t, "", got)
				assert.Contains(t, err.Error(), "manufacturer not found")
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

func TestManufacturerLookup_GetManufacturer_DataIntegrity(t *testing.T) {
	// Test that the embedded data is properly loaded and accessible
	lookup, err := NewManufacturerLookup()
	require.NoError(t, err)
	require.NotNil(t, lookup)

	// Check that we have a reasonable number of manufacturers
	dataSize := len(*lookup.data)
	assert.Greater(t, dataSize, 1000, "Expected at least 1000 manufacturers in the data")

	// Test some well-known manufacturers that should exist
	wellKnownManufacturers := map[string]string{
		"9":   "ciscoSystems",
		"43":  "3Com",
		"161": "Motorola",
		"11":  "HewlettPackard",
	}

	for id, expectedName := range wellKnownManufacturers {
		t.Run("well-known manufacturer "+expectedName, func(t *testing.T) {
			manufacturer, err := lookup.GetManufacturer(id)
			assert.NoError(t, err)
			assert.Equal(t, expectedName, manufacturer)
		})
	}
}

func TestManufacturerLookup_EdgeCases(t *testing.T) {
	lookup, err := NewManufacturerLookup()
	require.NoError(t, err)

	// Test boundary conditions
	tests := []struct {
		name string
		id   string
	}{
		{"zero ID", "0"},
		{"max int32", "2147483647"},
		{"min int32", "-2147483648"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// We don't assert specific results here since we don't know
			// what IDs exist, but we ensure the function doesn't panic
			_, err := lookup.GetManufacturer(tt.id)
			// Error is acceptable for non-existent IDs
			if err != nil {
				assert.Contains(t, err.Error(), "manufacturer not found")
			}
		})
	}
}

func TestDeviceLookup_GetDevice(t *testing.T) {
	// Create a test DeviceLookup with sample data
	deviceLookup := &DeviceLookup{
		devicesByVendor: map[string]deviceRef{
			"1.3.6.1.4.1.9.1.1234": {kind: devRefStatic, literal: "Test Device A"},
			"1.3.6.1.4.1.9.1.4321": {kind: devRefStatic, literal: "Test Device B"},
		},
	}

	tests := []struct {
		name      string
		deviceOID string
		want      string
		wantErr   bool
		errMsg    string
	}{
		{
			name:      "successful lookup - existing vendor and device",
			deviceOID: "1.3.6.1.4.1.9.1.1234",
			want:      "Test Device A",
			wantErr:   false,
		},
		{
			name:      "successful lookup - another device",
			deviceOID: "1.3.6.1.4.1.9.1.4321",
			want:      "Test Device B",
			wantErr:   false,
		},
		{
			name:      "unsuccessful lookup - non-existing device OID",
			deviceOID: "1.3.6.1.4.1.9.1.987",
			want:      "",
			wantErr:   true,
			errMsg:    "device ID 1.3.6.1.4.1.9.1.987 not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := deviceLookup.GetDevice(tt.deviceOID)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Equal(t, "", got)
				assert.Contains(t, err.Error(), tt.errMsg)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

func TestLoadDeviceLookupExtensions(t *testing.T) {
	// Create a temporary directory for test files
	tempDir, err := os.MkdirTemp("", "device_lookup_test")
	require.NoError(t, err)
	defer func() {
		if err := os.RemoveAll(tempDir); err != nil {
			t.Logf("Failed to remove temp dir: %v", err)
		}
	}()

	tests := []struct {
		name     string
		files    map[string]string
		wantErr  bool
		expected map[string]string
	}{
		{
			name: "single valid YAML file",
			files: map[string]string{
				"devices.yaml": `devices:
  "1.3.6.1.4.1.9.1.1234": "Test Device A"
  "1.3.6.1.4.1.9.1.4321": "Test Device B"`,
			},
			wantErr: false,
			expected: map[string]string{
				"1.3.6.1.4.1.9.1.1234": "Test Device A",
				"1.3.6.1.4.1.9.1.4321": "Test Device B",
			},
		},
		{
			name: "multiple YAML files with merge",
			files: map[string]string{
				"devices1.yaml": `devices:
  "1.3.6.1.4.1.9.1.1234": "Device A"`,
				"devices2.yml": `devices:
  "1.3.6.1.4.1.9.1.4321": "Device B"`,
			},
			wantErr: false,
			expected: map[string]string{
				"1.3.6.1.4.1.9.1.1234": "Device A",
				"1.3.6.1.4.1.9.1.4321": "Device B",
			},
		},
		{
			name:     "empty directory",
			files:    map[string]string{},
			wantErr:  false,
			expected: map[string]string{},
		},
		{
			name:    "empty directory still loads built-in extensions",
			files:   map[string]string{},
			wantErr: false,
			expected: map[string]string{
				".1.3.6.1.4.1.9.1.1215": "ciscoMwr2941DCA",
			},
		},
		{
			name: "non-YAML files ignored",
			files: map[string]string{
				"devices.yaml": `devices:
  "1.3.6.1.4.1.9.1.1234": "Test Device"`,
				"readme.txt":  "This should be ignored",
				"config.json": `{"ignored": true}`,
			},
			wantErr: false,
			expected: map[string]string{
				"1.3.6.1.4.1.9.1.1234": "Test Device",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create test directory
			testDir := filepath.Join(tempDir, tt.name)
			err := os.MkdirAll(testDir, 0o755)
			require.NoError(t, err)

			// Create test files
			for filename, content := range tt.files {
				filePath := filepath.Join(testDir, filename)
				err := os.WriteFile(filePath, []byte(content), 0o644)
				require.NoError(t, err)
			}

			// Test LoadDeviceLookupExtensions
			deviceLookup, err := LoadDeviceLookupExtensions(testDir)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, deviceLookup)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, deviceLookup)
				if wantModel, ok := tt.expected["1.3.6.1.4.1.9.1.1234"]; ok {
					got, getErr := deviceLookup.GetDevice("1.3.6.1.4.1.9.1.1234")
					assert.NoError(t, getErr)
					assert.Equal(t, wantModel, got)
				}
			}
		})
	}
}

func TestLoadDeviceLookupExtensions_ErrorCases(t *testing.T) {
	tests := []struct {
		name    string
		dir     string
		wantErr bool
	}{
		{
			name:    "non-existent directory",
			dir:     "/path/that/does/not/exist",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			deviceLookup, err := LoadDeviceLookupExtensions(tt.dir)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, deviceLookup)
			}
		})
	}
}

func TestLoadDeviceLookupExtensions_InvalidYAML(t *testing.T) {
	// Create a temporary directory for test files
	tempDir, err := os.MkdirTemp("", "device_lookup_invalid_test")
	require.NoError(t, err)
	defer func() {
		if err := os.RemoveAll(tempDir); err != nil {
			t.Logf("Failed to remove temp dir: %v", err)
		}
	}()

	// Create a valid YAML file and an invalid one
	validYAML := `devices:
  "1.3.6.1.4.1.9.1.1234": "Valid Device"`

	invalidYAML := `devices:
  "1.3.6.1.4.1.9.1.1234": "Invalid YAML
      missing quotes and proper structure`

	err = os.WriteFile(filepath.Join(tempDir, "valid.yaml"), []byte(validYAML), 0o644)
	require.NoError(t, err)

	err = os.WriteFile(filepath.Join(tempDir, "invalid.yaml"), []byte(invalidYAML), 0o644)
	require.NoError(t, err)

	// LoadDeviceLookupExtensions should succeed but log warnings for invalid files
	deviceLookup, err := LoadDeviceLookupExtensions(tempDir)
	assert.NoError(t, err)
	assert.NotNil(t, deviceLookup)

	// Should only contain data from valid file
	got, getErr := deviceLookup.GetDevice("1.3.6.1.4.1.9.1.1234")
	assert.NoError(t, getErr)
	assert.Equal(t, "Valid Device", got)
}

func TestIsLookupExtensionFile(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		isDir    bool
		want     bool
	}{
		{
			name:     "YAML file",
			filename: "devices.yaml",
			isDir:    false,
			want:     true,
		},
		{
			name:     "YML file",
			filename: "config.yml",
			isDir:    false,
			want:     true,
		},
		{
			name:     "YAML file uppercase",
			filename: "DATA.YAML",
			isDir:    false,
			want:     true,
		},
		{
			name:     "YML file uppercase",
			filename: "CONFIG.YML",
			isDir:    false,
			want:     true,
		},
		{
			name:     "text file",
			filename: "readme.txt",
			isDir:    false,
			want:     false,
		},
		{
			name:     "JSON file",
			filename: "config.json",
			isDir:    false,
			want:     false,
		},
		{
			name:     "directory",
			filename: "devices.yaml",
			isDir:    true,
			want:     false,
		},
		{
			name:     "file without extension",
			filename: "devices",
			isDir:    false,
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a mock DirEntry
			mockDirEntry := &mockDirEntry{
				name:  tt.filename,
				isDir: tt.isDir,
			}

			got := isLookupExtensionFile(mockDirEntry)
			assert.Equal(t, tt.want, got)
		})
	}
}

// mockDirEntry implements os.DirEntry for testing
type mockDirEntry struct {
	name  string
	isDir bool
}

func (m *mockDirEntry) Name() string {
	return m.name
}

func (m *mockDirEntry) IsDir() bool {
	return m.isDir
}

func (m *mockDirEntry) Type() os.FileMode {
	if m.isDir {
		return os.ModeDir
	}
	return 0
}

func (m *mockDirEntry) Info() (os.FileInfo, error) {
	return nil, nil
}

func TestEmbeddedLookupExtensions_DataIntegrity(t *testing.T) {
	deviceLookup, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)
	require.NotNil(t, deviceLookup)

	count := len(deviceLookup.devicesByVendor)
	assert.Greater(t, count, 500, "Expected at least 500 device entries across all embedded lookup files")
}

func TestEmbeddedLookupExtensions_CiscoCatalyst1200And1300(t *testing.T) {
	// The Catalyst 1200/1300 smart-switch family (CISCO-PRODUCTS-MIB
	// ciscoProducts 3210-3253) shipped after this table was last refreshed, so
	// these sysObjectIDs resolved to "device ID not found" and the model fell
	// back to the raw OID string. Each is now named as its NDX device type.
	deviceLookup, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)

	for oid, want := range map[string]string{
		".1.3.6.1.4.1.9.1.3213": "Catalyst C1200-8FP-2G",  // ciscoC12008FP2G
		".1.3.6.1.4.1.9.1.3216": "Catalyst C1200-24T-4G",  // ciscoC120024T4G
		".1.3.6.1.4.1.9.1.3225": "Catalyst C1200-48P-4X",  // ciscoC120048P4X
		".1.3.6.1.4.1.9.1.3226": "Catalyst 1300-8T-E-2G",  // ciscoC13008TE2G
		".1.3.6.1.4.1.9.1.3247": "Catalyst 1300-48MGP-4X", // ciscoC130048MGP4X
		// Entries past the Catalyst 1200/1300 block, from the same refresh.
		".1.3.6.1.4.1.9.1.3293": "Catalyst C9350-48U", // ciscoC935048U
		".1.3.6.1.4.1.9.1.3542": "C8475-G2",           // ciscoC8475G2, highest suffix in the MIB
		// ciscoProducts 229 carries a live ciscoMGX8830 plus a commented-out
		// ciscoMGX8820 alias. A generator that ignores ASN.1 comments picks up
		// the dead name, so pin the live one.
		".1.3.6.1.4.1.9.1.229": "ciscoMGX8830",
	} {
		model, err := deviceLookup.GetDeviceModel(oid, map[string]string{})
		assert.NoError(t, err, "OID %s should resolve", oid)
		assert.Equal(t, want, model, "OID %s", oid)
	}
}

func TestEmbeddedLookupExtensions_ExtremeBaseMIB(t *testing.T) {
	// Product OIDs from EXTREME-BASE-MIB (extremeProduct, .1916.2). A product
	// NDX catalogs is named as its NDX device type; the others keep their MIB
	// object names.
	deviceLookup, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)

	for oid, want := range map[string]string{
		".1.3.6.1.4.1.1916.2.1":   "summit1",               // lowest suffix in the MIB
		".1.3.6.1.4.1.1916.2.227": "X440-G2-12p-10GE4",     // summitX440G2-12p-10G4
		".1.3.6.1.4.1.1916.2.325": "VSP-7400-48Y-8C",       // vsp7400-48Y-8C
		".1.3.6.1.4.1.1916.2.352": "5520-48W",              // 5520-48W, EXOS
		".1.3.6.1.4.1.1916.2.361": "FabricEngine-5520-48W", // 5520-48W, VOSS
		".1.3.6.1.4.1.1916.2.433": "5520-48W",              // 5520-48W, Switch Engine
		".1.3.6.1.4.1.1916.2.440": "FabricEngine-5520-48W", // 5520-48W, Fabric Engine
		// Highest suffix; only in the 2025-04-02 revision. NDX has only the
		// Fabric Engine type of this switch, so the Switch Engine OID keeps
		// its MIB name.
		".1.3.6.1.4.1.1916.2.549": "extreme5420M24W24S4YESwitchEngine",
		// Products registered under a series node.
		".1.3.6.1.4.1.1916.2.131.15":  "summitWM3700",
		".1.3.6.1.4.1.1916.2.504.1.1": "8730-32D", // extreme873032D
		// Entries that predate the MIB import. NDX catalogs the last two.
		".1.3.6.1.4.1.1916.2":     "extremeSwitch",
		".1.3.6.1.4.1.1916.2.89":  "X250e-24p",
		".1.3.6.1.4.1.1916.2.343": "X435-24P-4S",
	} {
		model, err := deviceLookup.GetDeviceModel(oid, map[string]string{})
		assert.NoError(t, err, "OID %s should resolve", oid)
		assert.Equal(t, want, model, "OID %s", oid)
	}

	// Series nodes are not products, and the MIB reassigned .504 to one.
	for _, oid := range []string{
		".1.3.6.1.4.1.1916.2.131",
		".1.3.6.1.4.1.1916.2.504",
		".1.3.6.1.4.1.1916.2.504.1",
		".1.3.6.1.4.1.1916.2.504.2",
	} {
		_, err := deviceLookup.GetDeviceModel(oid, map[string]string{})
		assert.Error(t, err, "series node %s should not name a model", oid)
	}
}

func TestEmbeddedLookupExtensions_NDXModels(t *testing.T) {
	// sysObjectIDs the tables gained or had corrected, one per source of
	// evidence. Most take their NDX device type; MIB fixes keep the MIB name.
	deviceLookup, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)

	for oid, want := range map[string]string{
		".1.3.6.1.4.1.11.2.3.7.11.140":         "Aruba 2530-24G",         // HP-ICF-OID hpSwitchJ9776A, added
		".1.3.6.1.4.1.11.2.3.7.11.129":         "Aruba 2620-24",          // was arubaSwitch129, hpSwitchJ9623A
		".1.3.6.1.4.1.6486.801.1.1.2.1.11.1.1": "OS6860-24",              // AOS 7 deviceOmniSwitch6860-24, added
		".1.3.6.1.4.1.2636.1.1.1.2.34":         "SRX3600",                // was juniSRX5400, jnxProductNameSRX3600
		".1.3.6.1.4.1.2636.1.1.1.2.105":        "SRX5400",                // jnxProductNameSRX5400, added
		".1.3.6.1.4.1.12356.101.1.644":         "FortiGate 60F",          // was fw60EI, fgt60F
		".1.3.6.1.4.1.12356.103.1.4007":        "FortiManager 400G",      // fmg400G, added
		".1.3.6.1.4.1.3097.1.5.57":             "Firebox M4600",          // WATCHGUARD-PRODUCTS-MIB M4600, added
		".1.3.6.1.4.1.6321.1.2.4.1.6":          "E9-2",                   // CALIX-PRODUCT-MIB axosDevices e9-2, added
		".1.3.6.1.4.1.1182.1.79":               "WLX322",                 // Yamaha, from NDX, added
		".1.3.6.1.4.1.9.1.1411":                "ASA5512-X",              // was ciscoASA5512sc, NDX binds the OID
		".1.3.6.1.4.1.47196.4.1.1.1.70":        "arubaWiredSwitchJL636A", // was arubaCX6300; the MIB gives .70 to the JL636A 8325-32C
		".1.3.6.1.4.1.3375.2.1.3.4.111":        "BIG-IP i7800",           // was f5BIGIP, bigipi7800
		".1.3.6.1.4.1.6141.1.85":               "3930",                   // was cn3930, now under Ciena
		".1.3.6.1.4.1.23867.1.2.52":            "Aruba EC-US",            // was spsECUS, now under HPE
		".1.3.6.1.4.1.789.2.3":                 "netappClusteredFiler",   // was netappFAS2554A
		".1.3.6.1.4.1.9.1.564":                 "catalyst356048PS",       // NDX binds both WS-C3560-48PS-S and -E
		// The model NDX publishes for the OID.
		".1.3.6.1.4.1.11.2.3.7.11.104":   "ProCurve 1810-24G",                  // was ProCurve-1810G-24, now retired
		".1.3.6.1.4.1.9.1.1639":          "ASR-9001",                           // was ASR 9001
		".1.3.6.1.4.1.9.1.2741":          "N540-24Z8Q2C-M",                     // was NCS 540-24Z8Q2C-M
		".1.3.6.1.4.1.12356.101.1.642":   "FortiGate 60E-POE",                  // was FortiGate 60E POE
		".1.3.6.1.4.1.207.1.14.137":      "SwitchBlade x908 Gen2",              // was SwitchBlade x908 GEN2
		".1.3.6.1.4.1.47196.4.1.1.1.150": "Aruba 6405",                         // was Aruba CX 6405
		".1.3.6.1.4.1.4526.100.1.10":     "ProSafe M5300-52G-POE+ (GSM7252PS)", // was ProSafe GSM7252PS
		".1.3.6.1.4.1.4526.100.10.18":    "S3300-52X",                          // was GS752TX, its part number
	} {
		model, err := deviceLookup.GetDeviceModel(oid, map[string]string{})
		assert.NoError(t, err, "OID %s should resolve", oid)
		assert.Equal(t, want, model, "OID %s", oid)
	}
}

func TestEmbeddedLookupExtensions_NoDuplicateOIDs(t *testing.T) {
	oidSources := make(map[string]string) // oid -> first file it was seen in

	files, err := lookupExtensionsData.ReadDir("lookup_extensions")
	require.NoError(t, err)

	for _, file := range files {
		if !isLookupExtensionFile(file) {
			continue
		}

		filePath := path.Join("lookup_extensions", file.Name())
		data, err := lookupExtensionsData.ReadFile(filePath)
		require.NoError(t, err, "file %s should be readable", file.Name())

		var fileData struct {
			Devices map[string]string `yaml:"devices"`
		}
		require.NoError(t, yaml.Unmarshal(data, &fileData), "file %s should parse without error", file.Name())

		for oid := range fileData.Devices {
			if firstFile, exists := oidSources[oid]; exists {
				t.Errorf("duplicate OID %s found in %s (already defined in %s)", oid, file.Name(), firstFile)
			} else {
				oidSources[oid] = file.Name()
			}
		}
	}
}

func TestEmbeddedLookupExtensions_AllOIDsMappedCorrectly(t *testing.T) {
	deviceLookup, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)
	require.NotNil(t, deviceLookup)

	files, err := lookupExtensionsData.ReadDir("lookup_extensions")
	require.NoError(t, err)

	for _, file := range files {
		if !isLookupExtensionFile(file) {
			continue
		}

		filePath := path.Join("lookup_extensions", file.Name())
		data, err := lookupExtensionsData.ReadFile(filePath)
		require.NoError(t, err, "file %s should be readable", file.Name())

		var fileData struct {
			Devices map[string]string `yaml:"devices"`
		}
		require.NoError(t, yaml.Unmarshal(data, &fileData), "file %s should parse without error", file.Name())

		for oid, expectedModel := range fileData.Devices {
			oid, expectedModel := oid, expectedModel // capture loop vars
			// Dynamic entries (YAML value is itself an OID) cannot be
			// resolved by GetDevice alone; skip them here.
			if oidPattern.MatchString(expectedModel) {
				continue
			}
			t.Run(fmt.Sprintf("%s/%s", file.Name(), oid), func(t *testing.T) {
				got, err := deviceLookup.GetDevice(oid)
				assert.NoError(t, err, "OID %s from %s should be found in the lookup", oid, file.Name())
				assert.Equal(t, expectedModel, got, "OID %s should map to model %q", oid, expectedModel)
			})
		}
	}
}

func TestManufacturerResolver_UserOverrideWins(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(`
manufacturers:
  "9": "Cisco Systems"
  "14823": "Aruba"
`), 0o644)
	require.NoError(t, err)

	builtin, err := NewManufacturerLookup()
	require.NoError(t, err)

	resolver, err := NewManufacturerResolver(builtin, dir, nil)
	require.NoError(t, err)

	got, err := resolver.GetManufacturer("9")
	require.NoError(t, err)
	assert.Equal(t, "Cisco Systems", got)

	got, err = resolver.GetManufacturer("14823")
	require.NoError(t, err)
	assert.Equal(t, "Aruba", got)
}

func TestManufacturerResolver_UserOverridden(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(`
manufacturers:
  40310: Operator Cumulus
  9: Cisco Systems
`), 0o644))

	builtin, err := NewManufacturerLookup()
	require.NoError(t, err)
	withUser, err := NewManufacturerResolver(builtin, dir, nil)
	require.NoError(t, err)
	bundledOnly, err := NewManufacturerResolver(builtin, "", nil)
	require.NoError(t, err)

	assert.True(t, withUser.UserOverridden("40310"), "a user file names the PEN")
	assert.True(t, withUser.UserOverridden("9"), "a user entry counts even where a bundled file also names the PEN")
	assert.False(t, withUser.UserOverridden("14823"), "a PEN only a bundled file names is not the user's choice")
	assert.False(t, bundledOnly.UserOverridden("40310"), "without a user directory nothing is the user's choice")
	assert.False(t, bundledOnly.UserOverridden("9"), "a bundled entry is not the user's choice")
}

func TestManufacturerResolver_FallsBackToBuiltin(t *testing.T) {
	dir := t.TempDir()
	builtin, err := NewManufacturerLookup()
	require.NoError(t, err)

	resolver, err := NewManufacturerResolver(builtin, dir, nil)
	require.NoError(t, err)

	// PEN 14 (BBN Technologies) has no canonical override and no user
	// override was written, so the built-in IANA value must flow through.
	got, err := resolver.GetManufacturer("14")
	require.NoError(t, err)
	assert.Equal(t, "BBN Technologies", got)
}

func TestManufacturerResolver_NoUserDirFallsBackToBuiltinCatalog(t *testing.T) {
	// With no user override directory, a PEN that no override covers
	// (PEN 14 is absent from the shipped _manufacturers_ndx.yaml block)
	// must still resolve from the base IANA catalog. This guards against
	// the resolver wrapping the base catalog in a way that hides its
	// entries.
	builtin, err := NewManufacturerLookup()
	require.NoError(t, err)

	resolver, err := NewManufacturerResolver(builtin, "", nil)
	require.NoError(t, err)

	got, err := resolver.GetManufacturer("14")
	require.NoError(t, err)
	assert.Equal(t, "BBN Technologies", got)
}

func TestManufacturerResolver_UnknownPENBubblesError(t *testing.T) {
	builtin, err := NewManufacturerLookup()
	require.NoError(t, err)
	resolver, err := NewManufacturerResolver(builtin, "", nil)
	require.NoError(t, err)

	_, err = resolver.GetManufacturer("999999999")
	require.Error(t, err)
}

func TestManufacturerResolver_MissingUserDirIsSoftError(t *testing.T) {
	builtin, err := NewManufacturerLookup()
	require.NoError(t, err)

	// A directory that does not exist must not fail construction —
	// the resolver should degrade to built-in-only.
	resolver, err := NewManufacturerResolver(builtin, "/this/path/does/not/exist/snmp-discovery-test", nil)
	require.NoError(t, err)
	require.NotNil(t, resolver)

	// Built-in catalog still works.
	got, err := resolver.GetManufacturer("14")
	require.NoError(t, err)
	assert.Equal(t, "BBN Technologies", got)
}

func TestManufacturerResolver_CanonicalNDXOverrides(t *testing.T) {
	// The shipped _manufacturers_ndx.yaml extension rewrites raw IANA PEN
	// names to canonical NetBox DeviceType-Library manufacturer names with no
	// user override directory. Spot-check representative entries, including
	// multi-PEN vendors (Dell via Force10/OS10, Cisco via Meraki) and the
	// secondary PENs that bundled device files use (Aruba CX, Unisphere, etc.).
	builtin, err := NewManufacturerLookup()
	require.NoError(t, err)
	resolver, err := NewManufacturerResolver(builtin, "", nil)
	require.NoError(t, err)

	cases := map[string]string{
		"9":     "Cisco",              // ciscoSystems
		"29671": "Cisco",              // Meraki -> Cisco
		"30065": "Arista",             // Arista Networks Inc
		"2636":  "Juniper",            // Juniper Networks Inc
		"4874":  "Juniper",            // Juniper Unisphere/ERX
		"6027":  "Dell",               // Force10 Networks Inc
		"19746": "Dell",               // Dell EMC OS10
		"11":    "HPE",                // HewlettPackard
		"14823": "HPE",                // Aruba
		"47196": "HPE",                // Aruba CX
		"232":   "HPE",                // Compaq
		"37447": "HPE",                // Nimble Storage
		"23867": "HPE",                // Silver Peak (EdgeConnect)
		"6527":  "Nokia",              // Nokia formerly AlcatelLucent
		"7483":  "Nokia",              // Nokia 1830 PSS (Alcatel-Lucent registry)
		"2352":  "Ericsson",           // Ericsson formerly RedBack Networks
		"6141":  "Ciena",              // World Wide Packets
		"2011":  "Huawei",             // HUAWEI Technology CoLtd
		"25461": "Palo Alto Networks", // PALO ALTO NETWORKS
		"50114": "Palo Alto Networks", // CloudGenix (Prisma SD-WAN)
		"5528":  "APC",                // NetBotz
		"476":   "Vertiv",             // Emerson Computer Power
		"1916":  "Extreme Networks",   // Extreme Networks
		"248":   "Hirschmann",         // Richard Hirschmann GmbH Co
		"10704": "Barracuda",          // Barracuda AG (ex-phion)
		"26866": "Gigamon",            // Gigamon Systems LLC
		"116":   "HITACHI",            // Hitachi Ltd
		"89":    "Radware",            // RND (Radware origin)
		"4329":  "Siemens",            // Siemens AG
		"15004": "RuggedCOM",          // RuggedCom Inc (Siemens-owned, distinct NDX manufacturer)
		"7244":  "QCT",                // Quanta Computer Inc
		"2":     "IBM",                // IBM
		"31746": "Thales",             // Thales DIS (second PEN)
		"3697":  "Quantum",            // Quantum Corporation (second PEN)
		"33049": "NVIDIA",             // Mellanox Technologies
	}
	for pen, want := range cases {
		got, err := resolver.GetManufacturer(pen)
		require.NoErrorf(t, err, "PEN %s", pen)
		assert.Equalf(t, want, got, "PEN %s", pen)
	}
}

// MLNX-OS and Onyx report a MELLANOX-PRODUCTS-MIB product OID. It takes the
// model of the NDX type that records that OID, else of the one NDX type named
// like its MIB object (ignoring case and a leading part-number M); the rest
// keep the MIB object name, so no family is given one ordering variant's name.
func TestBundledMellanoxProductModels(t *testing.T) {
	deviceLookup, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)

	const p = ".1.3.6.1.4.1.33049.1.1.1."
	cases := map[string]string{
		p + "2010": "SN2010", p + "3420": "SN3420",
		// NDX models SN2100 and SN2700 twice, one record per NOS, and records
		// the MLNX-OS sysObjectID on the Onyx one; SN2100 and SN2700 are the
		// Cumulus records.
		p + "2100": "MSN2100-CB2F", p + "2700": "MSN2700-CS2F",
		p + "3700": "SN3700", p + "370013": "SN3700C", p + "4600": "SN4600", p + "460013": "SN4600C",
		p + "4700": "SN4700", p + "7800": "SB7800", p + "6036": "SX6036",
		p + "7700": "SB7700", p + "7780": "SB7780", p + "7880": "SB7880", p + "2410": "SN2410",
		p + "8700": "QM8700", p + "9700": "QM9700",
		// Families NDX holds only as ordering variants, and long-haul systems
		// whose M is part of the product name, keep the MIB name.
		p + "1024": "sx1024", p + "6012": "sx6012", p + "1036": "sx1036", p + "6000": "mtx6000",
		// The 40GbE B variants are not the 100GbE SN2100 and SN2700.
		p + "2101": "sn2100b", p + "2701": "sn2700b",
		".1.3.6.1.4.1.33049.1.1.2.1": "ufmAppliance",
		".1.3.6.1.4.1.33049.1.1.1":   "switchXFamily",
	}
	for oid, want := range cases {
		got, err := deviceLookup.GetDeviceModel(oid, map[string]string{})
		require.NoErrorf(t, err, "OID %s", oid)
		assert.Equalf(t, want, got, "OID %s", oid)
	}

	data, err := lookupExtensionsData.ReadFile("lookup_extensions/mellanox.yaml")
	require.NoError(t, err)
	var file struct {
		Devices map[string]string `yaml:"devices"`
	}
	require.NoError(t, yaml.Unmarshal(data, &file))
	assert.Len(t, file.Devices, 62, "the four family nodes plus the MIB's 58 objects")
}

func TestDeviceLookup_GetDeviceModel_Static(t *testing.T) {
	deviceLookup, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)

	got, err := deviceLookup.GetDeviceModel(".1.3.6.1.4.1.3375.2.1.3.4.113", nil)
	require.NoError(t, err)
	assert.Equal(t, "BIG-IP i10800", got)
}

func TestDeviceLookup_GetDeviceModel_DynamicRef(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(`
devices:
  ".1.3.6.1.4.1.99999.1": .1.3.6.1.2.1.1.1.0
`), 0o644)
	require.NoError(t, err)

	deviceLookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	walked := map[string]string{
		".1.3.6.1.2.1.1.1.0": "RouterOS CCR2004-16G-2S+",
	}
	got, err := deviceLookup.GetDeviceModel(".1.3.6.1.4.1.99999.1", walked)
	require.NoError(t, err)
	assert.Equal(t, "RouterOS CCR2004-16G-2S+", got)
}

func TestDeviceLookup_GetDeviceModel_DynamicRefMissingFallsBack(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(`
devices:
  ".1.3.6.1.4.1.99998.1": .1.3.6.1.2.1.1.1.0
`), 0o644)
	require.NoError(t, err)

	deviceLookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	_, err = deviceLookup.GetDeviceModel(".1.3.6.1.4.1.99998.1", map[string]string{})
	require.Error(t, err)
}

func TestDeviceLookup_GetDeviceModel_DynamicRefEmptyValueFallsBack(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(`
devices:
  ".1.3.6.1.4.1.99997.1": .1.3.6.1.2.1.1.1.0
`), 0o644)
	require.NoError(t, err)

	deviceLookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	walked := map[string]string{".1.3.6.1.2.1.1.1.0": "   \x00  "}
	_, err = deviceLookup.GetDeviceModel(".1.3.6.1.4.1.99997.1", walked)
	require.Error(t, err, "whitespace/null-only source value must not be returned as a model")
}

func TestDeviceLookup_GetDeviceModel_StripsLeadingNullByte(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(`
devices:
  ".1.3.6.1.4.1.99996.1": .1.3.6.1.2.1.1.1.0
`), 0o644)
	require.NoError(t, err)

	deviceLookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	walked := map[string]string{".1.3.6.1.2.1.1.1.0": "\x00\x00RouterOS 7.18"}
	got, err := deviceLookup.GetDeviceModel(".1.3.6.1.4.1.99996.1", walked)
	require.NoError(t, err)
	assert.Equal(t, "RouterOS 7.18", got)
}

func TestDeviceLookup_GetDeviceModel_DynamicRefLeadingDotNormalization(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(`
devices:
  ".1.3.6.1.4.1.99995.1": .1.3.6.1.2.1.1.1.0
  ".1.3.6.1.4.1.99995.2": .1.3.6.1.2.1.1.1.0
`), 0o644)
	require.NoError(t, err)

	deviceLookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	walkedNoDot := map[string]string{"1.3.6.1.2.1.1.1.0": "RouterOS A"}
	got, err := deviceLookup.GetDeviceModel(".1.3.6.1.4.1.99995.1", walkedNoDot)
	require.NoError(t, err, "resolver must find walked entry whose key lacks the leading dot present in YAML")
	assert.Equal(t, "RouterOS A", got)

	walkedWithDot := map[string]string{".1.3.6.1.2.1.1.1.0": "RouterOS B"}
	got, err = deviceLookup.GetDeviceModel(".1.3.6.1.4.1.99995.2", walkedWithDot)
	require.NoError(t, err)
	assert.Equal(t, "RouterOS B", got)
}

func TestDeviceLookup_GetDevice_BackwardCompatibleLiteral(t *testing.T) {
	deviceLookup, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)
	got, err := deviceLookup.GetDevice(".1.3.6.1.4.1.3375.2.1.3.4.113")
	require.NoError(t, err)
	assert.Equal(t, "BIG-IP i10800", got)
}

// Embedded YAML keys carry leading dots (e.g. ".1.3.6.1.4.1...") but
// callers may pass either spelling depending on how their SNMP layer
// formats OIDs. Both Get* methods must normalize.
func TestDeviceLookup_GetDevice_NoLeadingDotMatches(t *testing.T) {
	deviceLookup, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)
	got, err := deviceLookup.GetDevice("1.3.6.1.4.1.3375.2.1.3.4.113")
	require.NoError(t, err, "GetDevice should accept the no-leading-dot spelling for a YAML key written with a leading dot")
	assert.Equal(t, "BIG-IP i10800", got)
}

func TestDeviceLookup_GetDeviceModel_DeviceOIDNoLeadingDotMatches(t *testing.T) {
	dir := t.TempDir()
	err := os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(`
devices:
  ".1.3.6.1.4.1.99994.1": .1.3.6.1.2.1.1.1.0
`), 0o644)
	require.NoError(t, err)

	deviceLookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	walked := map[string]string{".1.3.6.1.2.1.1.1.0": "RouterOS X"}
	// Caller passes deviceOID *without* the leading dot present in YAML.
	got, err := deviceLookup.GetDeviceModel("1.3.6.1.4.1.99994.1", walked)
	require.NoError(t, err, "GetDeviceModel must normalize deviceOID dot spelling against the loaded keys")
	assert.Equal(t, "RouterOS X", got)
}

func TestLoadYAMLFile(t *testing.T) {
	// Create a temporary directory for test files
	tempDir, err := os.MkdirTemp("", "yaml_file_test")
	require.NoError(t, err)
	defer func() {
		if err := os.RemoveAll(tempDir); err != nil {
			t.Logf("Failed to remove temp dir: %v", err)
		}
	}()

	tests := []struct {
		name            string
		content         string
		initialLiterals map[string]string // pre-seeded static entries
		expectedLiteral map[string]string // oid -> expected literal for static entries
		wantErr         bool
	}{
		{
			name: "valid YAML file",
			content: `devices:
    "1.3.6.1.4.1.9.1.1234": "Device A"
    "1.3.6.1.4.1.9.1.4321": "Device B"`,
			initialLiterals: make(map[string]string),
			expectedLiteral: map[string]string{
				"1.3.6.1.4.1.9.1.1234": "Device A",
				"1.3.6.1.4.1.9.1.4321": "Device B",
			},
			wantErr: false,
		},
		{
			name: "merge with existing data",
			content: `devices:
    "1.3.6.1.4.1.9.1.1234": "Device A"
    "1.3.6.1.4.1.9.1.4321": "Device B"`,
			initialLiterals: map[string]string{
				"1.3.6.1.4.1.9.1.1234": "Device A",
			},
			expectedLiteral: map[string]string{
				"1.3.6.1.4.1.9.1.1234": "Device A",
				"1.3.6.1.4.1.9.1.4321": "Device B",
			},
			wantErr: false,
		},
		{
			name: "invalid YAML",
			content: `devices:
  "1234":
    "5678": [unclosed list
      - item1
      - item2`,
			initialLiterals: make(map[string]string),
			expectedLiteral: make(map[string]string),
			wantErr:         true,
		},
		{
			name:            "empty file",
			content:         "",
			initialLiterals: make(map[string]string),
			expectedLiteral: make(map[string]string),
			wantErr:         false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create initial devicesByVendor map using the internal type.
			devicesByVendor := make(map[string]deviceRef)
			for k, v := range tt.initialLiterals {
				devicesByVendor[k] = deviceRef{kind: devRefStatic, literal: v}
			}

			// Test loadYAMLFile
			err = loadYAMLFile([]byte(tt.content), devicesByVendor)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				// Verify each expected static entry.
				for oid, want := range tt.expectedLiteral {
					ref, ok := devicesByVendor[oid]
					if assert.True(t, ok, "OID %s should be present", oid) {
						assert.Equal(t, devRefStatic, ref.kind)
						assert.Equal(t, want, ref.literal)
					}
				}
			}
		})
	}
}

func TestResolveDefault_Literal(t *testing.T) {
	v, ok := ResolveDefault("DC1-Building-A", nil)
	assert.True(t, ok)
	assert.Equal(t, "DC1-Building-A", v)
}

func TestResolveDefault_LiteralTrimsWhitespace(t *testing.T) {
	v, ok := ResolveDefault("  DC1  ", nil)
	assert.True(t, ok)
	assert.Equal(t, "DC1", v)
}

func TestResolveDefault_LiteralEmptyAfterTrim(t *testing.T) {
	_, ok := ResolveDefault("   ", nil)
	assert.False(t, ok)
}

func TestResolveDefault_EmptyRaw(t *testing.T) {
	_, ok := ResolveDefault("", nil)
	assert.False(t, ok)
}

func TestResolveDefault_NonSNMPDottedDecimalIsLiteral(t *testing.T) {
	v, ok := ResolveDefault("3.14.159", map[string]string{".1.3.6.1.2.1.1.6.0": "ignored"})
	assert.True(t, ok)
	assert.Equal(t, "3.14.159", v)
}

func TestResolveDefault_IPLikeLiteralIsLiteral(t *testing.T) {
	v, ok := ResolveDefault("10.0.0.1", nil)
	assert.True(t, ok)
	assert.Equal(t, "10.0.0.1", v)
}

func TestResolveDefault_OIDReferenceHit(t *testing.T) {
	walked := map[string]string{".1.3.6.1.2.1.1.6.0": "Data Center 01"}
	v, ok := ResolveDefault(".1.3.6.1.2.1.1.6.0", walked)
	assert.True(t, ok)
	assert.Equal(t, "Data Center 01", v)
}

func TestResolveDefault_OIDReferenceBothSpellingsTolerated(t *testing.T) {
	walked := map[string]string{"1.3.6.1.2.1.1.6.0": "Data Center 01"}
	v, ok := ResolveDefault(".1.3.6.1.2.1.1.6.0", walked)
	assert.True(t, ok)
	assert.Equal(t, "Data Center 01", v)
}

func TestResolveDefault_OIDReferenceMissing(t *testing.T) {
	_, ok := ResolveDefault(".1.3.6.1.2.1.1.6.0", map[string]string{})
	assert.False(t, ok)
}

func TestResolveDefault_OIDReferenceEmptyValue(t *testing.T) {
	walked := map[string]string{".1.3.6.1.2.1.1.6.0": "   "}
	_, ok := ResolveDefault(".1.3.6.1.2.1.1.6.0", walked)
	assert.False(t, ok)
}

func TestResolveDefault_OIDReferenceStripsLeadingNullByte(t *testing.T) {
	walked := map[string]string{".1.3.6.1.2.1.1.6.0": "\x00Data Center 01"}
	v, ok := ResolveDefault(".1.3.6.1.2.1.1.6.0", walked)
	assert.True(t, ok)
	assert.Equal(t, "Data Center 01", v)
}

func TestResolveDefault_OIDReferenceStripsTrailingNullByte(t *testing.T) {
	walked := map[string]string{".1.3.6.1.2.1.1.6.0": "Data Center 01\x00"}
	v, ok := ResolveDefault(".1.3.6.1.2.1.1.6.0", walked)
	assert.True(t, ok)
	assert.Equal(t, "Data Center 01", v)
}

func TestResolveDefault_OIDReferenceNilWalked(t *testing.T) {
	_, ok := ResolveDefault(".1.3.6.1.2.1.1.6.0", nil)
	assert.False(t, ok)
}

func TestResolveDefault_ExistingOIDPatternUnchanged(t *testing.T) {
	// Regression guard: the looser oidPattern used by GetDeviceModel must
	// not be tightened by this change.
	assert.True(t, oidPattern.MatchString(".1.3.6.1.4.1.14988.1"))
	assert.True(t, oidPattern.MatchString("3.14.159"))
}

// A user file can be read successfully and still contribute nothing: a wrong
// top-level key or bad indentation yields an empty devices map with no error.
// Before this report existed the loader reported plain success in that case, so
// an operator whose custom OID was ignored had no way to tell from the logs
// (issue #486). Each file's contribution is now recorded for the caller to log.
func TestLoadDeviceLookupExtensions_UserFileReport(t *testing.T) {
	const oid = ".1.3.6.1.4.1.52642.1.439.0"
	tests := []struct {
		name        string
		body        string
		wantEntries int
		wantErr     bool
		wantResolve bool
	}{
		{
			name:        "well-formed file",
			body:        "devices:\n  " + oid + ": S3400-24T4FP\n",
			wantEntries: 1,
			wantResolve: true,
		},
		{
			name:        "tab indentation is a parse error",
			body:        "devices:\n\t" + oid + ": S3400-24T4FP\n",
			wantEntries: 0,
			wantErr:     true,
		},
		{
			name:        "wrong top-level key parses to nothing",
			body:        "device:\n  " + oid + ": S3400-24T4FP\n",
			wantEntries: 0,
		},
		{
			name:        "no devices key at all",
			body:        "  " + oid + ": S3400-24T4FP\n",
			wantEntries: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "fs_custom.yaml"), []byte(tt.body), 0o600))

			dl, err := LoadDeviceLookupExtensions(dir)
			require.NoError(t, err, "a bad user file must not fail the whole load")

			files := dl.UserExtensionFiles()
			require.Len(t, files, 1, "the file must be reported either way")
			assert.Equal(t, "fs_custom.yaml", files[0].Name)
			assert.Equal(t, tt.wantEntries, files[0].Entries)
			if tt.wantErr {
				assert.Error(t, files[0].Err, "a parse failure must be reported, not swallowed")
			} else {
				assert.NoError(t, files[0].Err)
			}

			_, lookupErr := dl.GetDeviceModel(oid, map[string]string{})
			assert.Equal(t, tt.wantResolve, lookupErr == nil)
		})
	}
}

func TestLoadDeviceLookupExtensions_NoUserDirReportsNoFiles(t *testing.T) {
	dl, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)
	assert.Empty(t, dl.UserExtensionFiles(), "built-in-only load has no user files to report")
}

func TestLoadDeviceLookupExtensions_ReportSkipsNonYAML(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignore me"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ok.yaml"),
		[]byte("devices:\n  .1.3.6.1.4.1.9.1.1: someModel\n"), 0o600))

	dl, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)
	files := dl.UserExtensionFiles()
	require.Len(t, files, 1, "only YAML files are loaded, so only they are reported")
	assert.Equal(t, "ok.yaml", files[0].Name)
	assert.Equal(t, 1, files[0].Entries)
}

// A lookup-extension file may legitimately carry only a manufacturers: block.
// The same directory is read by NewManufacturerResolver, where such a file is
// valid and its overrides are applied, so the report must not present it as
// contributing nothing.
func TestLoadDeviceLookupExtensions_ManufacturerOnlyFileIsReported(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mfr.yaml"),
		[]byte("manufacturers:\n  52642: FS\n  664: Adtran\n"), 0o600))

	dl, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	files := dl.UserExtensionFiles()
	require.Len(t, files, 1)
	assert.Equal(t, 0, files[0].Entries, "it declares no devices")
	assert.Equal(t, 2, files[0].ManufacturerEntries, "but it does declare manufacturers")
	assert.NoError(t, files[0].Err)
}

func TestLoadDeviceLookupExtensions_ReportCountsBothSections(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "both.yaml"), []byte(
		"devices:\n  .1.3.6.1.4.1.52642.1.439.0: S3400-24T4FP\nmanufacturers:\n  52642: FS\n"), 0o600))

	dl, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)
	files := dl.UserExtensionFiles()
	require.Len(t, files, 1)
	assert.Equal(t, 1, files[0].Entries)
	assert.Equal(t, 1, files[0].ManufacturerEntries)
}

func TestLoadDeviceLookupExtensions_FileWithNeitherSectionReportsNothing(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "empty.yaml"),
		[]byte("device:\n  .1.3.6.1.4.1.52642.1.439.0: S3400\n"), 0o600))

	dl, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)
	files := dl.UserExtensionFiles()
	require.Len(t, files, 1)
	assert.Equal(t, 0, files[0].Entries)
	assert.Equal(t, 0, files[0].ManufacturerEntries)
}

// The manufacturer count must match what the resolver will actually apply.
// Counting with looser rules over-reports, which suppresses the
// no-contribution warning for a file that in fact contributes nothing.
func TestCountManufacturerEntries_MatchesResolverRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"string values are applied", "manufacturers:\n  999999: AcmeCorp\n", 1},
		{"nested map value is rejected", "manufacturers:\n  999999:\n    name: AcmeCorp\n", 0},
		{"list value is rejected", "manufacturers:\n  999999:\n    - AcmeCorp\n", 0},
		{
			// The resolver rejects the whole block, so the valid sibling is lost too.
			name: "one bad value rejects the block",
			body: "manufacturers:\n  888888: GoodCo\n  999999:\n    name: AcmeCorp\n",
			want: 0,
		},
		{"no manufacturers section", "devices:\n  .1.2.3: m\n", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := countManufacturerEntries([]byte(tc.body))
			assert.Equal(t, tc.want, got)

			// Pin it against the resolver itself so the two cannot drift.
			applied := map[string]string{}
			if err := loadManufacturerYAML([]byte(tc.body), applied); err != nil {
				applied = map[string]string{}
			}
			assert.Equal(t, len(applied), got, "count must equal what the resolver applies")
		})
	}
}

func TestDeviceLookup_ModuleModels(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "modules.yaml"), []byte(`modules:
  ".1.3.6.1.4.1.99999.3.1.9.4.673": "PN-MPU-A"
  "1.3.6.1.4.1.99999.3.1.9.4.680": " PN-48GT-B "
  ".1.3.6.1.4.1.99999.3.1.9.4.999": "  "
`), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	for _, oid := range []string{".1.3.6.1.4.1.99999.3.1.9.4.673", "1.3.6.1.4.1.99999.3.1.9.4.673", " .1.3.6.1.4.1.99999.3.1.9.4.673 "} {
		model, ok := lookup.GetModuleModel(oid)
		assert.True(t, ok, oid)
		assert.Equal(t, "PN-MPU-A", model, "either spelling of the vendor type, padded or not")
	}
	model, ok := lookup.GetModuleModel(".1.3.6.1.4.1.99999.3.1.9.4.680")
	assert.True(t, ok)
	assert.Equal(t, "PN-48GT-B", model, "an undotted key and a padded name")
	_, ok = lookup.GetModuleModel(".1.3.6.1.4.1.99999.3.1.9.4.999")
	assert.False(t, ok, "a blank name registers nothing")
	_, ok = lookup.GetModuleModel(".1.3.6.1.4.1.99999.3.1.9.4.1")
	assert.False(t, ok, "an unknown vendor type")

	files := lookup.UserExtensionFiles()
	require.Len(t, files, 1)
	assert.Equal(t, 2, files[0].ModuleEntries)
	assert.Equal(t, 0, files[0].Entries)

	bundled, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)
	_, ok = bundled.GetModuleModel(".1.3.6.1.4.1.99999.3.1.9.4.673")
	assert.False(t, ok, "module names come only from lookup_extensions_dir")
}

func TestDeviceLookup_UnparseableFileRegistersNoModules(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "broken.yaml"),
		[]byte("modules:\n\t\".1.3.6.1.4.1.99999.3.1.9.4.673\": PN-MPU-A\n"), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	_, ok := lookup.GetModuleModel(".1.3.6.1.4.1.99999.3.1.9.4.673")
	assert.False(t, ok)
	files := lookup.UserExtensionFiles()
	assert.Equal(t, 0, files[0].ModuleEntries)
	assert.Error(t, files[0].Err, "a file that is not valid YAML is reported once, by Err")
	assert.NoError(t, files[0].ModulesErr)
}

// A modules: section that cannot be read is skipped on its own: the file's
// devices still apply.
func TestDeviceLookup_BrokenModulesSectionKeepsTheFileDevices(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mixed.yaml"), []byte(`devices:
  ".1.3.6.1.4.1.99999.1.1": "Operator Model"
modules:
  ".1.3.6.1.4.1.99999.3.1.9.4.673": [PN-MPU-A]
`), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	model, err := lookup.GetDeviceModel(".1.3.6.1.4.1.99999.1.1", nil)
	require.NoError(t, err)
	assert.Equal(t, "Operator Model", model)
	_, ok := lookup.GetModuleModel(".1.3.6.1.4.1.99999.3.1.9.4.673")
	assert.False(t, ok)
	files := lookup.UserExtensionFiles()
	require.Len(t, files, 1)
	assert.NoError(t, files[0].Err)
	assert.Error(t, files[0].ModulesErr)
	assert.Equal(t, 1, files[0].Entries)
	assert.Equal(t, 0, files[0].ModuleEntries)
}

// And a devices: section that cannot be read leaves the file's modules.
func TestDeviceLookup_BrokenDevicesSectionKeepsTheFileModules(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mixed.yaml"), []byte(`devices: [not-a-map]
modules:
  ".1.3.6.1.4.1.99999.3.1.9.4.673": PN-MPU-A
`), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	model, ok := lookup.GetModuleModel(".1.3.6.1.4.1.99999.3.1.9.4.673")
	assert.True(t, ok)
	assert.Equal(t, "PN-MPU-A", model)
	files := lookup.UserExtensionFiles()
	require.Len(t, files, 1)
	assert.Error(t, files[0].Err)
	assert.NoError(t, files[0].ModulesErr)
	assert.Equal(t, 1, files[0].ModuleEntries)
}

// One file spelling a vendor type both ways names it by the dotted entry,
// whatever order the map yields.
func TestDeviceLookup_ModuleBothSpellingsInOneFileDottedWins(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "modules.yaml"), []byte(`modules:
  "1.3.6.1.4.1.99999.3.1.9.4.673": Undotted
  ".1.3.6.1.4.1.99999.3.1.9.4.673": Dotted
`), 0o644))
	for range 20 {
		lookup, err := LoadDeviceLookupExtensions(dir)
		require.NoError(t, err)
		model, ok := lookup.GetModuleModel(".1.3.6.1.4.1.99999.3.1.9.4.673")
		require.True(t, ok)
		require.Equal(t, "Dotted", model)
		assert.Equal(t, 1, lookup.UserExtensionFiles()[0].ModuleEntries)
	}
}

// 0.0 is the null vendor type that unrelated rows share, so it names nothing.
func TestDeviceLookup_ZeroDotZeroNamesNoModule(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "modules.yaml"), []byte(`modules:
  "0.0": Everything
  ".0.0": Everything Else
`), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	for _, oid := range []string{"0.0", ".0.0"} {
		_, ok := lookup.GetModuleModel(oid)
		assert.False(t, ok, oid)
	}
	assert.Equal(t, 0, lookup.UserExtensionFiles()[0].ModuleEntries)
}

func TestDeviceLookup_NilLookupNamesNoModule(t *testing.T) {
	var lookup *DeviceLookup
	_, ok := lookup.GetModuleModel(".1.3.6.1.4.1.99999.3.1.9.4.673")
	assert.False(t, ok)
}

// A blank key would otherwise name every module that reports no vendor type.
func TestDeviceLookup_BlankModuleKeyNamesNoModule(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "modules.yaml"), []byte(`modules:
  "": Everything
  ".": Everything Else
  " ": Everything Again
`), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	assert.Equal(t, 0, lookup.UserExtensionFiles()[0].ModuleEntries)
	_, ok := lookup.GetModuleModel("")
	assert.False(t, ok)
}

func TestDeviceLookup_BlankVendorTypeNamesNoModule(t *testing.T) {
	lookup := &DeviceLookup{moduleModels: map[string]string{"": "Everything", ".": "Everything"}}
	for _, oid := range []string{"", " "} {
		_, ok := lookup.GetModuleModel(oid)
		assert.False(t, ok, "%q", oid)
	}
}

// A file that cannot be read as a mapping fails as a whole, so Err reports it
// and the modules section adds no second error.
func TestDeviceLookup_FileLevelErrorIsReportedOnce(t *testing.T) {
	for name, content := range map[string]string{
		"duplicate top-level key": "devices:\n  \".1.3.6.1.4.1.99999.1.1\": A\ndevices:\n  \".1.3.6.1.4.1.99999.1.2\": B\n",
		"list root":               "- \".1.3.6.1.4.1.99999.1.1\"\n",
		"scalar root":             "just text\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "broken.yaml"), []byte(content), 0o644))
			lookup, err := LoadDeviceLookupExtensions(dir)
			require.NoError(t, err)

			files := lookup.UserExtensionFiles()
			require.Len(t, files, 1)
			assert.Error(t, files[0].Err)
			assert.NoError(t, files[0].ModulesErr)
		})
	}
}

// Any error confined to the modules section is reported, not only a value of
// the wrong type, and the file's devices still apply.
func TestDeviceLookup_ModulesSectionErrorOfAnyKindIsReported(t *testing.T) {
	for name, modules := range map[string]string{
		"wrong tag":       "  \".1.3.6.1.4.1.99999.3.1.9.4.673\": !!int abc\n",
		"scalar merge":    "  <<: oops\n",
		"duplicate key":   "  \".1.3.6.1.4.1.99999.3.1.9.4.673\": A\n  \".1.3.6.1.4.1.99999.3.1.9.4.673\": B\n",
		"list for a name": "  \".1.3.6.1.4.1.99999.3.1.9.4.673\": [A]\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "mixed.yaml"),
				[]byte("devices:\n  \".1.3.6.1.4.1.99999.1.1\": \"Operator Model\"\nmodules:\n"+modules), 0o644))
			lookup, err := LoadDeviceLookupExtensions(dir)
			require.NoError(t, err)

			files := lookup.UserExtensionFiles()
			require.Len(t, files, 1)
			assert.NoError(t, files[0].Err)
			assert.Error(t, files[0].ModulesErr)
			assert.Equal(t, 1, files[0].Entries)
		})
	}
}

// Files load in name order, so a later file renames a module vendor type
// however either file spells its OID.
func TestDeviceLookup_LaterFileRenamesAModuleInAnySpelling(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yaml"),
		[]byte("modules:\n  \".1.3.6.1.4.1.99999.3.1.9.4.673\": First Name\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.yaml"),
		[]byte("modules:\n  \"1.3.6.1.4.1.99999.3.1.9.4.673\": Second Name\n"), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	model, ok := lookup.GetModuleModel(".1.3.6.1.4.1.99999.3.1.9.4.673")
	assert.True(t, ok)
	assert.Equal(t, "Second Name", model)
}

// Each section can be broken on its own, and then each is reported.
func TestDeviceLookup_BothSectionsBrokenReportsBoth(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mixed.yaml"), []byte(`devices: [not-a-map]
modules:
  ".1.3.6.1.4.1.99999.3.1.9.4.673": [PN-MPU-A]
`), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	files := lookup.UserExtensionFiles()
	require.Len(t, files, 1)
	assert.Error(t, files[0].Err)
	assert.Error(t, files[0].ModulesErr)
}

// A merge under modules: can trip go-yaml's alias limit for the modules decode
// and not the devices one, so the modules error must not be folded into a nil
// Err.
func TestDeviceLookup_ModulesAliasLimitIsReportedBesideReadableDevices(t *testing.T) {
	keys := make([]string, 1500)
	for i := range keys {
		keys[i] = fmt.Sprintf("k%d: v", i)
	}
	var b strings.Builder
	b.WriteString("base: &b {" + strings.Join(keys, ", ") + "}\ndevices:\n")
	for i := range 10 {
		fmt.Fprintf(&b, "  \".1.3.6.1.4.1.99999.1.%d\": Model %d\n", i, i)
	}
	b.WriteString("modules:\n  <<: *b\n  \".1.3.6.1.4.1.99999.3.1.9.4.673\": PN-MPU-A\n")
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "merged.yaml"), []byte(b.String()), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	files := lookup.UserExtensionFiles()
	require.Len(t, files, 1)
	require.NoError(t, files[0].Err)
	assert.Equal(t, 10, files[0].Entries)
	assert.ErrorContains(t, files[0].ModulesErr, "excessive aliasing")
}

// A merge key beside a complex key inside modules: is a modules error, not a
// failed load.
func TestDeviceLookup_ModulesMergeBesideComplexKeyIsAModulesError(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "mixed.yaml"), []byte(`devices:
  ".1.3.6.1.4.1.99999.1.1": "Operator Model"
modules:
  ? {a: 1}
  : x
  <<: {k: v}
`), 0o644))
	var lookup *DeviceLookup
	require.NotPanics(t, func() {
		var err error
		lookup, err = LoadDeviceLookupExtensions(dir)
		require.NoError(t, err)
	})

	files := lookup.UserExtensionFiles()
	require.Len(t, files, 1)
	assert.NoError(t, files[0].Err)
	assert.Equal(t, 1, files[0].Entries)
	assert.Error(t, files[0].ModulesErr)
}

// The file-level check fails cleanly where the section decoders do.
func TestDeviceLookup_FileLevelCheckFailsCleanly(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "odd.yaml"), []byte(`devices: !!binary '!!!'
manufacturers: !!binary '!!!'
? {a: 1}
: x
<<: {k: v}
`), 0o644))
	var lookup *DeviceLookup
	require.NotPanics(t, func() {
		var err error
		lookup, err = LoadDeviceLookupExtensions(dir)
		require.NoError(t, err)
	})

	files := lookup.UserExtensionFiles()
	require.Len(t, files, 1)
	assert.Error(t, files[0].Err)
}

// A modules: section with one bad value is skipped whole, including the
// entries around it that did decode.
func TestDeviceLookup_BrokenModulesSectionAppliesNoEntry(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "modules.yaml"), []byte(`modules:
  ".1.3.6.1.4.1.99999.3.1.9.4.673": PN-MPU-A
  ".1.3.6.1.4.1.99999.3.1.9.4.680": [PN-48GT-B]
  ".1.3.6.1.4.1.99999.3.1.9.4.681": PN-48GT-C
`), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	for _, oid := range []string{".1.3.6.1.4.1.99999.3.1.9.4.673", ".1.3.6.1.4.1.99999.3.1.9.4.681"} {
		_, ok := lookup.GetModuleModel(oid)
		assert.False(t, ok, oid)
	}
	files := lookup.UserExtensionFiles()
	require.Len(t, files, 1)
	assert.Error(t, files[0].ModulesErr)
	assert.Equal(t, 0, files[0].ModuleEntries)
}

// mergeBesideComplexKey is a merge key next to a mapping used as a key, which
// go-yaml refuses.
const mergeBesideComplexKey = "? {a: 1}\n: x\n<<: {k: v}\n"

// indented nests a block under a section key.
func indented(block string) string {
	return "  " + strings.ReplaceAll(strings.TrimSuffix(block, "\n"), "\n", "\n  ") + "\n"
}

// Such a file fails to parse rather than crashing the load.
func TestDeviceLookup_MergeBesideComplexKeyIsAFileError(t *testing.T) {
	for name, content := range map[string]string{
		"in devices":       "devices:\n" + indented(mergeBesideComplexKey),
		"in manufacturers": "devices:\n  \".1.3.6.1.4.1.99999.1.1\": A\nmanufacturers:\n" + indented(mergeBesideComplexKey),
		"at the top level": mergeBesideComplexKey + "devices:\n  \".1.3.6.1.4.1.99999.1.1\": A\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "odd.yaml"), []byte(content), 0o644))
			var lookup *DeviceLookup
			require.NotPanics(t, func() {
				var err error
				lookup, err = LoadDeviceLookupExtensions(dir)
				require.NoError(t, err)
			})
			files := lookup.UserExtensionFiles()
			require.Len(t, files, 1)
			assert.Equal(t, 0, files[0].ManufacturerEntries)
			if name == "in manufacturers" {
				assert.NoError(t, files[0].Err)
				assert.Equal(t, 1, files[0].Entries, "the devices section still applies")
			} else {
				assert.Error(t, files[0].Err)
			}
		})
	}
}

// The resolver skips such a file and keeps the others' overrides.
func TestManufacturerResolver_MergeBesideComplexKeySkipsTheFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yaml"),
		[]byte("manufacturers:\n"+indented(mergeBesideComplexKey)), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.yaml"),
		[]byte("manufacturers:\n  \"99999\": \"Example Vendor\"\n"), 0o644))
	builtin, err := NewManufacturerLookup()
	require.NoError(t, err)

	var resolver *ManufacturerResolver
	require.NotPanics(t, func() {
		resolver, err = NewManufacturerResolver(builtin, dir, nil)
	})
	require.NoError(t, err)
	got, err := resolver.GetManufacturer("99999")
	require.NoError(t, err)
	assert.Equal(t, "Example Vendor", got)
}

func TestDeviceLookup_UserDefined(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(`devices:
  ".1.3.6.1.4.1.99999.1.1": "Operator Model"
  ".1.3.6.1.4.1.9.1.1690": "Renamed Bundled Model"
`), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	assert.True(t, lookup.UserDefined(".1.3.6.1.4.1.99999.1.1"), "a model only the operator names")
	assert.True(t, lookup.UserDefined("1.3.6.1.4.1.99999.1.1"), "either OID spelling")
	assert.True(t, lookup.UserDefined(".1.3.6.1.4.1.9.1.1690"), "an operator entry replacing a bundled one")

	bundled, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)
	model, err := bundled.GetDeviceModel(".1.3.6.1.4.1.9.1.1690", nil)
	require.NoError(t, err, "the bundled catalog carries this OID")
	assert.NotEmpty(t, model)
	assert.False(t, bundled.UserDefined(".1.3.6.1.4.1.9.1.1690"), "a bundled model is not the operator's")
	assert.False(t, bundled.UserDefined(".1.3.6.1.4.1.99999.1.1"), "an unknown OID")
}

func TestDeviceLookup_CopiedBundledEntryIsNotUserDefined(t *testing.T) {
	bundled, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)
	model, err := bundled.GetDeviceModel(".1.3.6.1.4.1.9.1.1690", nil)
	require.NoError(t, err)

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "copied.yaml"),
		[]byte("devices:\n  \".1.3.6.1.4.1.9.1.1690\": \""+model+"\"\n"), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	assert.False(t, lookup.UserDefined(".1.3.6.1.4.1.9.1.1690"),
		"seeding the directory with a bundled file names nothing new")
}

func TestDeviceLookup_UndottedUserKeyReplacesBundledEntry(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(`devices:
  "1.3.6.1.4.1.9.1.1690": "Operator Model"
`), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	model, err := lookup.GetDeviceModel(".1.3.6.1.4.1.9.1.1690", nil)
	require.NoError(t, err)
	assert.Equal(t, "Operator Model", model, "the operator's entry wins however its key is spelled")
	assert.True(t, lookup.UserDefined(".1.3.6.1.4.1.9.1.1690"))
}

func TestDeviceLookup_ModelRepeatedAcrossUserFilesStaysUserDefined(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.yaml", "b.yaml"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name),
			[]byte("devices:\n  \".1.3.6.1.4.1.9.1.1690\": \"Site Model\"\n"), 0o644))
	}
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	model, err := lookup.GetDeviceModel(".1.3.6.1.4.1.9.1.1690", nil)
	require.NoError(t, err)
	assert.Equal(t, "Site Model", model)
	assert.True(t, lookup.UserDefined(".1.3.6.1.4.1.9.1.1690"), "a second file repeating the entry keeps it the operator's")
}

func TestDeviceLookup_BothSpellingsInOneFileDottedWins(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "custom.yaml"), []byte(`devices:
  "1.3.6.1.4.1.99999.1": "Undotted"
  ".1.3.6.1.4.1.99999.1": "Dotted"
`), 0o644))
	for range 20 {
		lookup, err := LoadDeviceLookupExtensions(dir)
		require.NoError(t, err)
		model, err := lookup.GetDeviceModel(".1.3.6.1.4.1.99999.1", nil)
		require.NoError(t, err)
		require.Equal(t, "Dotted", model)
		assert.Equal(t, 1, lookup.UserExtensionFiles()[0].Entries, "one OID, however it is spelled")
	}
}

func TestDeviceLookup_UserFileRestoringBundledModelIsNotUserDefined(t *testing.T) {
	bundled, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)
	model, err := bundled.GetDeviceModel(".1.3.6.1.4.1.9.1.1690", nil)
	require.NoError(t, err)

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yaml"),
		[]byte("devices:\n  \".1.3.6.1.4.1.9.1.1690\": \"Site Model\"\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "b.yaml"),
		[]byte("devices:\n  \".1.3.6.1.4.1.9.1.1690\": \""+model+"\"\n"), 0o644))
	lookup, err := LoadDeviceLookupExtensions(dir)
	require.NoError(t, err)

	got, err := lookup.GetDeviceModel(".1.3.6.1.4.1.9.1.1690", nil)
	require.NoError(t, err)
	assert.Equal(t, model, got, "files load in name order, so the later one wins")
	assert.False(t, lookup.UserDefined(".1.3.6.1.4.1.9.1.1690"), "the winning entry is the bundled one")
}

// A user entry is judged against the bundled catalog by its dotted key, so
// every bundled key must be spelled with the leading dot.
func TestDeviceLookup_BundledKeysAreDotted(t *testing.T) {
	bundled, err := LoadDeviceLookupExtensions("")
	require.NoError(t, err)
	require.NotEmpty(t, bundled.devicesByVendor)
	for oid := range bundled.devicesByVendor {
		assert.True(t, strings.HasPrefix(oid, "."), "bundled key %q", oid)
	}
}
