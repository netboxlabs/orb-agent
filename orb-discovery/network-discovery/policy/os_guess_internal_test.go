package policy

import (
	"io"
	"log/slog"
	"testing"

	"github.com/Ullaakut/nmap/v3"
	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/network-discovery/config"
)

func guessedOS() nmap.OS {
	return nmap.OS{Matches: []nmap.OSMatch{
		{Name: "Generic OS 1.X", Accuracy: 85, Classes: []nmap.OSClass{
			{Vendor: "Example", Family: "GenericOS", OSGeneration: "1.X", Type: "general purpose", Accuracy: 85},
		}},
		{Name: "Generic OS 2.X", Accuracy: 96, Classes: []nmap.OSClass{
			{Vendor: "Example", Family: "GenericOS", OSGeneration: "2.0", Type: "router", Accuracy: 90},
			{
				Vendor: "Example", Family: "GenericOS", OSGeneration: "2.X", Type: "general purpose", Accuracy: 96,
				CPEs: []nmap.CPE{"cpe:/o:example:genericos:2"},
			},
		}},
	}}
}

func TestOSGuessPicksTheMostAccurateMatchAndClass(t *testing.T) {
	assert.Equal(t, &config.OSGuess{
		Name:       "Generic OS 2.X",
		Accuracy:   96,
		Vendor:     "Example",
		Family:     "GenericOS",
		Generation: "2.X",
		Type:       "general purpose",
		CPEs:       []string{"cpe:/o:example:genericos:2"},
	}, osGuess(guessedOS()))
}

func TestOSGuessKeepsTheFirstOfEqualMatches(t *testing.T) {
	guess := osGuess(nmap.OS{Matches: []nmap.OSMatch{
		{Name: "First", Accuracy: 90},
		{Name: "Second", Accuracy: 90},
	}})
	require.NotNil(t, guess)
	assert.Equal(t, "First", guess.Name)
	assert.Empty(t, guess.Vendor, "a match without classes has no class fields")
}

func TestOSGuessKeepsTheFirstOfEqualClasses(t *testing.T) {
	guess := osGuess(nmap.OS{Matches: []nmap.OSMatch{{
		Name: "Generic OS", Accuracy: 90,
		Classes: []nmap.OSClass{
			{Vendor: "First", Accuracy: 90},
			{Vendor: "Second", Accuracy: 90},
		},
	}}})
	require.NotNil(t, guess)
	assert.Equal(t, "First", guess.Vendor)
}

func TestOSGuessWithNoMatchIsNil(t *testing.T) {
	assert.Nil(t, osGuess(nmap.OS{}))
}

func TestIPAddressEntityRecordsTheOSGuess(t *testing.T) {
	r := &Runner{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	host := scannedHost("host.example.net")
	host.OS = guessedOS()

	ip, _ := r.ipAddressEntity(host, "192.0.2.10/24", "192.0.2.10", "p")

	metadata := commentsOf(t, ip.Comments)
	require.NotNil(t, metadata.OS)
	assert.Equal(t, "Generic OS 2.X", metadata.OS.Name)
	assert.Equal(t, 96, metadata.OS.Accuracy)
	assert.Contains(t, *ip.Comments, `"os":{"name":"Generic OS 2.X","accuracy":96,"vendor":"Example"`)
}

func TestIPAddressEntityRecordsNoOSWithoutAMatch(t *testing.T) {
	r := &Runner{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}

	ip, _ := r.ipAddressEntity(scannedHost("host.example.net"), "192.0.2.10/24", "192.0.2.10", "p")

	require.NotNil(t, ip.Comments)
	assert.NotContains(t, *ip.Comments, `"os"`)
}

func TestIPAddressEntityRecordsNoOSUnderPolicyComments(t *testing.T) {
	r := &Runner{
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		config: config.PolicyConfig{Defaults: config.Defaults{Comments: "owned by the policy"}},
	}
	host := scannedHost("host.example.net")
	host.OS = guessedOS()

	ip, _ := r.ipAddressEntity(host, "192.0.2.10/24", "192.0.2.10", "p")

	require.NotNil(t, ip.Comments)
	assert.Equal(t, "owned by the policy", *ip.Comments)
}

const osDetectedNmap = `cat <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
<host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
<os><osmatch name="Generic OS 2.X" accuracy="96" line="1"><osclass type="general purpose" vendor="Example" osfamily="GenericOS" osgen="2.X" accuracy="96"><cpe>cpe:/o:example:genericos:2</cpe></osclass></osmatch></os>
</host>
<runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
EOF`

// The guess nmap writes in its XML reaches the ingested address's comments.
func TestScanRecordsTheOSGuessNmapReports(t *testing.T) {
	fakeNmap(t, osDetectedNmap)
	client := &fakeClient{}

	runPolicyOnce(t, client, RunStatusCompleted)

	entities := client.entities()
	require.Len(t, entities, 1)
	ip, ok := entities[0].(*diode.IPAddress)
	require.True(t, ok)
	metadata := commentsOf(t, ip.Comments)
	require.NotNil(t, metadata.OS)
	assert.Equal(t, config.OSGuess{
		Name: "Generic OS 2.X", Accuracy: 96, Vendor: "Example", Family: "GenericOS",
		Generation: "2.X", Type: "general purpose", CPEs: []string{"cpe:/o:example:genericos:2"},
	}, *metadata.OS)
}
