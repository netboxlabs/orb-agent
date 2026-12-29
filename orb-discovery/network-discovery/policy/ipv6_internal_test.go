package policy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/network-discovery/config"
)

// hostsXML is the XML nmap writes for a scan that found addrs up.
func hostsXML(addrs ...string) string {
	var b strings.Builder
	b.WriteString("cat <<'EOF'\n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<nmaprun scanner=\"nmap\">\n")
	for _, addr := range addrs {
		family := "ipv4"
		if strings.Contains(addr, ":") {
			family = "ipv6"
		}
		fmt.Fprintf(&b, "<host><status state=\"up\"/><address addr=%q addrtype=%q/></host>\n", addr, family)
	}
	fmt.Fprintf(&b, "<runstats><finished exit=\"success\"/><hosts up=\"%d\" down=\"0\" total=\"%d\"/></runstats>\n</nmaprun>\nEOF", len(addrs), len(addrs))
	return b.String()
}

const failingScan = "echo 'Failed to open device eth0' >&2\nexit 1"

// familyNmap puts a fake nmap on PATH that runs ipv6 when it is given -6 and
// ipv4 otherwise, and returns a function listing the arguments of each call.
func familyNmap(t *testing.T, ipv4, ipv6 string) func() []string {
	t.Helper()
	argsFile := filepath.Join(t.TempDir(), "args")
	fakeNmap(t, fmt.Sprintf("echo \" $* \" >> '%s'\ncase \" $* \" in\n*\" -6 \"*)\n%s\n;;\n*)\n%s\n;;\nesac", argsFile, ipv6, ipv4))
	return func() []string {
		data, err := os.ReadFile(argsFile)
		require.NoError(t, err)
		return strings.Split(strings.Trim(string(data), "\n"), "\n")
	}
}

func addressesOf(t *testing.T, entities []diode.Entity) []string {
	t.Helper()
	var out []string
	for _, e := range entities {
		ip, ok := e.(*diode.IPAddress)
		require.True(t, ok, "%T is not an IP address", e)
		out = append(out, *ip.Address)
	}
	sort.Strings(out)
	return out
}

func policyFor(targets ...string) config.Policy {
	return config.Policy{Scope: config.Scope{Targets: targets}}
}

func TestMixedPolicyRunsOneScanPerFamily(t *testing.T) {
	calls := familyNmap(t, hostsXML("192.0.2.10"), hostsXML("2001:db8::2"))
	reader := useTestMeter(t)
	client := &fakeClient{}
	on := true
	policy := policyFor("192.0.2.10", "2001:db8::/126")
	policy.Scope.Ports = []string{"22"}
	policy.Scope.OSDetection = &on

	runOnce(t, policy, client, nil, RunStatusCompleted)

	assert.Equal(t, []int64{2}, gaugePoints(t, reader, "discovered_hosts"), "both families' hosts are counted")
	got := calls()
	require.Len(t, got, 2)
	assert.NotContains(t, got[0], " -6 ")
	assert.Contains(t, got[0], " 192.0.2.10 ")
	assert.NotContains(t, got[0], "2001:db8::/126")
	assert.Contains(t, got[1], " -6 ")
	assert.Contains(t, got[1], " 2001:db8::/126 ")
	assert.NotContains(t, got[1], "192.0.2.10")
	for _, args := range got {
		assert.Contains(t, args, " -p 22 ", "each family's scan carries the policy's options")
		assert.Contains(t, args, " -O ")
	}
	assert.Equal(t, int32(1), client.ingests.Load(), "both families go into one ingest")
	assert.Equal(t, []string{"192.0.2.10/32", "2001:db8::2/126"}, addressesOf(t, client.entities()))
}

func TestIPv6OnlyPolicyRunsOneScanWithDash6(t *testing.T) {
	calls := familyNmap(t, hostsXML("192.0.2.10"), hostsXML("2001:db8::2"))
	client := &fakeClient{}

	runOnce(t, policyFor("2001:db8::/126"), client, nil, RunStatusCompleted)

	got := calls()
	require.Len(t, got, 1)
	assert.Contains(t, got[0], " -6 ")
	assert.Equal(t, []string{"2001:db8::2/126"}, addressesOf(t, client.entities()))
}

func TestIPv6HostGetsTheIPv6DefaultMask(t *testing.T) {
	off := false
	policy := policyFor("192.0.2.10", "2001:db8::5")
	policy.Scope.UseTargetMasks = &off

	familyNmap(t, hostsXML("192.0.2.10"), hostsXML("2001:db8::5"))
	client := &fakeClient{}
	runOnce(t, policy, client, nil, RunStatusCompleted)
	assert.Equal(t, []string{"192.0.2.10/32", "2001:db8::5/128"}, addressesOf(t, client.entities()))

	ipv4Bits := 24
	policy.Config.Defaults.NetworkMask = &ipv4Bits
	client = &fakeClient{}
	runOnce(t, policy, client, nil, RunStatusCompleted)
	assert.Equal(t, []string{"192.0.2.10/24", "2001:db8::5/128"}, addressesOf(t, client.entities()),
		"network_mask is for IPv4 alone")

	bits := 64
	policy.Config.Defaults.IPv6NetworkMask = &bits
	client = &fakeClient{}
	runOnce(t, policy, client, nil, RunStatusCompleted)
	assert.Equal(t, []string{"192.0.2.10/24", "2001:db8::5/64"}, addressesOf(t, client.entities()))
}

func TestLinkLocalDroppedByDefault(t *testing.T) {
	familyNmap(t, hostsXML(), hostsXML("fe80::1", "2001:db8::1"))
	client := &fakeClient{}
	logs := &logBuffer{}

	runOnce(t, policyFor("2001:db8::/126"), client, logs, RunStatusCompleted)

	assert.Equal(t, []string{"2001:db8::1/126"}, addressesOf(t, client.entities()))
	// Only a link-local target finds a link-local host, so dropping one is
	// worth a warning.
	var warned []map[string]any
	for _, record := range logs.records(t, "WARN") {
		if strings.Contains(record["msg"].(string), "link-local") {
			warned = append(warned, record)
		}
	}
	require.Len(t, warned, 1)
	assert.InDelta(t, 1, warned[0]["count"], 0)
}

func TestLinkLocalKeptWithTheOptionLosesItsZone(t *testing.T) {
	on := true
	policy := policyFor("fe80::1%eth0")
	policy.Config.Options.EmitIPv6LinkLocalAddresses = &on
	familyNmap(t, hostsXML(), hostsXML("fe80::1%eth0"))
	client := &fakeClient{}

	runOnce(t, policy, client, nil, RunStatusCompleted)

	assert.Equal(t, []string{"fe80::1/128"}, addressesOf(t, client.entities()))
}

func TestOneFamilyFailingStillIngestsTheOther(t *testing.T) {
	familyNmap(t, failingScan, hostsXML("2001:db8::1"))
	reader := useTestMeter(t)
	client := &fakeClient{}

	run := runOnce(t, policyFor("192.0.2.10", "2001:db8::/126"), client, nil, RunStatusFailed)

	assert.True(t, strings.HasPrefix(run.Reason, "ipv4 scan: "), run.Reason)
	assert.Equal(t, 1, run.EntityCount, "the run counts the addresses it sent")
	assert.Equal(t, []string{"2001:db8::1/126"}, addressesOf(t, client.entities()))
	assert.Empty(t, gaugePoints(t, reader, "discovered_hosts"), "a failed scan leaves the host count short")
	assert.Equal(t, []string{"scan_failed"}, attrValues(t, reader, "discovery_failure", "error"))
	assert.Zero(t, sumOf(t, reader, "discovery_success"))
}

func TestBothFamiliesFailingIngestsNothing(t *testing.T) {
	familyNmap(t, "echo 'You requested a scan type which requires root privileges.' >&2\nexit 1", failingScan)
	reader := useTestMeter(t)
	client := &fakeClient{}

	run := runOnce(t, policyFor("192.0.2.10", "2001:db8::/126"), client, nil, RunStatusFailed)

	assert.Contains(t, run.Reason, "ipv4 scan: ")
	assert.Contains(t, run.Reason, "ipv6 scan: ", "the run names both failures")
	assert.Zero(t, client.ingests.Load())
	assert.Equal(t, []string{"requires_root"}, attrValues(t, reader, "discovery_failure", "error"),
		"the first failure gives the reason")
	assert.Zero(t, sumOf(t, reader, "discovery_success"))
	assert.Empty(t, gaugePoints(t, reader, "discovered_hosts"))
}

func TestPartialScanWithAFailedIngestCountsOnce(t *testing.T) {
	familyNmap(t, failingScan, hostsXML("2001:db8::1"))
	reader := useTestMeter(t)
	client := &fakeClient{err: errors.New("diode unavailable")}

	run := runOnce(t, policyFor("192.0.2.10", "2001:db8::/126"), client, nil, RunStatusFailed)

	assert.Contains(t, run.Reason, "ipv4 scan: ")
	assert.Contains(t, run.Reason, "diode unavailable")
	assert.Equal(t, []string{"scan_failed"}, attrValues(t, reader, "discovery_failure", "error"))
	assert.Zero(t, sumOf(t, reader, "discovery_success"))
}

func TestIPv4OnlyPolicyLogsNoICMPWarning(t *testing.T) {
	on := true
	policy := policyFor("192.0.2.10")
	policy.Scope.ICMPTimestamp = &on
	policy.Scope.ICMPNetMask = &on
	familyNmap(t, hostsXML("192.0.2.10"), hostsXML())
	logs := &logBuffer{}

	runOnce(t, policy, &fakeClient{}, logs, RunStatusCompleted)

	for _, record := range logs.records(t, "WARN") {
		assert.NotContains(t, record["msg"], "IPv4")
	}
}

// nmap's warnings come from one of two scans: the log names which.
func TestScanWarningsNameTheirPolicyAndTargets(t *testing.T) {
	familyNmap(t, "echo 'Warning: an odd reply' >&2\n"+hostsXML("192.0.2.10"), hostsXML("2001:db8::2"))
	logs := &logBuffer{}

	runOnce(t, policyFor("192.0.2.10", "2001:db8::/126"), &fakeClient{}, logs, RunStatusCompleted)

	var warned []map[string]any
	for _, record := range logs.records(t, "WARN") {
		if record["msg"] == "run finished with warnings" {
			warned = append(warned, record)
		}
	}
	require.Len(t, warned, 1)
	assert.Equal(t, "p1", warned[0]["policy"])
	assert.Equal(t, "[192.0.2.10]", fmt.Sprint(warned[0]["targets"]))
}

// Hosts that leave no address to send make no ingest: Diode takes an ingest
// of one entity or more.
func TestOnlyLinkLocalHostsMakeNoIngest(t *testing.T) {
	familyNmap(t, hostsXML(), hostsXML("fe80::1"))
	reader := useTestMeter(t)
	client := &fakeClient{}

	runOnce(t, policyFor("fe80::1%eth0"), client, nil, RunStatusCompleted)

	assert.Zero(t, client.ingests.Load())
	assert.Equal(t, int64(1), sumOf(t, reader, "discovery_success"))
	assert.Zero(t, sumOf(t, reader, "discovery_failure"))
}

func TestOnlyLinkLocalHostsBesideAFailedScanMakeNoIngest(t *testing.T) {
	familyNmap(t, failingScan, hostsXML("fe80::1"))
	reader := useTestMeter(t)
	client := &fakeClient{}

	run := runOnce(t, policyFor("192.0.2.10", "fe80::1%eth0"), client, nil, RunStatusFailed)

	assert.True(t, strings.HasPrefix(run.Reason, "ipv4 scan: "), run.Reason)
	assert.Zero(t, client.ingests.Load())
	assert.Equal(t, []string{"scan_failed"}, attrValues(t, reader, "discovery_failure", "error"))
	assert.Zero(t, sumOf(t, reader, "discovery_success"))
}

// nmap refuses ICMP timestamp and address mask pings with -6, and quits.
func TestIPv6ScanLeavesOutICMPTimestampAndNetmask(t *testing.T) {
	on := true
	policy := policyFor("192.0.2.10", "2001:db8::/126")
	policy.Scope.ICMPTimestamp = &on
	policy.Scope.ICMPNetMask = &on
	calls := familyNmap(t, hostsXML("192.0.2.10"), hostsXML("2001:db8::2"))
	logs := &logBuffer{}

	runOnce(t, policy, &fakeClient{}, logs, RunStatusCompleted)

	got := calls()
	require.Len(t, got, 2)
	assert.Contains(t, got[0], " -PP ")
	assert.Contains(t, got[0], " -PM ")
	assert.NotContains(t, got[1], "-PP")
	assert.NotContains(t, got[1], "-PM")
	var left []map[string]any
	for _, record := range logs.records(t, "WARN") {
		if strings.Contains(record["msg"].(string), "IPv4") {
			left = append(left, record)
		}
	}
	require.Len(t, left, 1, "one warning names the options left out")
}

// A timeout ends the run: the other family's scan does not start on a deadline
// already passed.
func TestTimeoutLeavesTheOtherFamilyUnscanned(t *testing.T) {
	familyNmap(t, blockingNmap, hostsXML("2001:db8::1"))
	reader := useTestMeter(t)
	logs := &logBuffer{}
	client := &fakeClient{}
	store := NewRunStore()
	r, err := NewRunner(context.Background(), logs.logger(), "p1", policyFor("192.0.2.10", "2001:db8::/126"), client, store)
	require.NoError(t, err)
	r.timeout = 100 * time.Millisecond
	r.Start()
	t.Cleanup(func() { _ = r.Stop() })

	run := waitForRun(t, store, "p1", RunStatusFailed)
	assert.True(t, strings.HasPrefix(run.Reason, "ipv4 scan: nmap scan timed out after 100ms: "), run.Reason)
	var scans []string
	for _, record := range logs.records(t, "INFO") {
		if record["msg"] == "running scanner" {
			scans = append(scans, fmt.Sprint(record["targets"]))
		}
	}
	assert.Equal(t, []string{"[192.0.2.10]"}, scans, "only the IPv4 scan ran")
	assert.Len(t, logs.records(t, "ERROR"), 1)
	assert.Equal(t, []string{"timeout"}, attrValues(t, reader, "discovery_failure", "error"))
	assert.Zero(t, client.ingests.Load())
}
