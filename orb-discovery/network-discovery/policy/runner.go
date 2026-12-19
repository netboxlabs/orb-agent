package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Ullaakut/nmap/v3"
	"github.com/go-co-op/gocron/v2"
	"github.com/netboxlabs/diode-sdk-go/diode"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/netboxlabs/orb-agent/orb-discovery/network-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/network-discovery/metrics"
)

// Define a custom type for the context key
type contextKey string

// Define the policy key
const (
	policyKey      contextKey = "policy"
	defaultTimeout            = 5 * time.Minute
)

// errPolicyStopped is the reason on a run that its policy's stop cut short.
// The run is marked failed: the agent counts only completed and failed runs as
// finished.
var errPolicyStopped = errors.New("run interrupted: policy stopped")

// schedulerStopTimeout is how long Stop waits for a running job. It is
// gocron's default; tests shorten it.
var schedulerStopTimeout = 10 * time.Second

// targetInfo stores information about each target
type targetInfo struct {
	original string
	network  *net.IPNet
	mask     string
}

// Runner represents the policy runner
type Runner struct {
	scheduler gocron.Scheduler
	ctx       context.Context
	cancel    context.CancelFunc // cancels ctx, ending a running scan
	task      gocron.Task
	client    diode.Client
	logger    *slog.Logger
	timeout   time.Duration
	scope     config.Scope
	config    config.PolicyConfig
	targets   []targetInfo
	runStore  *RunStore

	// ingestCtx outlives ctx: Stop cancels it once it stops waiting for jobs.
	ingestCtx    context.Context
	cancelIngest context.CancelFunc
}

// parseTargets parses the target specifications and returns targetInfo slice
func parseTargets(targets []string) []targetInfo {
	var result []targetInfo
	for _, target := range targets {
		if strings.Contains(target, "/") {
			info := targetInfo{original: target}
			_, network, err := net.ParseCIDR(target)
			if err == nil {
				info.network = network
				maskBits, _ := network.Mask.Size()
				info.mask = fmt.Sprintf("/%d", maskBits)
				result = append(result, info)
			}
		}
	}
	return result
}

// getIPWithMask returns the IP address with the appropriate mask based on the most specific target network
func (r *Runner) getIPWithMask(ipStr string, defaultMask string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ipStr + defaultMask
	}

	var bestTarget *targetInfo
	var bestMask int
	for _, target := range r.targets {
		if target.network.Contains(ip) {
			maskBits, _ := target.network.Mask.Size()
			if bestTarget == nil || maskBits > bestMask {
				bestTarget = &target
				bestMask = maskBits
			}
		}
	}
	if bestTarget != nil {
		return ipStr + bestTarget.mask
	}
	return ipStr + defaultMask
}

// NewRunner returns a new policy runner
func NewRunner(ctx context.Context, logger *slog.Logger, name string, policy config.Policy, client diode.Client, runStore *RunStore) (*Runner, error) {
	s, err := gocron.NewScheduler(gocron.WithStopTimeout(schedulerStopTimeout))
	if err != nil {
		return nil, err
	}

	runner := &Runner{
		scheduler: s,
		client:    client,
		logger:    logger,
		runStore:  runStore,
	}

	runner.task = gocron.NewTask(runner.run)
	if policy.Config.Schedule != nil {
		_, err = runner.scheduler.NewJob(gocron.CronJob(*policy.Config.Schedule, false), runner.task, gocron.WithSingletonMode(gocron.LimitModeReschedule))
	} else {
		_, err = runner.scheduler.NewJob(gocron.OneTimeJob(
			gocron.OneTimeJobStartDateTime(time.Now().Add(1*time.Second))), runner.task, gocron.WithSingletonMode(gocron.LimitModeReschedule))
	}
	if err != nil {
		// The scheduler runs a goroutine from creation; no runner owns it now.
		return nil, errors.Join(err, s.Shutdown())
	}
	runner.timeout = time.Duration(policy.Config.Timeout) * time.Minute
	if runner.timeout == 0 {
		runner.timeout = defaultTimeout
	}
	runner.ctx, runner.cancel = context.WithCancel(context.WithValue(ctx, policyKey, name))
	runner.ingestCtx, runner.cancelIngest = context.WithCancel(context.WithoutCancel(runner.ctx))
	runner.scope = policy.Scope
	runner.config = policy.Config

	runner.targets = parseTargets(policy.Scope.Targets)

	return runner, nil
}

// run runs the policy
func (r *Runner) run() {
	policyName := r.ctx.Value(policyKey).(string)

	// Create run at start
	run := r.runStore.CreateRun(policyName, r.scope.Targets)

	if rMetric := metrics.GetPolicyExecutions(); rMetric != nil {
		rMetric.Add(r.ctx, 1,
			metric.WithAttributes(
				attribute.String("policy", policyName),
			))
	}
	startTime := time.Now()

	defer func() {
		if rMetric := metrics.GetDiscoveryLatency(); rMetric != nil {
			// Calculate duration in milliseconds
			duration := float64(time.Since(startTime).Milliseconds())
			rMetric.Record(r.ctx, duration, metric.WithAttributes(
				attribute.String("policy", policyName),
			))
		}
	}()

	ctx, cancel := context.WithTimeout(r.ctx, r.timeout)
	defer cancel()

	// nmap scans one address family a run: IPv6 targets need -6, which
	// refuses IPv4 ones. Both scans share the policy's timeout and one ingest.
	ipv4Targets, ipv6Targets := splitTargetsByFamily(r.scope.Targets)
	options := r.scanOptions(policyName, len(ipv6Targets) > 0)
	var hosts []familyHost
	var scanErr error
	var failureReason string
	for _, family := range []struct {
		name    string
		targets []string
		ipv6    bool
	}{{"ipv4", ipv4Targets, false}, {"ipv6", ipv6Targets, true}} {
		if len(family.targets) == 0 {
			continue
		}
		found, reason, err := r.scan(ctx, policyName, options, family.targets, family.ipv6)
		// A scan whose policy stopped is neither a failed nor a successful
		// discovery, however it ended.
		if r.ctx.Err() != nil {
			attrs := []any{"policy", policyName}
			if err != nil {
				attrs = append(attrs, "error", err)
			}
			r.logger.Info("nmap scan stopped with its policy", attrs...)
			r.runStore.UpdateRun(policyName, run.ID, RunStatusFailed, errPolicyStopped, 0)
			return
		}
		if err != nil {
			// The run fails with every scan's error, each named by its family
			// when the run scans both; the first gives the metric's reason. A
			// timeout leaves no time for the other family.
			if len(ipv4Targets) > 0 && len(ipv6Targets) > 0 {
				err = fmt.Errorf("%s scan: %w", family.name, err)
			}
			if scanErr == nil {
				failureReason = reason
			}
			scanErr = errors.Join(scanErr, err)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		for _, host := range found {
			hosts = append(hosts, familyHost{Host: host, ipv6: family.ipv6})
		}
	}

	// failRun marks the run failed by the scan that failed, once the hosts
	// the other family found are ingested.
	failRun := func(entityCount int, ingestErr error) {
		r.countFailure(policyName, failureReason)
		r.runStore.UpdateRun(policyName, run.ID, RunStatusFailed, errors.Join(scanErr, ingestErr), entityCount)
	}

	// Record discovered hosts as a dedicated gauge metric. A failed scan
	// leaves the count short, so the run records none.
	if hMetric := metrics.GetDiscoveredHosts(); hMetric != nil && scanErr == nil {
		hMetric.Record(r.ctx, int64(len(hosts)),
			metric.WithAttributes(
				attribute.String("policy", policyName),
			))
	}

	entities := make([]diode.Entity, 0, len(hosts))
	if len(hosts) == 0 {
		if scanErr != nil {
			failRun(0, nil)
			return
		}
		r.logger.Warn("discovery complete: no hosts found", "targets", r.scope.Targets,
			"policy", policyName)
		// Update run status to completed even if no hosts found
		r.countSuccess(policyName)
		r.runStore.UpdateRun(policyName, run.ID, RunStatusCompleted, nil, 0)
		return
	}
	r.logger.Info("discovery complete", "hosts_found", len(hosts), "policy", policyName)

	// Track discovered hosts
	processedEntries := make(map[string]bool)
	var replacedHostnames, refusedHostnames, linkLocalDropped int
	keepLinkLocal := r.config.Options.IPv6LinkLocalEmissionEnabled()

	for _, host := range hosts {
		r.logger.Debug("processing host", "host_address", host.Addresses, "host_ports", host.Ports,
			"host_hostnames", host.Hostnames, "policy", policyName)
		if len(host.Addresses) == 0 {
			continue
		}

		addr := host.Addresses[0].Addr
		if host.ipv6 {
			if isIPv6LinkLocal(addr) && !keepLinkLocal {
				linkLocalDropped++
				continue
			}
			addr = withoutZone(addr)
		}
		if _, exists := processedEntries[addr]; exists {
			r.logger.Info("skipping already processed IP address", "ip_address", addr, "policy", policyName)
			continue
		}

		defaultMask := r.defaultMask(host.ipv6)
		var ipAddr string
		if r.scope.UseTargetMasks != nil && !*r.scope.UseTargetMasks {
			ipAddr = addr + defaultMask
		} else {
			ipAddr = r.getIPWithMask(addr, defaultMask)
		}
		processedEntries[addr] = true

		ip, outcome := r.ipAddressEntity(host.Host, ipAddr, addr, policyName)
		switch outcome {
		case hostnameReplaced:
			replacedHostnames++
		case hostnameRefused:
			refusedHostnames++
		}
		entities = append(entities, ip)
	}

	// Only a link-local target finds a link-local host: say what it found.
	if linkLocalDropped > 0 {
		r.logger.Warn("IPv6 link-local addresses left out; set options.emit_ipv6_link_local_addresses to send them",
			"count", linkLocalDropped, "policy", policyName)
	}
	if replacedHostnames > 0 || refusedHostnames > 0 {
		r.logger.Info("reverse hostnames NetBox would not accept as dns_name", "replaced", replacedHostnames, "refused", refusedHostnames, "policy", policyName)
	}

	annotateEntitiesWithRunID(entities, run.ID)

	// A policy stopped before its ingest starts sends nothing, so a replacement
	// cannot be followed by results from the old configuration.
	if r.ctx.Err() != nil {
		r.logger.Info("ingest skipped: policy stopped", "policy", policyName, "reason", errPolicyStopped, "entity_count", len(entities))
		r.runStore.UpdateRun(policyName, run.ID, RunStatusFailed, errPolicyStopped, 0)
		return
	}

	// Diode takes an ingest of one entity or more.
	if len(entities) == 0 {
		r.logger.Info("discovery complete: no addresses to send", "hosts_found", len(hosts), "policy", policyName)
		if scanErr != nil {
			failRun(0, nil)
			return
		}
		r.countSuccess(policyName)
		r.runStore.UpdateRun(policyName, run.ID, RunStatusCompleted, nil, 0)
		return
	}

	// A stop ends the scan, not an ingest already underway: Stop waits for the
	// ingest and cancels it only if that wait runs out.
	resp, err := r.client.Ingest(r.ingestCtx, entities, diode.WithIngestMetadata(diode.Metadata{
		"policy_name": policyName,
		"run_id":      run.ID,
	}))
	var ingestErr error
	switch {
	case err != nil && r.ingestCtx.Err() != nil:
		r.logger.Info("ingest stopped with its policy", "policy", policyName, "entity_count", len(entities), "error", err)
		r.runStore.UpdateRun(policyName, run.ID, RunStatusFailed, errPolicyStopped, len(entities))
		return
	case err != nil:
		r.logger.Error("error ingesting entities", "error", err, "policy", policyName, "entity_count", len(entities))
		ingestErr = err
	case resp != nil && resp.Errors != nil:
		r.logger.Error("error ingesting entities", "error", resp.Errors, "policy", policyName, "entity_count", len(entities))
		ingestErr = fmt.Errorf("ingestion errors: %v", resp.Errors)
	default:
		r.logger.Info("entities ingested successfully", "policy", policyName, "entity_count", len(entities))
	}
	switch {
	case scanErr != nil:
		failRun(len(entities), ingestErr)
	case ingestErr != nil:
		r.countFailure(policyName, "ingest")
		r.runStore.UpdateRun(policyName, run.ID, RunStatusFailed, ingestErr, len(entities))
	default:
		r.countSuccess(policyName)
		r.runStore.UpdateRun(policyName, run.ID, RunStatusCompleted, nil, len(entities))
	}
}

// scanOptions returns the nmap options both address families' scans share.
// The ICMP timestamp and address mask pings are IPv4 only: nmap quits when
// -6 comes with them, so scan adds them to the IPv4 scan alone.
func (r *Runner) scanOptions(policyName string, hasIPv6Targets bool) []nmap.Option {
	var options []nmap.Option

	if len(r.scope.Ports) > 0 {
		options = append(options, nmap.WithPorts(r.scope.Ports...))
	}

	if len(r.scope.ExcludePorts) > 0 {
		options = append(options, nmap.WithPortExclusions(r.scope.ExcludePorts...))
	}

	if len(r.scope.DNSServers) > 0 {
		options = append(options, nmap.WithCustomDNSServers(r.scope.DNSServers...))
	}

	if r.scope.OSDetection != nil && *r.scope.OSDetection {
		options = append(options, nmap.WithOSDetection())
		options = append(options, nmap.WithPrivileged())
	}

	if r.scope.FastMode != nil && *r.scope.FastMode {
		options = append(options, nmap.WithFastMode())
	}

	if r.scope.Timing != nil {
		options = append(options, nmap.WithTimingTemplate(nmap.Timing(*r.scope.Timing)))
	} else {
		// Default to -T4 (aggressive) timing template
		options = append(options, nmap.WithTimingTemplate(nmap.Timing(4)))
	}

	if r.scope.TopPorts != nil {
		options = append(options, nmap.WithMostCommonPorts(*r.scope.TopPorts))
	}

	if r.scope.ICMPEcho != nil && *r.scope.ICMPEcho {
		options = append(options, nmap.WithICMPEchoDiscovery())
	}

	if hasIPv6Targets && ((r.scope.ICMPTimestamp != nil && *r.scope.ICMPTimestamp) || (r.scope.ICMPNetMask != nil && *r.scope.ICMPNetMask)) {
		r.logger.Warn("icmp_timestamp and icmp_netmask are IPv4 pings; the IPv6 scan runs without them",
			"policy", policyName)
	}

	if r.scope.SkipHost != nil && *r.scope.SkipHost {
		options = append(options, nmap.WithSkipHostDiscovery())
	}

	hasOtherScans := false
	selectedTCPScan := ""
	if len(r.scope.ScanTypes) > 0 {
		privilegedScans := map[string]func() nmap.Option{
			"udp":              nmap.WithUDPScan,
			"sctp_init":        nmap.WithSCTPInitScan,
			"sctp_cookie_echo": nmap.WithSCTPCookieEchoScan,
			"ip_protocol":      nmap.WithIPProtocolScan,
		}

		tcpScans := map[string]func() nmap.Option{
			"connect": nmap.WithConnectScan,
			"syn":     nmap.WithSYNScan,
			"ack":     nmap.WithACKScan,
			"window":  nmap.WithWindowScan,
			"null":    nmap.WithTCPNullScan,
			"fin":     nmap.WithTCPFINScan,
			"xmas":    nmap.WithTCPXmasScan,
			"maimon":  nmap.WithMaimonScan,
		}

		for _, scanType := range r.scope.ScanTypes {
			if fn, exists := tcpScans[scanType]; exists {
				if selectedTCPScan == "" { // Pick only one TCP scan
					options = append(options, fn())
					selectedTCPScan = scanType
					if scanType != "connect" {
						hasOtherScans = true
					}
				} else {
					r.logger.Warn("skipping additional TCP scan due to conflict", "skipped_scan", scanType,
						"selected_scan", selectedTCPScan, "policy", policyName)
				}
			} else if fn, exists := privilegedScans[scanType]; exists {
				options = append(options, fn())
				hasOtherScans = true
			}
		}

		if hasOtherScans {
			options = append(options, nmap.WithPrivileged())
		}
	}

	if r.scope.MaxRetries != nil {
		options = append(options, nmap.WithMaxRetries(*r.scope.MaxRetries))
	}

	if r.scope.PingScan != nil && *r.scope.PingScan {
		if hasOtherScans || selectedTCPScan != "" {
			r.logger.Warn("skipping ping scan because it is not valid with any other scan types",
				"policy", policyName)
		} else {
			options = append(options, nmap.WithPingScan())
		}
	}

	return options
}

// familyHost is a host nmap found, and whether its scan was the IPv6 one.
type familyHost struct {
	nmap.Host
	ipv6 bool
}

// defaultMask is the mask an address gets when no subnet target gives it one.
func (r *Runner) defaultMask(ipv6 bool) string {
	if ipv6 {
		if m := r.config.Defaults.IPv6NetworkMask; m != nil {
			return fmt.Sprintf("/%d", *m)
		}
		return "/128"
	}
	if m := r.config.Defaults.NetworkMask; m != nil && *m > 0 {
		return fmt.Sprintf("/%d", *m)
	}
	return "/32"
}

// scan runs nmap over targets, with -6 when ipv6 is set, and returns the hosts
// it found. On failure it returns the failure's metric reason too.
func (r *Runner) scan(ctx context.Context, policyName string, options []nmap.Option, targets []string, ipv6 bool) ([]nmap.Host, string, error) {
	options = slices.Clone(options)
	if ipv6 {
		options = append(options, nmap.WithIPv6Scanning())
	} else {
		if r.scope.ICMPTimestamp != nil && *r.scope.ICMPTimestamp {
			options = append(options, nmap.WithICMPTimestampDiscovery())
		}
		if r.scope.ICMPNetMask != nil && *r.scope.ICMPNetMask {
			options = append(options, nmap.WithICMPNetMaskDiscovery())
		}
	}
	options = append(options, nmap.WithNonInteractive(), nmap.WithTargets(targets...))

	scanner, err := nmap.NewScanner(ctx, options...)
	if err != nil {
		r.logger.Error("error creating scanner", "error", err, "policy", policyName)
		return nil, setupFailureReason(err), err
	}
	r.logger.Info("running scanner", "targets", targets, "policy", policyName)
	result, warnings, err := scanner.Run()
	if warnings != nil && len(*warnings) > 0 {
		r.logger.Warn("run finished with warnings", "warnings", fmt.Sprintf("%v", *warnings), "targets", targets, "policy", policyName)
	}
	if r.ctx.Err() != nil {
		return nil, "", err
	}
	if err != nil {
		reason := scanFailureReason(ctx, err)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
			r.logger.Warn("nmap scan timed out; consider increasing policy timeout",
				"timeout", r.timeout,
				"policy", policyName,
			)
			err = fmt.Errorf("nmap scan timed out after %s: %w", r.timeout, err)
		}
		r.logger.Error("error running scanner", "error", err, "policy", policyName)
		return nil, reason, err
	}
	return result.Hosts, "", nil
}

// Start starts the policy runner
func (r *Runner) Start() {
	if rMetric := metrics.GetActivePolicies(); rMetric != nil {
		rMetric.Add(r.ctx, 1)
	}
	r.scheduler.Start()
}

// Stop stops the policy runner. It cancels first, which kills a running nmap
// scan; the scheduler can only wait for one. Once Stop returns the policy
// sends nothing: an ingest the wait gave up on is cancelled. The policy leaves
// the active count and the scheduler shuts down even when that wait overruns.
func (r *Runner) Stop() error {
	r.cancel()
	if rMetric := metrics.GetActivePolicies(); rMetric != nil {
		rMetric.Add(r.ctx, -1)
	}
	err := r.scheduler.StopJobs()
	r.cancelIngest()
	return errors.Join(err, r.scheduler.Shutdown())
}

// ipAddressEntity builds the IP address entity for one scanned host.
func (r *Runner) ipAddressEntity(host nmap.Host, ipAddr, addr, policyName string) (*diode.IPAddress, hostnameOutcome) {
	ip := &diode.IPAddress{
		Address: diode.String(ipAddr),
	}
	if r.config.Defaults.Description != "" {
		ip.Description = diode.String(r.config.Defaults.Description)
	}
	hasComments := false
	if r.config.Defaults.Comments != "" {
		hasComments = true
		ip.Comments = diode.String(r.config.Defaults.Comments)
	}
	if vrf := diodeVrf(r.config.Defaults); vrf != nil {
		ip.Vrf = vrf
	}
	if tenant := diodeTenant(r.config.Defaults.Tenant); tenant != nil {
		ip.Tenant = tenant
	}
	if r.config.Defaults.Role != "" {
		ip.Role = diode.String(r.config.Defaults.Role)
	}
	if len(r.config.Defaults.Tags) > 0 {
		var tags []*diode.Tag
		for _, tag := range r.config.Defaults.Tags {
			tags = append(tags, &diode.Tag{Name: diode.String(tag)})
		}
		ip.Tags = tags
	}

	record := recordInComments
	switch {
	case hasComments:
		record = policyComments
	case !r.config.Options.ScanMetadataEmissionEnabled():
		record = scanMetadataOff
	}
	outcome, recordedHostnames := r.applyHostname(ip, host.Hostnames, addr, policyName, record)

	if record == recordInComments {
		metadata := config.HostMetadata{Hostnames: recordedHostnames, OS: osGuess(host.OS)}

		for _, hostAddr := range host.Addresses {
			if hostAddr.AddrType == "mac" {
				metadata.MACAddress = hostAddr.Addr
				metadata.MACVendor = hostAddr.Vendor
				break
			}
		}

		if host.ExtraPorts != nil {
			metadata.ExtraPorts = make([]config.ExtraPort, len(host.ExtraPorts))
			for i, extraPort := range host.ExtraPorts {
				metadata.ExtraPorts[i] = config.ExtraPort{
					State: extraPort.State,
					Count: extraPort.Count,
				}
			}
		}
		if host.Ports != nil {
			metadata.Ports = make([]config.Port, len(host.Ports))
			for i, port := range host.Ports {
				metadata.Ports[i] = config.Port{
					Number:   int(port.ID),
					Protocol: port.Protocol,
					Service:  port.Service.Name,
					State:    port.State.State,
				}
			}
		}
		data, err := json.Marshal(&metadata)
		if err != nil {
			r.logger.Error("error marshalling metadata", "error", err, "policy", policyName)
		} else {
			ip.Comments = diode.String(string(data))
		}
	}
	return ip, outcome
}
