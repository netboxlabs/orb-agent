package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-co-op/gocron/v2"
	"github.com/gosnmp/gosnmp"
	"go.opentelemetry.io/otel/attribute"

	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/collector"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/config"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/snmp"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/targets"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/traps"
)

// Define a custom type for the context key
type contextKey string

// Define the policy key
const (
	policyKey          contextKey = "policy"
	defaultSNMPTimeout            = 5 * time.Second
	// maxPolicySeconds bounds every duration a policy states in seconds. It is
	// config.MaxDurationSeconds rather than a number of its own: the same
	// multiply by time.Second wraps wherever this backend turns seconds into a
	// duration, so one bound covers the policy fields and the export period
	// flag alike, with the reasoning for the year stated once beside it.
	maxPolicySeconds = config.MaxDurationSeconds
	// maxPolicyRetries bounds the retry count a policy may state. It is not a
	// duration bound: gosnmp begins every request with a slice of retries+1
	// request IDs, so the raw number is an allocation size the policy chooses.
	// A few billion is a valid capacity of several gigabytes and exhausts the
	// process on the first scheduled collection, and near MaxInt the addition
	// wraps to a capacity the runtime rejects.
	//
	// Ten is the ceiling because a retry answers loss of a single UDP exchange
	// and the chance of losing every attempt in a row falls off geometrically:
	// gosnmp's own default is three and net-snmp's is five, so ten is already
	// past what any device needs. It is also past what an interval can spend,
	// since each attempt costs a full snmp_timeout and ten of them at the
	// five second default fill a minute. Whether a given policy's retries fit
	// its own metrics_interval stays a warning rather than a bound, because
	// that depends on all three fields and the sequence is only reached
	// against a device that never answers.
	maxPolicyRetries = 10
	// firstPollStep and firstPollSpread bound how a policy's first polls are
	// spread; see firstPollOffset.
	firstPollStep   = 10 * time.Millisecond
	firstPollSpread = 10 * time.Second
)

// firstPollOffset is how long after a policy starts the target at index i of n
// first polls. The first target polls at once, so a policy's first values leave
// one export period after it is applied or edited rather than one interval
// later. The rest follow 10ms apart, closer when needed to fit a policy of more
// than 1,000 targets into 10 seconds and every policy into one interval, so a
// large policy does not open every session in the same instant. A target keeps
// its offset afterwards: gocron schedules each later run from the one before.
func firstPollOffset(i, n int, interval time.Duration) time.Duration {
	window := min(time.Duration(n)*firstPollStep, firstPollSpread, interval)
	return window * time.Duration(i) / time.Duration(n)
}

// Collector is the slice of the metrics collector a runner drives. Naming it
// here keeps the runner's dependency narrow and the policy lifecycle testable.
type Collector interface {
	CollectTarget(ctx context.Context, target config.Target, auth *config.Authentication, policyName string, dial collector.DialOptions) error
	ForgetPolicy(policyName string)
	// RegisterPolicy registers what the collector writes about a policy
	// whether or not it polls: its count of failed exports. ForgetPolicy
	// takes it back.
	RegisterPolicy(policyName string)
	// TrapNames is the trap definitions of the profile set the collector
	// polls with, which the runner registers with its trap claims.
	TrapNames() map[string]string
	// ProfileAttribute reports whether the profile set exports an attribute
	// key collides with, as written or in Prometheus, and names that
	// attribute and the first profile that exports it.
	ProfileAttribute(key string) (name, profile string, ok bool)
}

// Runner represents the policy runner for SNMP metrics collection
type Runner struct {
	scheduler gocron.Scheduler
	// ctx bounds every collection this runner starts, and cancel ends them.
	// The scheduler's own job context is not enough: gocron can wait for a
	// running job but cannot cut it short, so a collection that outlasts its
	// stop timeout would go on writing after the policy was forgotten.
	ctx              context.Context
	cancel           context.CancelFunc
	name             string
	metricsCollector Collector
	trapLease        TrapLease
	metricsInterval  time.Duration
	snmpTimeout      time.Duration
	retries          int
	config           config.PolicyConfig
	scope            config.Scope
	logger           *slog.Logger
	mu               sync.RWMutex
	lastErr          error
	lastErrAt        time.Time
	targetErrs       map[targetKey]error // keyed by newTargetKey; initialized in NewRunner
	// targets are the devices Start schedules a metrics job for.
	targets []config.Target
}

// NewRunner returns a new policy runner.
// metricsCollector is the shared collector for this policy's profiles directory —
// created once by the Manager and reused across all policies using the same dir.
func NewRunner(ctx context.Context, logger *slog.Logger, name string, policy config.Policy, metricsCollector Collector, pool TrapPool) (*Runner, error) {
	polls := policy.Config.MetricsInterval != nil
	if !polls && policy.Scope.Traps == nil {
		return nil, errors.New("policy has neither metrics_interval nor scope.traps: nothing to do")
	}
	// A trap-only policy has no scheduler at all. Every use of it below and in
	// Start and Stop is guarded on nil rather than on a second flag, so the
	// field is the one source of truth.
	var s gocron.Scheduler
	if polls {
		var err error
		s, err = gocron.NewScheduler()
		if err != nil {
			return nil, err
		}
	}

	runCtx, cancel := context.WithCancel(context.WithValue(ctx, policyKey, name))
	// Every path out of here but the last one drops the runner, so its context
	// would otherwise stay attached to the manager's for the life of the
	// process.
	built := false
	var lease TrapLease
	defer func() {
		if !built {
			if lease != nil {
				lease.Release()
			}
			// gocron starts a goroutine in NewScheduler, before any job is
			// added and before Start is called, so a rejected policy that
			// only cancelled its context would strand one for the life of
			// the process.
			if s != nil {
				_ = s.Shutdown()
			}
			cancel()
		}
	}()

	runner := &Runner{
		scheduler:        s,
		logger:           logger,
		name:             name,
		metricsCollector: metricsCollector,
		config:           policy.Config,
		scope:            policy.Scope,
		ctx:              runCtx,
		cancel:           cancel,
		targetErrs:       make(map[targetKey]error),
	}

	if polls {
		if *policy.Config.MetricsInterval <= 0 {
			return nil, fmt.Errorf("metrics_interval must be a positive integer")
		}
		// Bounded before the multiply rather than after it: seconds past the
		// bound wrap to a small duration, and every check below would then
		// compare the wrapped values and pass. Guarded here as well as in
		// validatePolicy so a direct NewRunner call cannot slip past.
		if *policy.Config.MetricsInterval > maxPolicySeconds {
			return nil, fmt.Errorf("metrics_interval must be at most %d seconds", maxPolicySeconds)
		}
		runner.metricsInterval = time.Duration(*policy.Config.MetricsInterval) * time.Second
	}

	if policy.Config.SNMPTimeout > maxPolicySeconds {
		return nil, fmt.Errorf("snmp_timeout must be at most %d seconds", maxPolicySeconds)
	}
	runner.snmpTimeout = time.Duration(policy.Config.SNMPTimeout) * time.Second
	if runner.snmpTimeout <= 0 {
		runner.snmpTimeout = defaultSNMPTimeout
	}
	// Bounded before the dial options are built: the count is handed to gosnmp
	// unchanged and it sizes an allocation with it. Guarded here as well as in
	// validatePolicy so a direct NewRunner call cannot slip past.
	if policy.Config.Retries > maxPolicyRetries {
		return nil, fmt.Errorf("retries must be at most %d", maxPolicyRetries)
	}
	runner.retries = policy.Config.Retries
	if runner.retries < 0 {
		runner.retries = 0
	}
	if polls {
		// A single attempt that fills the interval can never produce a
		// sample: the run's deadline expires at or before the first request
		// returns. That is rejected, matching snmp-discovery.
		if runner.snmpTimeout >= runner.metricsInterval {
			return nil, fmt.Errorf("snmp_timeout (%s) must be less than metrics_interval (%s)", runner.snmpTimeout, runner.metricsInterval)
		}
		// Retries raise the ceiling for one request to snmp_timeout times
		// retries+1, but that ceiling is only reached against a device that
		// never answers. Warning rather than rejecting keeps a policy that
		// collects normally from being refused for its worst case.
		//
		// Attempts are capped at what the interval holds, which is a
		// different bound from maxPolicyRetries: that one refuses a count the
		// client would allocate on, this one reports the ceiling the run's
		// deadline actually permits rather than the one the policy asked for.
		attempts := min(int64(runner.retries)+1, int64(runner.metricsInterval/runner.snmpTimeout)+1)
		if ceiling := time.Duration(attempts) * runner.snmpTimeout; ceiling >= runner.metricsInterval {
			logger.Warn("SNMP retries can exceed the collection interval, a run against an unresponsive device will be cut short",
				"policy", config.SanitizeLogValue(name),
				"snmp_timeout", runner.snmpTimeout, "retries", runner.retries,
				"request_ceiling", ceiling, "metrics_interval", runner.metricsInterval)
		}
	}

	// Charged over the whole policy before any target is expanded, since
	// expanding one allocates its whole address list up front. Guarded here as
	// well as in validatePolicy so a direct NewRunner call cannot slip past.
	if err := checkPolicyExpansion(runner.scope.Targets); err != nil {
		return nil, err
	}

	// The attributes are checked here as well as in validatePolicy so a
	// direct NewRunner call cannot slip past, and checked against the profile
	// set only here: the set is the collector's, which a policy only has once
	// it starts. A trap-only policy polls no profile, and its trap series
	// carry no profile attribute, so it is not checked against the set.
	if err := validateAttributes(runner.scope); err != nil {
		return nil, fmt.Errorf("%s: invalid policy: %w", name, err)
	}
	if polls {
		if err := checkProfileAttributes(name, runner.scope, metricsCollector); err != nil {
			return nil, err
		}
	}

	expanded, collapsed, err := runner.expandTargets()
	if err != nil {
		return nil, err
	}
	// One line per policy rather than one per duplicate: two overlapping
	// prefixes can collapse tens of thousands of addresses.
	if collapsed > 0 {
		logger.Info("Policy names the same device more than once, collapsing the repeats",
			"policy", config.SanitizeLogValue(name), "collapsed", collapsed, "devices", len(expanded))
	}

	if policy.Scope.Traps != nil {
		// Guarded here as well as in validatePolicy so a direct NewRunner call
		// cannot slip past, the same way the interval, the timeout and the
		// retry count are.
		if err := validateTrapListen(policy.Scope.Traps.Listen); err != nil {
			return nil, err
		}
		if pool == nil {
			return nil, errors.New("policy declares scope.traps but this backend has no trap pool")
		}
		devices := trapDevices(runner, expanded)
		if len(devices) == 0 {
			// Hostname targets carry no address to match a source against,
			// so a policy made only of them holds the socket and receives
			// nothing it can attribute.
			logger.Warn("Policy receives traps but none of its targets is an address, every trap it receives will be dropped as unknown_source",
				"policy", config.SanitizeLogValue(name), "listen", config.SanitizeLogValue(policy.Scope.Traps.Listen))
		}
		var names map[string]string
		if metricsCollector != nil {
			names = metricsCollector.TrapNames()
		}
		lease, err = pool.Acquire(policy.Scope.Traps.Listen, name, devices, names)
		if err != nil {
			return nil, err
		}
		runner.trapLease = lease
	}

	// Each target gets its metrics job in Start, once the scheduler runs.
	if polls {
		runner.targets = expanded
	}

	built = true
	return runner, nil
}

// scheduleMetrics adds the target's polling job, first run at first. A first
// run due within grace starts immediately instead: gocron refuses a start time
// that has passed when the job is added, and newer releases move one that
// passes before the scheduler reads it to one interval later.
func (r *Runner) scheduleMetrics(s gocron.Scheduler, t config.Target, first time.Time, grace time.Duration) error {
	add := func(start gocron.StartAtOption) error {
		_, err := s.NewJob(gocron.DurationJob(r.metricsInterval), gocron.NewTask(r.runMetrics, t),
			gocron.WithSingletonMode(gocron.LimitModeReschedule), gocron.WithStartAt(start))
		return err
	}
	if time.Until(first) < grace {
		return add(gocron.WithStartImmediately())
	}
	err := add(gocron.WithStartDateTime(first))
	if errors.Is(err, gocron.ErrWithStartDateTimePast) {
		return add(gocron.WithStartImmediately())
	}
	return err
}

// expandTargets expands the policy's scope into the devices this runner polls,
// one job each, and reports how many repeats it dropped.
//
// Two entries expanding to the same identity are one device. A prefix and an
// address inside it, or two overlapping prefixes, produce that repeat, and
// gocron's singleton mode bounds one job rather than one identity, so the
// repeat's job runs concurrently with the first's: a failed run erases the
// observations a successful one wrote, through forgetDevice, and a successful
// run clears the other's recorded error.
//
// The repeat is collapsed rather than refused. This package refuses a
// configuration with no working reading at all, a blank host or an SNMP
// timeout that fills the interval, but a prefix plus a member address says one
// unambiguous thing about that address. The identity is exactly what
// everything downstream keys on, so the two entries carry nothing to tell
// apart, and an operator wanting two entries for one endpoint gives them
// different IDs or context names, which the identity keeps.
//
// The identity is targetKey, the key this runner already records errors under,
// so it cannot drift from the host, port, NetBox ID and SNMP context that
// deviceKey is built from.
//
// Each device carries its entry's attributes laid over the scope's, rendered
// once for the entry and shared by every device it expands to: a prefix's
// devices would otherwise each hold a copy, in the collection and in the trap
// claims. Two entries collapsing into one device must agree on them, or the
// policy is refused: the repeat is dropped, and with it whatever it said
// about the device.
//
// checkPolicyExpansion charges the policy budget before this runs, against the
// notation rather than the collapsed result. Charging it afterwards would let
// a policy name one span as two overlapping prefixes and pay for one, and the
// allocation the budget bounds happens inside targets.Expand, before a repeat
// can be seen.
func (r *Runner) expandTargets() ([]config.Target, int, error) {
	var out []config.Target
	// seen holds the entry each device was first expanded from, and rendered
	// each entry's attributes.
	seen := make(map[targetKey]int)
	rendered := make([][]attribute.KeyValue, len(r.scope.Targets))
	collapsed := 0
	for i, entry := range r.scope.Targets {
		// Skipping the target instead would leave a policy with no job for it,
		// and a policy whose targets are all unexpandable would start with no
		// jobs at all and be reported as running while collecting nothing.
		expandedIPs, err := targets.Expand(entry.Host)
		if err != nil {
			return nil, 0, fmt.Errorf("expanding target %s: %w", entry.Host, err)
		}
		attrs := config.MergeAttributes(r.scope.Attributes, entry.Attributes)
		// Clipped, so a caller appending to it allocates rather than writing
		// into the slice the entry's other devices share.
		rendered[i] = slices.Clip(attrs.KeyValues())
		for _, ip := range expandedIPs {
			t := config.Target{
				Host:               ip,
				Port:               entry.Port,
				ID:                 entry.ID,
				Authentication:     entry.Authentication,
				Attributes:         attrs,
				RenderedAttributes: rendered[i],
			}
			if t.Port == 0 {
				t.Port = SNMPDefaultPort
			}
			// Keyed after the port default, so an entry leaving the port unset
			// and one naming 161 are the one endpoint they reach as.
			key := newTargetKey(t, r.resolveTargetAuthentication(t))
			if first, dup := seen[key]; dup {
				if !slices.Equal(rendered[first], rendered[i]) {
					return nil, 0, fmt.Errorf("%s: invalid policy: targets %s and %s both name %s with different attributes; give the device one set of attributes, or the entries different ids",
						r.name, r.scope.Targets[first].Host, entry.Host, key)
				}
				collapsed++
				continue
			}
			seen[key] = i
			out = append(out, t)
		}
	}
	return out, collapsed, nil
}

// resolveTargetAuthentication returns the authentication to use for a target.
// Uses target-level auth if available, otherwise falls back to scope-level auth.
func (r *Runner) resolveTargetAuthentication(target config.Target) *config.Authentication {
	if target.Authentication != nil {
		return target.Authentication
	}
	return &r.scope.Authentication
}

// runMetrics collects SNMP operational metrics from a target using its matched profile.
func (r *Runner) runMetrics(target config.Target) {
	policyName := r.name
	r.logger.Debug("Running SNMP metrics collection", "host", config.SanitizeLogValue(target.Host), "policy", config.SanitizeLogValue(policyName))
	ctx, cancel := context.WithTimeout(r.ctx, r.metricsInterval)
	defer cancel()
	auth := r.resolveTargetAuthentication(target)
	key := newTargetKey(target, auth)
	dial := collector.DialOptions{Timeout: r.snmpTimeout, Retries: r.retries}
	if err := r.metricsCollector.CollectTarget(ctx, target, auth, policyName, dial); err != nil {
		err = credentialRefusal(err)
		r.logger.Warn("SNMP metrics collection failed", "host", config.SanitizeLogValue(target.Host), "policy", config.SanitizeLogValue(policyName), "error", err)
		r.setTargetError(key, err)
	} else {
		r.clearTargetError(key)
	}
}

// credentialRefusal names an SNMPv3 credential the device refused as one.
// A device answers a request whose user, authentication or security level it
// does not accept with a report PDU, which the client returns as one of these
// errors (snmp.Client.Walk reads the report gosnmp discards), so the poller
// can tell a refused credential from a device that does not answer, which
// times out. (A wrong SNMPv1/v2c community gets no answer at all, so it stays
// a timeout.)
//
// A wrong privacy passphrase gets no report either: the device cannot read
// what it decrypts, and drops it. The client tells that timeout from a device
// that is not there by the device's answer to engine discovery
// (snmp.NoAnswerAfterDiscoveryError), and the text then says what to check
// without calling it a refusal, which it may not be. A decryption error is
// reported only for a request the device cannot decrypt at all.
//
// The text names the setting to check, and no value: gosnmp's errors carry
// none, and neither does what is added here. Any other error is returned as
// it is.
func credentialRefusal(err error) error {
	var silent *snmp.NoAnswerAfterDiscoveryError
	if errors.As(err, &silent) {
		return fmt.Errorf("the device answered SNMPv3 discovery but not the request (check the priv_protocol and priv_passphrase): %w", err)
	}
	var check string
	switch {
	case errors.Is(err, gosnmp.ErrUnknownUsername):
		check = "the device does not know the username"
	case errors.Is(err, gosnmp.ErrWrongDigest):
		check = "check the auth_protocol and auth_passphrase"
	case errors.Is(err, gosnmp.ErrDecryption):
		check = "check the priv_protocol and priv_passphrase"
	case errors.Is(err, gosnmp.ErrUnknownSecurityLevel):
		check = "the device does not accept the security_level for the username"
	default:
		return err
	}
	return fmt.Errorf("the device refused the SNMPv3 credential (%s): %w", check, err)
}

// targetKey names one entry of a policy's scope. Host and port alone do not: a
// policy may name the same endpoint more than once, and two such entries are
// told apart by their NetBox ID and by their SNMPv3 context name, the same
// dimensions the collector keys its observations by. Without them a healthy
// entry would clear a failing one's error and the policy would report itself
// healthy while half its targets were unreachable.
//
// A comparable struct rather than the fields joined into a string. Every field
// arrives over the API unrestricted, so any joined form has a pair of values
// that produces one key: an ID of "a context=b" with no context name against an
// ID of "a" with a context name of "b". This key is both the error map's key
// and the identity expandTargets collapses repeats on, so a collision there
// drops a target the operator asked for and it is never polled.
type targetKey struct {
	host    string
	port    uint16
	id      string
	context string
}

// newTargetKey builds the key for a target under the authentication resolved
// for it. Credentials are left out: the collector keys its observations the
// same way, and a secret has no exported attribute to carry it.
func newTargetKey(target config.Target, auth *config.Authentication) targetKey {
	key := targetKey{host: target.Host, port: target.Port, id: target.ID}
	if auth != nil {
		key.context = auth.ContextName
	}
	return key
}

// String renders the key for the status error message. Two distinct keys can
// render alike, which is why the map holds the struct: nothing parses this back.
func (k targetKey) String() string {
	s := fmt.Sprintf("%s:%d", k.host, k.port)
	if k.id != "" {
		s += " id=" + k.id
	}
	if k.context != "" {
		s += " context=" + k.context
	}
	return s
}

// setTargetError records an error for a specific target. Protected by r.mu.
func (r *Runner) setTargetError(target targetKey, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.targetErrs[target] = err
	r.lastErrAt = time.Now()
	r.lastErr = r.buildCombinedError()
}

// clearTargetError removes the error for a specific target.
// If all targets recover, clears lastErr and resets lastErrAt.
// Note: on partial recovery (some targets still failing), lastErrAt is NOT
// updated: it continues to reflect when errors were first recorded, not when
// the set last changed.
func (r *Runner) clearTargetError(target targetKey) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.targetErrs, target)
	if len(r.targetErrs) == 0 {
		r.lastErr = nil
		r.lastErrAt = time.Time{} // reset stale timestamp when all targets recover
	} else {
		r.lastErr = r.buildCombinedError()
	}
}

// GetLastError returns when the combined error was last set and the combined error
// across all failing targets. Returns nil error when all targets are healthy.
func (r *Runner) GetLastError() (time.Time, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastErrAt, r.lastErr
}

// buildCombinedError builds a combined error string from all failing targets.
// MUST be called with r.mu held.
func (r *Runner) buildCombinedError() error {
	if len(r.targetErrs) == 0 {
		return nil
	}
	msgs := make([]string, 0, len(r.targetErrs))
	for target, err := range r.targetErrs {
		msgs = append(msgs, target.String()+": "+err.Error())
	}
	return fmt.Errorf("metrics collection failed: %s", strings.Join(msgs, "; "))
}

// Start starts the policy runner. Each target's first poll is set from the
// moment the scheduler starts rather than from when the runner was built:
// building a large policy takes long enough for those times to pass, and newer
// gocron releases move a start time that has passed to one interval later. An
// error leaves the runner for the caller to Stop.
func (r *Runner) Start() error {
	r.logger.Info("Starting policy runner", "policy", config.SanitizeLogValue(r.name), "polls", r.scheduler != nil)
	// Before the scheduler is looked at: a trap-only policy has none, and
	// its failed exports are counted all the same.
	if r.metricsCollector != nil {
		r.metricsCollector.RegisterPolicy(r.name)
	}
	if r.scheduler == nil {
		return nil
	}
	r.scheduler.Start()
	// Half the gap between two first polls: a target is pulled forward to start
	// immediately only when it is that close to due, so it does not land on the
	// one before it, however closely a large policy packs them.
	grace := firstPollOffset(1, len(r.targets), r.metricsInterval) / 2
	start := time.Now()
	for i, t := range r.targets {
		first := start.Add(firstPollOffset(i, len(r.targets), r.metricsInterval))
		if err := r.scheduleMetrics(r.scheduler, t, first, grace); err != nil {
			return fmt.Errorf("scheduling metrics job for %s: %w", t.Host, err)
		}
	}
	return nil
}

// Stop stops the policy runner and drops the collector state it owns, so a
// deleted policy stops exporting instead of repeating its last observations
// for the life of the process.
//
// The order matters. Cancelling first ends a collection that is already
// running, which is the only thing that can: the scheduler can wait for one but
// not cut it short. StopJobs then has a wait it can finish, and it comes before
// the state is dropped so a run is not still writing when the drop happens.
// Shutdown runs whatever StopJobs reported, rather than leaving the scheduler
// behind when a job overran. ForgetPolicy and the trap release come last and
// outside the scheduler guard, so the policy stops exporting either kind of
// series even if the scheduler did not unwind cleanly.
//
// The release lives here, at the end of Stop, rather than in the manager
// after Stop returns, because the manager holds the stopping policy's name
// reservation for exactly as long as Stop runs. A same-name replacement
// therefore cannot start and acquire until the release has already
// happened, so it cannot have its own lease erased by the outgoing
// runner's.
//
// A trap-only runner has no scheduler, so the shutdown is skipped. Its only
// collector state is the count of failed exports Start registered, which
// ForgetPolicy takes back as it does a polling policy's.
func (r *Runner) Stop() error {
	r.cancel()
	var err error
	if r.scheduler != nil {
		err = r.scheduler.StopJobs()
		err = errors.Join(err, r.scheduler.Shutdown())
	}
	if r.metricsCollector != nil {
		r.metricsCollector.ForgetPolicy(r.name)
	}
	if r.trapLease != nil {
		r.trapLease.Release()
	}
	return err
}

// trapDevices is the address each expanded target names, with the v3 user the
// target is polled with, so the receiver authenticates a trap from that
// device with that credential and no other, and with the target's
// attributes, which its received series carry. A target that is a hostname
// rather than an address has none and is skipped; the README says such a
// target does not receive traps in this phase.
func trapDevices(r *Runner, targets []config.Target) []traps.Device {
	out := make([]traps.Device, 0, len(targets))
	for _, t := range targets {
		addr, err := netip.ParseAddr(t.Host)
		if err != nil {
			continue
		}
		d := traps.Device{Policy: r.name, Addr: addr, Attributes: t.AttributeKeyValues()}
		if auth := r.resolveTargetAuthentication(t); auth != nil && normalizeProtocolVersion(auth.ProtocolVersion) == "SNMPv3" {
			d.User = &traps.V3User{
				Username:       auth.Username,
				AuthProtocol:   auth.AuthProtocol,
				AuthPassphrase: auth.AuthPassphrase,
				PrivProtocol:   auth.PrivProtocol,
				PrivPassphrase: auth.PrivPassphrase,
			}
		}
		out = append(out, d)
	}
	return out
}
