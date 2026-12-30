package policy

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/collector"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/config"
	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/traps"
)

// spyCollector records the policy names it was told to register and to
// forget.
type spyCollector struct {
	mu        sync.Mutex
	started   []string
	forgot    []string
	dials     []collector.DialOptions
	trapNames map[string]string
}

func (s *spyCollector) CollectTarget(_ context.Context, _ config.Target, _ *config.Authentication, _ string, dial collector.DialOptions) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dials = append(s.dials, dial)
	return nil
}

// trapNames is what TrapNames returns, standing in for a profile set.
func (s *spyCollector) TrapNames() map[string]string { return s.trapNames }

func (s *spyCollector) ProfileAttribute(string) (name, profile string, ok bool) { return "", "", false }

func (s *spyCollector) ForgetPolicy(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgot = append(s.forgot, name)
}

func (s *spyCollector) dialed() []collector.DialOptions {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]collector.DialOptions(nil), s.dials...)
}

func (s *spyCollector) RegisterPolicy(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.started = append(s.started, name)
}

func (s *spyCollector) registered() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.started...)
}

func (s *spyCollector) forgotten() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.forgot...)
}

func TestRunnerStop_ForgetsCollectorState(t *testing.T) {
	spy := &spyCollector{}
	r, err := NewRunner(context.Background(), testLogger, "p1", minimalPolicy(v2cAuth()), spy, nil)
	require.NoError(t, err)
	require.NoError(t, r.Stop())
	assert.Equal(t, []string{"p1"}, spy.forgotten())
}

func TestStopPolicy_ForgetsCollectorState(t *testing.T) {
	spy := &spyCollector{}
	m := newTestManager()
	r, err := NewRunner(m.ctx, testLogger, "p1", minimalPolicy(v2cAuth()), spy, nil)
	require.NoError(t, err)
	m.policies["p1"] = r

	require.NoError(t, m.StopPolicy("p1"))
	assert.Equal(t, []string{"p1"}, spy.forgotten())
	assert.False(t, m.HasPolicy("p1"))
}

func TestManagerStop_ForgetsEveryPolicy(t *testing.T) {
	spy := &spyCollector{}
	m := newTestManager()
	for _, name := range []string{"p1", "p2"} {
		r, err := NewRunner(m.ctx, testLogger, name, minimalPolicy(v2cAuth()), spy, nil)
		require.NoError(t, err)
		m.policies[name] = r
	}

	require.NoError(t, m.Stop())
	assert.ElementsMatch(t, []string{"p1", "p2"}, spy.forgotten())
}

// ---------------------------------------------------------------------------
// Per-policy snmp_timeout and retries
// ---------------------------------------------------------------------------

func policyWithDial(intervalSec, timeoutSec, retries int) config.Policy {
	pol := minimalPolicy(v2cAuth())
	pol.Config.MetricsInterval = &intervalSec
	pol.Config.SNMPTimeout = timeoutSec
	pol.Config.Retries = retries
	return pol
}

func TestNewRunner_DerivesDialSettingsFromPolicy(t *testing.T) {
	r, err := NewRunner(t.Context(), testLogger, "p1", policyWithDial(120, 12, 4), &spyCollector{}, nil)
	require.NoError(t, err)
	assert.Equal(t, 12*time.Second, r.snmpTimeout)
	assert.Equal(t, 4, r.retries)
}

func TestNewRunner_ZeroSNMPTimeoutFallsBackToDefault(t *testing.T) {
	r, err := NewRunner(t.Context(), testLogger, "p1", policyWithDial(60, 0, 0), &spyCollector{}, nil)
	require.NoError(t, err)
	assert.Equal(t, defaultSNMPTimeout, r.snmpTimeout)
	assert.Equal(t, 0, r.retries)
}

func TestNewRunner_RejectsTimeoutAtOrAboveInterval(t *testing.T) {
	// The run context is bounded by metrics_interval, so a dial allowed to take
	// the whole interval can never complete a collection.
	_, err := NewRunner(t.Context(), testLogger, "p1", policyWithDial(30, 30, 0), &spyCollector{}, nil)
	require.Error(t, err)
	assert.ErrorContains(t, err, "snmp_timeout")

	_, err = NewRunner(t.Context(), testLogger, "p1", policyWithDial(30, 45, 0), &spyCollector{}, nil)
	assert.Error(t, err)

	// The default applies before the comparison, so a short interval is caught
	// even when the policy never named a timeout.
	_, err = NewRunner(t.Context(), testLogger, "p1", policyWithDial(3, 0, 0), &spyCollector{}, nil)
	assert.Error(t, err)

	_, err = NewRunner(t.Context(), testLogger, "p1", policyWithDial(30, 29, 0), &spyCollector{}, nil)
	assert.NoError(t, err)
}

func TestRunMetrics_PassesDialSettingsToCollector(t *testing.T) {
	spy := &spyCollector{}
	r, err := NewRunner(t.Context(), testLogger, "p1", policyWithDial(120, 12, 4), spy, nil)
	require.NoError(t, err)

	r.runMetrics(config.Target{Host: "192.168.1.1", Port: 161})
	require.Len(t, spy.dials, 1)
	assert.Equal(t, collector.DialOptions{Timeout: 12 * time.Second, Retries: 4}, spy.dials[0])
}

func TestValidate_RejectsNegativeDialSettings(t *testing.T) {
	m := newTestManager()
	assert.ErrorContains(t, m.validatePolicy(policyWithDial(60, -1, 0)), "snmp_timeout")
	assert.ErrorContains(t, m.validatePolicy(policyWithDial(60, 0, -1)), "retries")
}

// ---------------------------------------------------------------------------
// Seconds that cannot be represented as a Duration
// ---------------------------------------------------------------------------

// Multiplying seconds by time.Second wraps above the representable range, and
// the wrapped value is small: 40423014371506394 seconds becomes about a
// microsecond. Every later check compares the wrapped durations, so an
// outsized interval reads as a valid tight one and the policy schedules a
// near-continuous collection.
func TestValidate_RejectsSecondsThatCannotBeADuration(t *testing.T) {
	m := newTestManager()
	assert.ErrorContains(t, m.validatePolicy(policyWithDial(40423014371506394, 5, 0)), "metrics_interval")
	assert.ErrorContains(t, m.validatePolicy(policyWithDial(maxPolicySeconds+1, 5, 0)), "metrics_interval")
	assert.ErrorContains(t, m.validatePolicy(policyWithDial(60, 20211507185753197, 0)), "snmp_timeout")
	assert.ErrorContains(t, m.validatePolicy(policyWithDial(60, maxPolicySeconds+1, 0)), "snmp_timeout")

	require.NoError(t, m.validatePolicy(policyWithDial(maxPolicySeconds, maxPolicySeconds, 0)),
		"the bound itself is accepted")
}

// NewRunner is where the multiply happens, and it is reachable without the
// API, so it carries the bound too.
func TestNewRunner_RejectsSecondsThatCannotBeADuration(t *testing.T) {
	_, err := NewRunner(t.Context(), testLogger, "p1", policyWithDial(40423014371506394, 5, 0), &spyCollector{}, nil)
	require.Error(t, err)
	assert.ErrorContains(t, err, "metrics_interval")

	_, err = NewRunner(t.Context(), testLogger, "p1", policyWithDial(maxPolicySeconds+1, 5, 0), &spyCollector{}, nil)
	require.Error(t, err)
	assert.ErrorContains(t, err, "metrics_interval")

	// The interval is sane, so only the timeout can be at fault, and it must be
	// named rather than reported as a timeout below a tiny interval.
	_, err = NewRunner(t.Context(), testLogger, "p1", policyWithDial(60, 20211507185753197, 0), &spyCollector{}, nil)
	require.Error(t, err)
	assert.ErrorContains(t, err, "snmp_timeout")

	_, err = NewRunner(t.Context(), testLogger, "p1", policyWithDial(60, maxPolicySeconds+1, 0), &spyCollector{}, nil)
	require.Error(t, err)
	assert.ErrorContains(t, err, "snmp_timeout")
}

// The bound is on the seconds, so what survives it converts faithfully: the
// durations the runner keeps are the ones the policy asked for, not a wrapped
// remainder.
func TestNewRunner_KeepsTheDurationsAtTheBound(t *testing.T) {
	r, err := NewRunner(t.Context(), testLogger, "p1", policyWithDial(maxPolicySeconds, maxPolicySeconds-1, 0), &spyCollector{}, nil)
	require.NoError(t, err)
	assert.Equal(t, maxPolicySeconds*time.Second, r.metricsInterval)
	assert.Equal(t, (maxPolicySeconds-1)*time.Second, r.snmpTimeout)
}

// The retry ceiling multiplies snmp_timeout by the capped attempt count. With
// the durations and the retry count all bounded that product stays inside the
// range, so the largest policy the bounds allow still reports the warning
// rather than wrapping past the comparison.
func TestNewRunner_RetryCeilingHoldsAtTheBound(t *testing.T) {
	var buf bytes.Buffer
	lg := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	_, err := NewRunner(t.Context(), lg, "p1", policyWithDial(maxPolicySeconds, maxPolicySeconds-1, maxPolicyRetries), &spyCollector{}, nil)
	require.NoError(t, err)
	assert.Contains(t, buf.String(), "SNMP retries can exceed the collection interval")
}

// ---------------------------------------------------------------------------
// One policy targeting one endpoint more than once
// ---------------------------------------------------------------------------

// failingCollector fails collection for the targets whose NetBox ID is listed.
type failingCollector struct {
	failIDs map[string]bool
}

func (f *failingCollector) CollectTarget(_ context.Context, target config.Target, _ *config.Authentication, _ string, _ collector.DialOptions) error {
	if f.failIDs[target.ID] {
		return errors.New("unreachable")
	}
	return nil
}

func (f *failingCollector) TrapNames() map[string]string { return nil }
func (f *failingCollector) ProfileAttribute(string) (name, profile string, ok bool) {
	return "", "", false
}

func (f *failingCollector) ForgetPolicy(string) {}

func (f *failingCollector) RegisterPolicy(string) {}

// TestRunMetrics_SameEndpointTwiceKeepsErrorsApart covers a policy that names
// one host and port twice. Keying the error set by host and port alone let a
// healthy entry clear the failing one's error, so the policy reported itself
// healthy while half its targets were unreachable.
func TestRunMetrics_SameEndpointTwiceKeepsErrorsApart(t *testing.T) {
	c := &failingCollector{failIDs: map[string]bool{"11": true}}
	r, err := NewRunner(t.Context(), testLogger, "p1", policyWithDial(60, 5, 0), c, nil)
	require.NoError(t, err)

	failing := config.Target{Host: "10.0.0.1", Port: 161, ID: "11"}
	healthy := config.Target{Host: "10.0.0.1", Port: 161, ID: "22"}

	r.runMetrics(failing)
	r.runMetrics(healthy)

	_, lastErr := r.GetLastError()
	require.Error(t, lastErr, "the healthy entry must not clear the failing one")
	assert.Contains(t, lastErr.Error(), "11")

	r.runMetrics(config.Target{Host: "10.0.0.1", Port: 161, ID: "11"})
	_, lastErr = r.GetLastError()
	assert.Error(t, lastErr, "the failing entry stays failing")
}

// TestRunMetrics_ContextNameDistinguishesErrorKeys covers two entries that share
// a host, port and NetBox ID and differ only by SNMPv3 context name.
func TestRunMetrics_ContextNameDistinguishesErrorKeys(t *testing.T) {
	target := config.Target{Host: "10.0.0.2", Port: 161, ID: "11"}
	a := &config.Authentication{ProtocolVersion: "SNMPv3", ContextName: "vlan-100"}
	b := &config.Authentication{ProtocolVersion: "SNMPv3", ContextName: "vlan-200"}

	assert.NotEqual(t, newTargetKey(target, a), newTargetKey(target, b))
	assert.Contains(t, newTargetKey(target, a).String(), "10.0.0.2:161")
}

// TestTargetKey_PlainTargetIsHostAndPort keeps the common key readable: a
// target with no NetBox ID and no context name is still just host and port.
func TestTargetKey_PlainTargetIsHostAndPort(t *testing.T) {
	target := config.Target{Host: "10.0.0.3", Port: 1161}
	assert.Equal(t, "10.0.0.3:1161", newTargetKey(target, &config.Authentication{ProtocolVersion: "SNMPv2c"}).String())
	assert.Equal(t, "10.0.0.3:1161", newTargetKey(target, nil).String())
}

// TestNewRunner_WarnsWhenRetriesCanExceedTheInterval separates the two cases.
// A single attempt that fills the interval can never produce a sample and is
// rejected. A retry sequence that reaches the interval only does so against a
// device that never answers, so it warns and the policy still starts.
func TestNewRunner_WarnsWhenRetriesCanExceedTheInterval(t *testing.T) {
	capture := func(pol config.Policy) (string, error) {
		var buf bytes.Buffer
		lg := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		_, err := NewRunner(t.Context(), lg, "p1", pol, &spyCollector{}, nil)
		return buf.String(), err
	}

	// Nine seconds, ten retries, a ten second interval: each attempt fits, the
	// sequence does not. Accepted with a warning.
	out, err := capture(policyWithDial(10, 9, 10))
	require.NoError(t, err)
	assert.Contains(t, out, "SNMP retries can exceed the collection interval")

	// Exactly at the interval warns too.
	out, err = capture(policyWithDial(60, 12, 4))
	require.NoError(t, err)
	assert.Contains(t, out, "SNMP retries can exceed the collection interval")

	// One retry short of the interval is silent.
	out, err = capture(policyWithDial(60, 12, 3))
	require.NoError(t, err)
	assert.NotContains(t, out, "SNMP retries can exceed the collection interval")

	// A single attempt filling the interval is still an error, not a warning.
	_, err = NewRunner(t.Context(), testLogger, "p1", policyWithDial(30, 30, 0), &spyCollector{}, nil)
	require.Error(t, err)
	assert.ErrorContains(t, err, "snmp_timeout")
	assert.NotContains(t, err.Error(), "retries")

	// The largest retries the bound allows still warns rather than being
	// refused: eleven attempts of six seconds overrun a minute only against a
	// device that never answers. A count past the bound is a different case
	// and is rejected, since the client sizes an allocation with it.
	out, err = capture(policyWithDial(60, 6, maxPolicyRetries))
	require.NoError(t, err)
	assert.Contains(t, out, "SNMP retries can exceed the collection interval")
}

// ---------------------------------------------------------------------------
// Stopping a policy whose collection is still running
// ---------------------------------------------------------------------------

// stallingCollector models a collection slow enough to still be running when
// its policy is deleted. It records its observation only when the run was not
// cancelled, the way the real collector abandons a run whose context is done
// before it rebuilds the device store.
type stallingCollector struct {
	// runner is set by the test once the runner exists, so ForgetPolicy can
	// see whether the run had already been cancelled when it was called.
	runner *Runner

	entered     chan struct{}
	release     chan struct{}
	enterOnce   sync.Once
	releaseOnce sync.Once

	mu                sync.Mutex
	store             map[string][]string
	forgotAfterCancel bool
}

func newStallingCollector() *stallingCollector {
	return &stallingCollector{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		store:   make(map[string][]string),
	}
}

func (s *stallingCollector) CollectTarget(ctx context.Context, target config.Target, _ *config.Authentication, policyName string, _ collector.DialOptions) error {
	s.enterOnce.Do(func() { close(s.entered) })
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.release:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.store[policyName] = append(s.store[policyName], target.Host)
	return nil
}

func (s *stallingCollector) TrapNames() map[string]string { return nil }
func (s *stallingCollector) ProfileAttribute(string) (name, profile string, ok bool) {
	return "", "", false
}

func (s *stallingCollector) RegisterPolicy(string) {}

func (s *stallingCollector) ForgetPolicy(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgotAfterCancel = s.runner != nil && s.runner.ctx.Err() != nil
	delete(s.store, name)
}

func (s *stallingCollector) stored(name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.store[name]...)
}

func (s *stallingCollector) forgetSawCancel() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.forgotAfterCancel
}

func (s *stallingCollector) unblock() {
	s.releaseOnce.Do(func() { close(s.release) })
}

// A policy deleted while a collection is running must not have that collection
// write its observations back after the state was dropped. Asserting the store
// is empty as Stop returns would pass against that, so the stalled run is let
// through to completion first.
func TestRunnerStop_CancelsACollectionStillInFlight(t *testing.T) {
	c := newStallingCollector()
	r, err := NewRunner(context.Background(), testLogger, "p1", policyWithDial(60, 5, 0), c, nil)
	require.NoError(t, err)
	c.runner = r
	t.Cleanup(c.unblock)

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.runMetrics(config.Target{Host: "192.0.2.1", Port: 161})
	}()
	<-c.entered

	require.NoError(t, r.Stop())
	assert.True(t, c.forgetSawCancel(), "the run must be cancelled before its state is dropped")

	c.unblock()
	<-done
	assert.Empty(t, c.stored("p1"), "a stopped policy's collection repopulated the store")
}

// gocron can only wait for a collection that is already running, so a run the
// scheduler cannot cancel holds the delete open for the whole stop timeout and
// then fails it. Cancelling before that wait is what lets the wait succeed.
func TestRunnerStop_CancelsBeforeWaitingForTheScheduler(t *testing.T) {
	c := newStallingCollector()
	r, err := NewRunner(context.Background(), testLogger, "p1", policyWithDial(60, 5, 0), c, nil)
	require.NoError(t, err)
	c.runner = r
	t.Cleanup(c.unblock)

	require.NoError(t, r.Start())
	jobs := r.scheduler.Jobs()
	require.Len(t, jobs, 1)
	// The run bounds itself at metrics_interval, a minute here, so nothing but
	// Stop can end it inside the scheduler's ten second stop timeout.
	require.NoError(t, jobs[0].RunNow())
	<-c.entered

	start := time.Now()
	require.NoError(t, r.Stop(), "the scheduler timed out waiting for the collection")
	assert.Less(t, time.Since(start), 5*time.Second)
}

// TestRunMetrics_CollidingIdentityFieldsKeepErrorsApart is the error-map half of
// the same defect. The healthy target's collection must not clear an error
// belonging to a target that only looks the same once the identity fields are
// joined into one string.
func TestRunMetrics_CollidingIdentityFieldsKeepErrorsApart(t *testing.T) {
	c := &failingCollector{failIDs: map[string]bool{"a context=b": true}}
	r, err := NewRunner(t.Context(), testLogger, "p1", policyWithDial(60, 5, 0), c, nil)
	require.NoError(t, err)

	failing := config.Target{Host: "10.0.0.1", Port: 161, ID: "a context=b"}
	healthy := config.Target{Host: "10.0.0.1", Port: 161, ID: "a", Authentication: v3ContextAuth("b")}

	r.runMetrics(failing)
	r.runMetrics(healthy)

	_, lastErr := r.GetLastError()
	require.Error(t, lastErr, "a healthy target cleared an unrelated target's error")
	assert.Contains(t, lastErr.Error(), "unreachable")
}

// ---------------------------------------------------------------------------
// A retry count the SNMP client allocates on
// ---------------------------------------------------------------------------

// gosnmp starts every request with make([]uint32, 0, Retries+1), so the policy
// field is an allocation size the caller chooses. A few billion is a valid
// capacity of several gigabytes and exhausts the process on the first
// scheduled collection; near MaxInt the addition wraps and the capacity is
// rejected instead. Neither reaches a device, so the value is refused where the
// other policy bounds are.
func TestValidate_RejectsRetriesAboveTheCeiling(t *testing.T) {
	m := newTestManager()
	assert.ErrorContains(t, m.validatePolicy(policyWithDial(60, 5, maxPolicyRetries+1)), "retries")
	assert.ErrorContains(t, m.validatePolicy(policyWithDial(60, 5, 1<<31)), "retries")
	assert.ErrorContains(t, m.validatePolicy(policyWithDial(60, 5, math.MaxInt)), "retries")

	require.NoError(t, m.validatePolicy(policyWithDial(60, 5, maxPolicyRetries)),
		"the ceiling itself is accepted")
}

// NewRunner builds the dial options the client is constructed from and is
// reachable without the API, so it carries the bound too.
func TestNewRunner_RejectsRetriesAboveTheCeiling(t *testing.T) {
	_, err := NewRunner(t.Context(), testLogger, "p1", policyWithDial(60, 5, maxPolicyRetries+1), &spyCollector{}, nil)
	require.Error(t, err)
	assert.ErrorContains(t, err, "retries")

	_, err = NewRunner(t.Context(), testLogger, "p1", policyWithDial(60, 5, math.MaxInt), &spyCollector{}, nil)
	require.Error(t, err)
	assert.ErrorContains(t, err, "retries")

	// The ceiling itself is accepted, and reaches the collector unchanged.
	spy := &spyCollector{}
	r, err := NewRunner(t.Context(), testLogger, "p1", policyWithDial(60, 5, maxPolicyRetries), spy, nil)
	require.NoError(t, err)
	r.runMetrics(config.Target{Host: "192.168.1.1", Port: 161})
	require.Len(t, spy.dials, 1)
	assert.Equal(t, maxPolicyRetries, spy.dials[0].Retries)
}

// ---------------------------------------------------------------------------
// Trap pool acquisition and release
// ---------------------------------------------------------------------------

type spyPool struct {
	mu       sync.Mutex
	listens  map[string]string // policy -> listen string
	devices  map[string][]traps.Device
	names    map[string]map[string]string
	released []string
	// calls is every Acquire and Release in the order they arrived, which
	// is what a same-name replacement is judged on: the same two names in the
	// wrong order leave the new policy unregistered.
	calls []string
	// acquireErr, when set, is what Acquire returns, standing in for a bind
	// failure.
	acquireErr error
}

func newSpyPool() *spyPool {
	return &spyPool{listens: map[string]string{}, devices: map[string][]traps.Device{}, names: map[string]map[string]string{}}
}

func (s *spyPool) Acquire(listen, policy string, devices []traps.Device, names map[string]string) (TrapLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.acquireErr != nil {
		return nil, s.acquireErr
	}
	s.listens[policy] = listen
	s.devices[policy] = devices
	s.names[policy] = names
	s.calls = append(s.calls, "acquire:"+policy)
	return &spyLease{pool: s, policy: policy}, nil
}

func (s *spyPool) callSequence() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

type spyLease struct {
	pool   *spyPool
	policy string
}

func (l *spyLease) Release() {
	l.pool.mu.Lock()
	defer l.pool.mu.Unlock()
	l.pool.released = append(l.pool.released, l.policy)
	l.pool.calls = append(l.pool.calls, "release:"+l.policy)
}

func withTraps(p config.Policy, listen string) config.Policy {
	p.Scope.Traps = &config.Traps{Listen: listen}
	return p
}

// A runner acquires the socket its policy names with the addresses its
// targets expand to and the v3 users those targets carry, and releases it
// when it stops.
func TestRunner_AcquiresExpandedTargetsAndReleasesOnStop(t *testing.T) {
	pool := newSpyPool()
	pol := withTraps(policyWithTargets("10.0.0.0/30", "router.example.com"), "0.0.0.0:1162")
	pol.Scope.Authentication = v3AuthAuth()
	r, err := NewRunner(t.Context(), testLogger, "p1", pol, &spyCollector{}, pool)
	require.NoError(t, err)

	assert.Equal(t, "0.0.0.0:1162", pool.listens["p1"])
	devices := pool.devices["p1"]
	assert.Len(t, devices, 2, "a /30 is two hosts; the hostname target has no address and is not registered")
	for _, d := range devices {
		assert.Equal(t, "p1", d.Policy)
		assert.True(t, d.Addr.Is4())
	}
	for _, d := range devices {
		require.NotNil(t, d.User, "a v3 device carries the credential its target polls with")
		assert.Equal(t, pol.Scope.Authentication.Username, d.User.Username)
	}

	require.NoError(t, r.Stop())
	assert.Equal(t, []string{"p1"}, pool.released)
}

func TestRunner_V2cTargetsAcquireNoUsers(t *testing.T) {
	pool := newSpyPool()
	r, err := NewRunner(t.Context(), testLogger, "p1", withTraps(policyWithTargets("10.0.0.1"), ":162"), &spyCollector{}, pool)
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Stop() })
	require.Len(t, pool.devices["p1"], 1)
	assert.Nil(t, pool.devices["p1"][0].User, "a v2c device carries no v3 credential")
}

// A policy that declares no traps never reaches the pool, and a nil pool is
// tolerated by such a policy.
func TestRunner_WithoutTrapsNeverTouchesThePool(t *testing.T) {
	pool := newSpyPool()
	r, err := NewRunner(t.Context(), testLogger, "p1", policyWithTargets("10.0.0.1"), &spyCollector{}, pool)
	require.NoError(t, err)
	require.NoError(t, r.Stop())
	assert.Empty(t, pool.callSequence())

	r, err = NewRunner(t.Context(), testLogger, "p2", policyWithTargets("10.0.0.1"), &spyCollector{}, nil)
	require.NoError(t, err)
	require.NoError(t, r.Stop())
}

// A bind failure is a start failure, with the pool's error in the message,
// and it leaves nothing to release.
func TestRunner_AcquireFailureFailsTheStart(t *testing.T) {
	pool := newSpyPool()
	pool.acquireErr = errors.New("binding trap socket 0.0.0.0:162: address already in use")
	_, err := NewRunner(t.Context(), testLogger, "p1", withTraps(policyWithTargets("10.0.0.1"), "0.0.0.0:162"), &spyCollector{}, pool)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "binding trap socket 0.0.0.0:162: address already in use")
	assert.Empty(t, pool.released)
}

// A policy that declares traps but whose targets expand to no address still
// acquires, with no devices, so its v3 users can authenticate and so the
// socket is held for it; every trap it receives is dropped, which the runner
// warns about at start.
func TestRunner_TrapsWithNoAddressTargetsAcquiresEmpty(t *testing.T) {
	pool := newSpyPool()
	r, err := NewRunner(t.Context(), testLogger, "p1", withTraps(policyWithTargets("router.example.com"), ":162"), &spyCollector{}, pool)
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Stop() })
	assert.Equal(t, []string{"acquire:p1"}, pool.callSequence())
	assert.Empty(t, pool.devices["p1"])
}

// The manager threads the pool from its options to every runner it builds.
func TestManager_PassesThePoolToRunners(t *testing.T) {
	pool := newSpyPool()
	m := NewManager(t.Context(), testLogger, Options{TrapPool: pool})
	policies, err := m.ParsePolicies([]byte(`
policies:
  p1:
    config:
      metrics_interval: 60
    scope:
      authentication:
        protocol_version: v2c
        community: public
      targets:
        - host: 10.0.0.1
      traps:
        listen: "0.0.0.0:1162"
`))
	require.NoError(t, err)
	require.NoError(t, m.StartPolicy("p1", policies["p1"]))
	t.Cleanup(func() { _ = m.Stop() })
	assert.Len(t, pool.devices["p1"], 1)
	assert.Equal(t, "0.0.0.0:1162", pool.listens["p1"])
}

// A check for polled values exports a device's latest poll, so a policy
// polling faster than the checks come has polls that never leave. Starting
// one warns, naming the two periods; one polling at the check period or
// slower, or a trap-only policy, starts quietly. With export off there is no
// period to compare against.
// lockedBuffer is a log sink that a poll can write to while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *lockedBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func TestManager_WarnsWhenAPolicyPollsFasterThanTheExportPeriod(t *testing.T) {
	// A started policy polls at once, and a failed poll logs while the test
	// reads the buffer.
	manager := func(exportPeriod time.Duration) (*Manager, *lockedBuffer) {
		buf := &lockedBuffer{}
		lg := slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		m := NewManager(t.Context(), lg, Options{TrapPool: newSpyPool(), ExportPeriod: exportPeriod})
		t.Cleanup(func() { _ = m.Stop() })
		return m, buf
	}
	polling := func(intervalSec int) config.Policy {
		pol := policyWithTargets("10.0.0.1")
		pol.Config.MetricsInterval = &intervalSec
		return pol
	}
	const warning = "metrics_interval is shorter than the export period"

	m, buf := manager(10 * time.Second)
	require.NoError(t, m.StartPolicy("faster", polling(6)))
	out := buf.String()
	assert.Contains(t, out, warning)
	assert.Contains(t, out, "policy=faster")
	assert.Contains(t, out, "metrics_interval=6s")
	assert.Contains(t, out, "export_period=10s")

	buf.Reset()
	require.NoError(t, m.StartPolicy("at-the-period", polling(10)))
	trapsOnly := withTraps(policyWithTargets("10.0.0.1"), ":162")
	trapsOnly.Config.MetricsInterval = nil
	require.NoError(t, m.StartPolicy("traps-only", trapsOnly))
	assert.NotContains(t, buf.String(), warning, "at the period every poll is checked, and a trap-only policy polls nothing")

	m, buf = manager(0)
	require.NoError(t, m.StartPolicy("faster", polling(6)))
	assert.NotContains(t, buf.String(), warning, "no export, no period")
}

// A target with its own v3 authentication registers with that credential,
// not the policy-level one, so the receiver tries the right secret for the
// right device.
func TestRunner_RegistersEachDevicesOwnCredential(t *testing.T) {
	pool := newSpyPool()
	pol := withTraps(policyWithTargets("10.0.0.1", "10.0.0.2"), ":162")
	pol.Scope.Authentication = v3AuthAuth()
	own := v3AuthAuth()
	own.Username = "second-device"
	pol.Scope.Targets[1].Authentication = &own
	r, err := NewRunner(t.Context(), testLogger, "p1", pol, &spyCollector{}, pool)
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Stop() })

	byAddr := map[string]string{}
	for _, d := range pool.devices["p1"] {
		require.NotNil(t, d.User)
		byAddr[d.Addr.String()] = d.User.Username
	}
	assert.Equal(t, map[string]string{"10.0.0.1": pol.Scope.Authentication.Username, "10.0.0.2": "second-device"}, byAddr)
}

// The runner hands the pool the trap names of the profile set its collector
// was built from, so the receiver names this policy's traps by them.
func TestRunner_HandsThePoolItsProfileSetsTrapNames(t *testing.T) {
	pool := newSpyPool()
	spy := &spyCollector{trapNames: map[string]string{"1.2.3": "custom"}}
	r, err := NewRunner(t.Context(), testLogger, "p1", withTraps(policyWithTargets("10.0.0.1"), ":162"), spy, pool)
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Stop() })
	assert.Equal(t, map[string]string{"1.2.3": "custom"}, pool.names["p1"])
}
