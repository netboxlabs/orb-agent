package supervisor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/agent/backend"
	"github.com/netboxlabs/orb-agent/agent/config"
	"github.com/netboxlabs/orb-agent/agent/filesmgr"
	"github.com/netboxlabs/orb-agent/agent/policies"
	"github.com/netboxlabs/orb-agent/agent/policymgr"
)

// recorder is the shared event log every stub appends to, so one test can
// assert the order of calls across the supervisor, the backends, the state
// manager, the files manager and the applier. Goroutines the supervisor
// starts append concurrently, hence the mutex and the snapshot accessor.
type recorder struct {
	mu     sync.Mutex
	events []string
	// serveStarts and dispatchStarts count the supervisor's goroutine starts
	// separately from events, so no exact-equality assertion on events can
	// see them (the goroutines start concurrently with the test's next
	// statement); per recorder, so an earlier test's goroutine cannot
	// inflate a later test's count.
	serveStarts    atomic.Int32
	dispatchStarts atomic.Int32
}

func (r *recorder) add(e string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

func (r *recorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...)
}

func (r *recorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = nil
}

func (r *recorder) count(prefix string) int {
	n := 0
	for _, e := range r.snapshot() {
		if len(e) >= len(prefix) && e[:len(prefix)] == prefix {
			n++
		}
	}
	return n
}

// stubBackend is a backend whose lifecycle calls append to the recorder.
// Fields select the failure a test wants; zero values mean success. Its
// status is what the supervisor's gated stop reads: Running while it
// simulates a live process.
type stubBackend struct {
	backend.Backend
	rec          *recorder
	name         string
	status       atomic.Int32 // backend.RunningStatus
	startErrs    []error      // popped per Start; nil when exhausted
	startCalls   atomic.Int32
	startBlocks  chan struct{} // when set, Start waits on it or on its context
	ignoreCancel bool          // when set, Start ignores ctx and only waits on startBlocks
	resetErr     error
	resetErrs    []error // popped per FullReset; falls back to resetErr when exhausted
	configureErr error
	binary       string
	onStart      func(ctx context.Context, cancel context.CancelFunc)
	onConfigure  func()
	onReset      func(ctx context.Context)
	onResetCtx   func(ctx context.Context) error // when set, FullReset returns its result after recording
	onStop       func()
	mu           sync.Mutex

	configuredWith map[string]any
}

func newStub(rec *recorder, name string) *stubBackend {
	s := &stubBackend{rec: rec, name: name}
	s.status.Store(int32(backend.Unknown))
	return s
}

func (s *stubBackend) Configure(_ *slog.Logger, _ policies.PolicyRepo, cfg map[string]any, _ config.BackendCommons, _ filesmgr.Manager) error {
	s.rec.add("configure:" + s.name)
	s.configuredWith = cfg
	if s.onConfigure != nil {
		s.onConfigure()
	}
	return s.configureErr
}

func (s *stubBackend) Start(ctx context.Context, cancel context.CancelFunc) error {
	s.startCalls.Add(1)
	s.rec.add("start:" + s.name)
	if s.onStart != nil {
		s.onStart(ctx, cancel)
	}
	if s.startBlocks != nil {
		if s.ignoreCancel {
			// A real Start whose underlying call is not interruptible: it
			// only returns when the caller releases startBlocks, even if
			// the run context was already cancelled meanwhile.
			<-s.startBlocks
		} else {
			select {
			case <-s.startBlocks:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	s.mu.Lock()
	var err error
	if len(s.startErrs) > 0 {
		err = s.startErrs[0]
		s.startErrs = s.startErrs[1:]
	}
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.status.Store(int32(backend.Running))
	return nil
}

func (s *stubBackend) Stop(context.Context) error {
	s.rec.add("stop:" + s.name)
	if s.onStop != nil {
		s.onStop()
	}
	s.status.Store(int32(backend.Offline))
	return nil
}

func (s *stubBackend) FullReset(ctx context.Context) error {
	s.rec.add("reset:" + s.name)
	if s.onResetCtx != nil {
		return s.onResetCtx(ctx)
	}
	if s.onReset != nil {
		s.onReset(ctx)
	}
	s.mu.Lock()
	var err error
	if len(s.resetErrs) > 0 {
		err = s.resetErrs[0]
		s.resetErrs = s.resetErrs[1:]
	} else {
		err = s.resetErr
	}
	s.mu.Unlock()
	return err
}

func (s *stubBackend) GetRunningStatus() (backend.RunningStatus, string, error) {
	return backend.RunningStatus(s.status.Load()), "", nil
}

func (s *stubBackend) GetInitialState() backend.RunningStatus { return backend.BackendError }

func (s *stubBackend) ApplyPolicy(pd policies.PolicyData, _ bool) error {
	s.rec.add("apply-policy:" + s.name + ":" + pd.ID)
	return nil
}

func (s *stubBackend) RemovePolicy(pd policies.PolicyData) error {
	s.rec.add("remove-policy:" + s.name + ":" + pd.ID)
	return nil
}

func (s *stubBackend) ManagedBinaryName() string { return s.binary }

// stubState records the state manager calls the supervisor makes.
type stubState struct {
	backend.StateManager
	rec      *recorder
	finished atomic.Int32
}

func (s *stubState) StartBackendMonitor(name string, _ backend.Backend) {
	s.rec.add("monitor:" + name)
}

func (s *stubState) RegisterError(name string, msg string) {
	s.rec.add("error:" + name + ":" + msg)
}

func (s *stubState) RegisterRestart(name string, reason string) {
	s.rec.add("restart-registered:" + name + ":" + reason)
}

// RestartFinished is counted apart from the recorder, so the event lists
// the restart tests compare are those of the restart itself.
func (s *stubState) RestartFinished(string) {
	s.finished.Add(1)
}

// stubFiles records rollbacks and answers them from rollbackErr.
type stubFiles struct {
	filesmgr.Manager
	rec         *recorder
	rollbackErr error
}

func (f *stubFiles) Rollback(_ context.Context, name string) error {
	f.rec.add("rollback:" + name)
	return f.rollbackErr
}

// stubApplier records the applier calls and answers ApplyBackendPolicies
// from a queue, repeating the last answer when the queue runs dry and
// repeatLast is set, nil otherwise. onApply runs at the start of every
// apply, so a test can observe or block from inside the critical section.
type stubApplier struct {
	rec        *recorder
	repo       policies.PolicyRepo
	mu         sync.Mutex
	answers    []error
	repeatLast bool
	last       error
	onApply    func()
}

func (a *stubApplier) RemoveBackendPolicies(name string, _ backend.Backend, permanently bool) error {
	a.rec.add("remove:" + name + ":permanently=" + boolString(permanently))
	return nil
}

func (a *stubApplier) ApplyBackendPolicies(_ context.Context, name string, _ backend.Backend) error {
	a.rec.add("apply:" + name)
	if a.onApply != nil {
		a.onApply()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.answers) > 0 {
		a.last = a.answers[0]
		a.answers = a.answers[1:]
		return a.last
	}
	if a.repeatLast {
		return a.last
	}
	return nil
}

func (a *stubApplier) GetRepo() policies.PolicyRepo { return a.repo }

func (a *stubApplier) BackendProcessReplaced(name string) {
	a.rec.add("replaced:" + name)
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

var errNotRunning = errors.New("backend is not running")

// newTestSupervisor builds a supervisor over the stubs with every delay
// shortened; tests that need a long interval override the option. files is
// a filesmgr.Manager so a test can pass a *stubFiles or, for an end-to-end
// rollback test, a real filesmgr.Manager; nil (the common case) starts the
// supervisor with none, as an agent without a files manager does.
func newTestSupervisor(t *testing.T, rec *recorder, applier *stubApplier, files filesmgr.Manager) *Supervisor {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if applier == nil {
		applier = &stubApplier{rec: rec}
	}
	s := New(logger, &stubState{rec: rec}, files, applier, make(chan string, 1), Options{
		NotRunning:          errNotRunning,
		ReapplyAttempts:     3,
		ReapplyRetryDelay:   time.Millisecond,
		ReplayRetryInterval: time.Hour,
		DispatchInterval:    time.Hour,
	})
	s.onServe = func() { rec.serveStarts.Add(1) }
	s.onDispatch = func() { rec.dispatchStarts.Add(1) }
	return s
}

func background(_ string) context.Context { return context.Background() }

// Options.NotRunning is required: without it, errors.Is(err, nil) is false
// for every non-nil error, so a replay could never tell the applier's
// transient not-running answer from a permanent failure and would never
// reschedule, leaving the restarting marker set forever. New panics rather
// than build a supervisor with that trap.
func TestNewPanicsWhenNotRunningIsNil(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	rec := &recorder{}
	applier := &stubApplier{rec: rec}
	require.Panics(t, func() {
		New(logger, &stubState{rec: rec}, nil, applier, make(chan string, 1), Options{})
	})
}

// The eager start ordering is unchanged from the agent's startBackends:
// for each declared backend, Configure, Start, then the monitor; the
// restart request loop and the upgrade dispatcher start once, after every
// backend; the declared map holds exactly the started backends and every
// entry is Running.
func TestConfigureAllStartsEveryDeclaredBackendInOrder(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	one := newStub(rec, "one")
	two := newStub(rec, "two")
	backend.Register("sup_one", one)
	backend.Register("sup_two", two)

	err := s.ConfigureAll(map[string]any{"sup_one": map[string]any{"k": "v"}, "sup_two": nil}, config.BackendCommons{}, background)

	require.NoError(t, err)
	require.Eventually(t, func() bool { return rec.serveStarts.Load() == 1 && rec.dispatchStarts.Load() == 1 }, 5*time.Second, time.Millisecond)
	events := rec.snapshot()
	// The two goroutines start after the per-backend loop and record into
	// the counters, not into events, so the first six events are the loop's.
	require.GreaterOrEqual(t, len(events), 6, "the per-backend loop must have recorded six events")
	perBackend := events[:6]
	assert.ElementsMatch(t, []string{"configure:one", "start:one", "monitor:sup_one", "configure:two", "start:two", "monitor:sup_two"}, perBackend)
	for _, name := range []string{"one", "two"} {
		assert.Less(t, indexOf(perBackend, "configure:"+name), indexOf(perBackend, "start:"+name))
		assert.Less(t, indexOf(perBackend, "start:"+name), indexOf(perBackend, "monitor:sup_"+name))
	}
	assert.Equal(t, int32(1), rec.serveStarts.Load(), "the restart request loop starts once, after every backend")
	assert.Equal(t, int32(1), rec.dispatchStarts.Load(), "the upgrade dispatcher starts once, after every backend")
	assert.Equal(t, map[string]backend.Backend{"sup_one": one, "sup_two": two}, s.Declared())
	p, ok := s.Phase("sup_one")
	assert.True(t, ok)
	assert.Equal(t, Running, p)
	s.StopAll(context.Background())
}

func indexOf(events []string, e string) int {
	for i, x := range events {
		if x == e {
			return i
		}
	}
	return -1
}

// A backend that fails to start aborts ConfigureAll with its error, after
// registering the error with the state manager the way startBackends did
// (the message only when the backend reports BackendError as its initial
// state); backends declared after it are not started, and the entry is
// Failed. Both stubs are set to fail, so whichever ConfigureAll reaches
// first (map iteration order is random) is the one that aborts the loop;
// the assertions below key off which one actually started instead of
// fixing an order, so the test is deterministic either way.
func TestConfigureAllAbortsOnTheFirstStartFailure(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	bad := newStub(rec, "bad")
	bad.startErrs = []error{errors.New("boom")}
	other := newStub(rec, "other")
	other.startErrs = []error{errors.New("boom")}
	backend.Register("sup_bad", bad)
	backend.Register("sup_other", other)

	err := s.ConfigureAll(map[string]any{"sup_bad": nil, "sup_other": nil}, config.BackendCommons{}, background)

	require.EqualError(t, err, "boom")
	startedBad := bad.startCalls.Load() == 1
	startedOther := other.startCalls.Load() == 1
	require.True(t, startedBad != startedOther, "exactly one backend is started before the abort")
	if startedBad {
		assert.Equal(t, []string{"configure:bad", "start:bad", "error:sup_bad:boom"}, rec.snapshot())
		p, _ := s.Phase("sup_bad")
		assert.Equal(t, Failed, p)
		p, _ = s.Phase("sup_other")
		assert.Equal(t, Declared, p, "an entry declared after the failure is never started")
	} else {
		assert.Equal(t, []string{"configure:other", "start:other", "error:sup_other:boom"}, rec.snapshot())
		p, _ := s.Phase("sup_other")
		assert.Equal(t, Failed, p)
		p, _ = s.Phase("sup_bad")
		assert.Equal(t, Declared, p, "an entry declared after the failure is never started")
	}
	s.StopAll(context.Background())
}

// A name that is not registered, or an entry whose value is not a map, is
// refused with the same errors startBackends produced, before anything is
// configured; an empty map is accepted (the agent checks emptiness before
// removing its "common" entry, and a map holding only "common" starts).
func TestConfigureAllRefusesUnknownOrMalformedEntries(t *testing.T) {
	rec := &recorder{}
	backend.Register("sup_known", newStub(rec, "known"))

	// A call refused during declaration leaves the supervisor unconfigured
	// (the once-only flag is set after the declaration loop), so one
	// supervisor serves all three calls.
	s := newTestSupervisor(t, rec, nil, nil)
	err := s.ConfigureAll(map[string]any{"sup_missing": nil, "sup_known": nil}, config.BackendCommons{}, background)
	require.EqualError(t, err, "specified backend does not exist: sup_missing")
	err = s.ConfigureAll(map[string]any{"sup_known": "not a map"}, config.BackendCommons{}, background)
	require.EqualError(t, err, "invalid backend configuration format for backend: sup_known")
	assert.Empty(t, rec.snapshot(), "nothing is configured when the declaration is refused")

	require.NoError(t, s.ConfigureAll(map[string]any{}, config.BackendCommons{}, background))
	assert.Empty(t, s.Declared())
	s.StopAll(context.Background())
}

// ConfigureAll runs once per supervisor: a second call is refused, so no
// second request loop or dispatcher can ever be started.
func TestConfigureAllRunsOnce(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	backend.Register("sup_once", newStub(rec, "once"))
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_once": nil}, config.BackendCommons{}, background))

	err := s.ConfigureAll(map[string]any{"sup_once": nil}, config.BackendCommons{}, background)

	require.EqualError(t, err, "backends already configured")
	assert.Equal(t, 1, rec.count("start:"), "the second call started nothing")
	s.StopAll(context.Background())
}

// StopAll stops only backends that report Running, through the one gated
// stop, and moves every entry to Stopped; a backend that never came up is
// not stopped (seven of nine backends panic on a Stop without a process).
func TestStopAllStopsOnlyRunningBackends(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	up := newStub(rec, "up")
	backend.Register("sup_up", up)
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_up": nil}, config.BackendCommons{}, background))
	down := newStub(rec, "down")
	down.status.Store(int32(backend.Offline))
	s.entriesMu.Lock()
	s.entries["sup_down"] = &entry{name: "sup_down", be: down, phase: Running}
	s.entriesMu.Unlock()
	rec.reset()

	s.StopAll(context.Background())

	assert.Equal(t, []string{"stop:up"}, rec.snapshot())
	p, _ := s.Phase("sup_up")
	assert.Equal(t, Stopped, p)
	p, _ = s.Phase("sup_down")
	assert.Equal(t, Stopped, p)
}

// A process that is alive but not answering its API reports BackendError,
// not Running; it still has to be stopped, or it outlives the agent (and an
// upgrade restart would start a second process beside it). Only the two
// no-process states, Unknown and Offline, skip the stop.
func TestGatedStopStopsALiveProcessWhoseAPIIsDown(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	sick := newStub(rec, "sick")
	backend.Register("sup_sick", sick)
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_sick": nil}, config.BackendCommons{}, background))
	sick.status.Store(int32(backend.BackendError))
	ended := newStub(rec, "ended")
	ended.status.Store(int32(backend.Offline))
	s.entriesMu.Lock()
	s.entries["sup_ended"] = &entry{name: "sup_ended", be: ended, phase: Running}
	s.entriesMu.Unlock()
	rec.reset()

	s.StopAll(context.Background())

	assert.Equal(t, []string{"stop:sick"}, rec.snapshot(), "a live process with its API down is stopped; an ended one is not")
}

// StopAll cancels a start still blocked in Start, which returns with the
// context error; the entry ends Stopped, not Failed, and a backend that
// never reported Running is not stopped.
func TestStopAllCancelsABlockedStart(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	slow := newStub(rec, "slow")
	slow.startBlocks = make(chan struct{})
	backend.Register("sup_slow", slow)
	done := make(chan error, 1)
	go func() {
		done <- s.ConfigureAll(map[string]any{"sup_slow": nil}, config.BackendCommons{}, background)
	}()
	require.Eventually(t, func() bool { return slow.startCalls.Load() == 1 }, 5*time.Second, time.Millisecond)
	p, ok := s.Phase("sup_slow")
	require.True(t, ok)
	assert.Equal(t, Starting, p, "a start still inside Start is Starting")
	_, ok = s.Phase("sup_absent")
	assert.False(t, ok, "an undeclared name is not a phase")

	stopped := make(chan struct{})
	go func() { s.StopAll(context.Background()); close(stopped) }()

	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("StopAll did not return: the blocked start was not cancelled")
	}
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("ConfigureAll did not return after StopAll cancelled the start")
	}
	assert.NotContains(t, rec.snapshot(), "stop:slow")
	p, _ = s.Phase("sup_slow")
	assert.Equal(t, Stopped, p, "a start cancelled by StopAll does not overwrite Stopped")
}

// A running backend's context is cancelled only after it was stopped, as
// the agent did (the eager contexts were children of the agent context,
// cancelled at the end of Stop).
func TestStopAllCancelsARunningBackendsContextAfterStoppingIt(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	be := newStub(rec, "ctx")
	var runCtx context.Context
	be.onStart = func(ctx context.Context, _ context.CancelFunc) { runCtx = ctx }
	be.onStop = func() {
		if runCtx.Err() != nil {
			rec.add("context-cancelled-before-stop")
		}
	}
	backend.Register("sup_ctx", be)
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_ctx": nil}, config.BackendCommons{}, background))

	s.StopAll(context.Background())

	assert.NotContains(t, rec.snapshot(), "context-cancelled-before-stop")
	assert.Error(t, runCtx.Err(), "the context is cancelled by the end of StopAll")
}

// StopAll landing just before beginStart must not deadlock: beginStart
// sees Stopped and the start bails, releasing the restart mutex StopAll
// needs. The seam is runCtxFor, which start calls right before beginStart
// while already holding the restart mutex. The swap and the Starting stamp
// are one critical section, so a stop cannot land between them; that fold
// is not reachable from a stub and is guarded by construction.
func TestStopAllJustBeforeBeginStartDoesNotDeadlock(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	be := newStub(rec, "seam")
	be.startBlocks = make(chan struct{})
	backend.Register("sup_seam", be)
	stopped := make(chan struct{})
	seam := func(string) context.Context {
		go func() { s.StopAll(context.Background()); close(stopped) }()
		// Wait on the observable state instead of the clock: this seam runs
		// on the ConfigureAll goroutine, so it must not use require/t.Fatal.
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			if p, _ := s.Phase("sup_seam"); p == Stopped {
				break
			}
			time.Sleep(time.Millisecond)
		}
		return context.Background()
	}
	done := make(chan error, 1)
	go func() {
		done <- s.ConfigureAll(map[string]any{"sup_seam": nil}, config.BackendCommons{}, seam)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("StopAll deadlocked against a start entering beginStart")
	}
	select {
	case err := <-done:
		require.ErrorIs(t, err, ErrStopped, "a start that finds the entry stopped reports the stop")
	case <-time.After(5 * time.Second):
		t.Fatal("ConfigureAll never returned")
	}
	assert.NotContains(t, rec.snapshot(), "start:seam", "a start that finds the entry stopped never calls Start")
}

// TestConfigureAllAndStopAllRunConcurrentlyWithoutARace is the regression
// for the data race between ConfigureAll and StopAll on the dispatcher
// context: before the fix, ConfigureAll wrote s.dispatcherCancel with no
// lock held while StopAll read it with no lock held, racing whenever a stop
// landed while a start was still in flight. Both fields are now built once
// in New and never written again, so this loop, run under -race, is the
// kill: both goroutines are released off the same starting gate so they
// actually overlap; with the old code that reports a DATA RACE within a
// handful of the 200 iterations, and with the fix it runs clean for all of
// them.
func TestConfigureAllAndStopAllRunConcurrentlyWithoutARace(t *testing.T) {
	for i := 0; i < 200; i++ {
		rec := &recorder{}
		s := newTestSupervisor(t, rec, nil, nil)
		name := fmt.Sprintf("sup_race_%d", i)
		backend.Register(name, newStub(rec, name))

		start := make(chan struct{})
		var wg sync.WaitGroup
		var configureErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			configureErr = s.ConfigureAll(map[string]any{name: nil}, config.BackendCommons{}, background)
		}()
		go func() {
			defer wg.Done()
			<-start
			s.StopAll(context.Background())
		}()
		close(start)
		wg.Wait()

		if configureErr != nil {
			assert.True(t,
				errors.Is(configureErr, ErrStopped),
				"iteration %d: unexpected ConfigureAll error racing StopAll: %v", i, configureErr)
		}
	}
}

// StopAll leaves the supervisor stopped for good: a ConfigureAll called
// afterwards is refused before it configures or starts anything.
func TestConfigureAllRefusesAfterStopAll(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	backend.Register("sup_after_stop", newStub(rec, "after_stop"))
	s.StopAll(context.Background())

	err := s.ConfigureAll(map[string]any{"sup_after_stop": nil}, config.BackendCommons{}, background)

	require.ErrorIs(t, err, ErrStopped, "a stop that precedes the configure is the stop, not a configuration failure")
	require.EqualError(t, err, "supervisor is stopped: backend is stopped")
	assert.Empty(t, rec.snapshot(), "nothing is configured or started once the supervisor is stopped")
	assert.Empty(t, s.Declared())
}

// A start that already returned successfully, but loses the race to claim
// Running because StopAll stamped the entry Stopped first, must not report
// success: ConfigureAll aborts with ErrStopped, the backend that came up is
// gated-stopped once, and it is never handed to the state manager's
// monitor. The stub's Start ignores the run context (as a blocking,
// uninterruptible external call might), and only returns once this test has
// polled Phase into observing Stopped, which happens-before the run
// context's cancellation (both are set under the entry's own lock in
// StopAll's first loop) and so isolates this branch (setPhase losing the
// race) from beginStart's own Stopped guard, covered elsewhere.
func TestStartReportsErrStoppedWhenAStopWinsAfterStartSucceeds(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	be := newStub(rec, "raced")
	be.startBlocks = make(chan struct{})
	be.ignoreCancel = true
	stopDone := make(chan struct{})
	be.onStart = func(context.Context, context.CancelFunc) {
		go func() {
			s.StopAll(context.Background())
			close(stopDone)
		}()
	}
	backend.Register("sup_raced", be)

	done := make(chan error, 1)
	go func() {
		done <- s.ConfigureAll(map[string]any{"sup_raced": nil}, config.BackendCommons{}, background)
	}()

	require.Eventually(t, func() bool {
		p, ok := s.Phase("sup_raced")
		return ok && p == Stopped
	}, 5*time.Second, time.Millisecond, "StopAll's first loop must stamp the entry Stopped before the start is released")
	close(be.startBlocks)

	select {
	case err := <-done:
		require.ErrorIs(t, err, ErrStopped)
	case <-time.After(5 * time.Second):
		t.Fatal("ConfigureAll never returned")
	}
	select {
	case <-stopDone:
	case <-time.After(5 * time.Second):
		t.Fatal("StopAll never completed")
	}
	assert.Equal(t, []string{"configure:raced", "start:raced", "stop:raced"}, rec.snapshot(),
		"the backend that raced is gated-stopped once and never monitored")
}

// A start that StopAll cancels while it is blocked reports ErrStopped, not
// the backend's own cancellation error, so the agent can tell a stop that
// won against startup apart from a backend that failed to start: the first
// is a shutdown in progress and exits cleanly once StopAll finishes; the
// second is a startup failure. Nothing is registered as a backend error.
func TestStartCancelledByStopAllReportsErrStopped(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	be := newStub(rec, "cancelled_start")
	be.startBlocks = make(chan struct{})
	entered := make(chan struct{})
	be.onStart = func(context.Context, context.CancelFunc) { close(entered) }
	backend.Register("sup_cancelled_start", be)

	done := make(chan error, 1)
	go func() {
		done <- s.ConfigureAll(map[string]any{"sup_cancelled_start": nil}, config.BackendCommons{}, background)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Start was never entered")
	}
	s.StopAll(context.Background())

	select {
	case err := <-done:
		require.ErrorIs(t, err, ErrStopped, "a start cancelled by the stop is reported as the stop, not as a start failure")
		require.ErrorIs(t, err, context.Canceled, "the backend's own cancellation error stays in the chain")
	case <-time.After(5 * time.Second):
		t.Fatal("ConfigureAll did not return after StopAll cancelled the start")
	}
	assert.Equal(t, 0, rec.count("error:cancelled_start:"), "a cancelled start is not registered as a backend error")
	p, _ := s.Phase("sup_cancelled_start")
	assert.Equal(t, Stopped, p)
}

// The two lifecycle keys are parsed and stripped: the backend's Configure
// never sees them, the defaults apply when absent, and every invalid value
// is a configuration error named after the backend.
func TestParseStartOptions(t *testing.T) {
	cases := map[string]struct {
		in     map[string]any
		mode   startMode
		budget time.Duration
		errHas string
	}{
		"nil entry is eager":         {in: nil, mode: startEager},
		"empty entry is eager":       {in: map[string]any{}, mode: startEager},
		"explicit eager":             {in: map[string]any{"start_mode": "eager"}, mode: startEager},
		"on demand default timeout":  {in: map[string]any{"start_mode": "on_demand"}, mode: startOnDemand, budget: 30 * time.Second},
		"on demand int timeout":      {in: map[string]any{"start_mode": "on_demand", "start_timeout": 5}, mode: startOnDemand, budget: 5 * time.Second},
		"on demand float timeout":    {in: map[string]any{"start_mode": "on_demand", "start_timeout": 12.0}, mode: startOnDemand, budget: 12 * time.Second},
		"on demand int64 timeout":    {in: map[string]any{"start_mode": "on_demand", "start_timeout": int64(300)}, mode: startOnDemand, budget: 300 * time.Second},
		"unknown mode":               {in: map[string]any{"start_mode": "lazy"}, errHas: `start_mode "lazy"`},
		"mode not a string":          {in: map[string]any{"start_mode": 1}, errHas: "start_mode"},
		"timeout on eager":           {in: map[string]any{"start_timeout": 5}, errHas: "start_timeout is valid only with start_mode on_demand"},
		"timeout zero":               {in: map[string]any{"start_mode": "on_demand", "start_timeout": 0}, errHas: "start_timeout 0"},
		"timeout too big":            {in: map[string]any{"start_mode": "on_demand", "start_timeout": 301}, errHas: "start_timeout 301"},
		"timeout absurd integer":     {in: map[string]any{"start_mode": "on_demand", "start_timeout": int64(36028797018963998)}, errHas: "outside 1 to 300"},
		"timeout fractional":         {in: map[string]any{"start_mode": "on_demand", "start_timeout": 1.5}, errHas: "start_timeout"},
		"timeout string":             {in: map[string]any{"start_mode": "on_demand", "start_timeout": "5"}, mode: startOnDemand, budget: 5 * time.Second},
		"timeout non-numeric string": {in: map[string]any{"start_mode": "on_demand", "start_timeout": "abc"}, errHas: "start_timeout"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			wantMode := tc.in["start_mode"]
			mode, budget, stripped, err := parseStartOptions("sup_keys", tc.in)
			if tc.errHas != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.errHas)
				assert.Contains(t, err.Error(), "sup_keys", "the error names the backend")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.mode, mode)
			assert.Equal(t, tc.budget, budget)
			_, hasMode := stripped["start_mode"]
			_, hasTimeout := stripped["start_timeout"]
			assert.False(t, hasMode, "start_mode is stripped from the copy")
			assert.False(t, hasTimeout, "start_timeout is stripped from the copy")
			assert.Equal(t, wantMode, tc.in["start_mode"], "the caller's map is left as read")
		})
	}
}

// A backend API has no authentication, so a host off loopback needs the
// explicit expose_api opt-in; expose_api never reaches Configure.
func TestCheckAPIExposure(t *testing.T) {
	cases := map[string]struct {
		in          map[string]any
		exposed     bool
		errHas      string
		hostRemoved bool
	}{
		"nil entry":                   {in: nil},
		"no host":                     {in: map[string]any{"port": 8072}},
		"nil host":                    {in: map[string]any{"host": nil}, hostRemoved: true},
		"empty host":                  {in: map[string]any{"host": ""}, hostRemoved: true},
		"empty host with opt-in":      {in: map[string]any{"host": "", "expose_api": true}, hostRemoved: true},
		"localhost":                   {in: map[string]any{"host": "localhost"}},
		"localhost any case":          {in: map[string]any{"host": "LocalHost"}},
		"ipv4 loopback":               {in: map[string]any{"host": "127.0.0.1"}},
		"ipv4 loopback range":         {in: map[string]any{"host": "127.1.2.3"}},
		"ipv6 loopback":               {in: map[string]any{"host": "::1"}},
		"opt-in on loopback is fine":  {in: map[string]any{"host": "localhost", "expose_api": true}},
		"all interfaces refused":      {in: map[string]any{"host": "0.0.0.0"}, errHas: `host "0.0.0.0" is not localhost or a loopback IP address`},
		"interface address refused":   {in: map[string]any{"host": "192.0.2.10"}, errHas: "expose_api: true"},
		"ipv6 any refused":            {in: map[string]any{"host": "::"}, errHas: `host "::"`},
		"hostname refused":            {in: map[string]any{"host": "agent.example.com"}, errHas: "not localhost or a loopback IP address"},
		"non-string host refused":     {in: map[string]any{"host": 10}, errHas: "host must be a string"},
		"non-string host with opt-in": {in: map[string]any{"host": 10, "expose_api": true}, errHas: "host must be a string"},
		"opt-in false refused":        {in: map[string]any{"host": "0.0.0.0", "expose_api": false}, errHas: "not localhost or a loopback IP address"},
		"opt-in exposes":              {in: map[string]any{"host": "0.0.0.0", "expose_api": true}, exposed: true},
		"opt-in from an env string":   {in: map[string]any{"host": "192.0.2.10", "expose_api": "true"}, exposed: true},
		"opt-in not a boolean":        {in: map[string]any{"host": "0.0.0.0", "expose_api": "yes"}, errHas: "expose_api must be true or false"},
		"opt-in wrong type":           {in: map[string]any{"host": "0.0.0.0", "expose_api": 1}, errHas: "expose_api must be true or false"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, stripped, err := parseStartOptions("sup_api", tc.in)
			require.NoError(t, err)
			exposed, err := checkAPIExposure("sup_api", stripped)
			if tc.errHas != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.errHas)
				assert.Contains(t, err.Error(), "sup_api", "the error names the backend")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.exposed, exposed)
			_, hasOptIn := stripped["expose_api"]
			assert.False(t, hasOptIn, "expose_api is stripped before Configure")
			host, hasHost := stripped["host"]
			switch {
			case tc.hostRemoved:
				assert.False(t, hasHost, "an empty or null host leaves the backend its loopback default")
			case tc.in != nil:
				assert.Equal(t, tc.in["host"], host, "host reaches Configure as written")
			}
		})
	}
}

// Other keys survive the strip and reach Configure, in a copy.
func TestParseStartOptionsKeepsTheOtherKeys(t *testing.T) {
	in := map[string]any{"start_mode": "on_demand", "port": 8079, "log_level": "INFO"}
	_, _, stripped, err := parseStartOptions("sup_keep", in)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"port": 8079, "log_level": "INFO"}, stripped)
	assert.Equal(t, "on_demand", in["start_mode"], "the original map is untouched")
}

// An on-demand entry is configured at agent start but not started: no
// process, no monitor, phase Declared, and the stripped map reaches
// Configure. An eager sibling starts as before.
func TestConfigureAllConfiguresAnOnDemandEntryWithoutStartingIt(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	lazy := newStub(rec, "lazy")
	eager := newStub(rec, "eager")
	backend.Register("sup_lazy", lazy)
	backend.Register("sup_eager", eager)

	require.NoError(t, s.ConfigureAll(map[string]any{
		"sup_lazy":  map[string]any{"start_mode": "on_demand", "start_timeout": 3, "port": 1},
		"sup_eager": nil,
	}, config.BackendCommons{}, background))

	assert.Equal(t, 1, rec.count("configure:lazy"), "an on-demand entry is configured")
	assert.Equal(t, 0, rec.count("start:lazy"), "but not started")
	assert.Equal(t, 0, rec.count("monitor:sup_lazy"), "and not monitored")
	assert.Equal(t, 1, rec.count("start:eager"))
	assert.Equal(t, 1, rec.count("monitor:sup_eager"))
	p, _ := s.Phase("sup_lazy")
	assert.Equal(t, Declared, p)
	e, _ := s.entryFor("sup_lazy")
	assert.Equal(t, startOnDemand, e.mode)
	assert.Equal(t, 3*time.Second, e.budget)
	assert.Equal(t, map[string]any{"port": 1}, e.config, "the stripped copy is the entry's config")
	assert.Equal(t, map[string]any{"port": 1}, lazy.configuredWith, "and the one Configure received")
	s.StopAll(context.Background())
	assert.Equal(t, 0, rec.count("stop:lazy"), "nothing to stop for an entry that never started")
}

// Validation happens before anything is configured or started: a bad key
// on the second entry leaves the first untouched.
func TestConfigureAllRefusesABadStartKeyBeforeStartingAnything(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	backend.Register("sup_good_key", newStub(rec, "good_key"))
	backend.Register("sup_bad_key", newStub(rec, "bad_key"))

	err := s.ConfigureAll(map[string]any{
		"sup_good_key": nil,
		"sup_bad_key":  map[string]any{"start_mode": "sometimes"},
	}, config.BackendCommons{}, background)

	require.Error(t, err)
	assert.Contains(t, err.Error(), `start_mode "sometimes"`)
	assert.Empty(t, rec.snapshot(), "nothing is configured or started")
	assert.Empty(t, s.Declared())
}

// A backend API off loopback without the opt-in is refused before anything
// starts; with it, the backend starts and Configure never sees expose_api.
func TestConfigureAllKeepsBackendAPIsOnLoopbackUnlessExposed(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	backend.Register("sup_api_local", newStub(rec, "api_local"))
	backend.Register("sup_api_open", newStub(rec, "api_open"))

	err := s.ConfigureAll(map[string]any{
		"sup_api_local": map[string]any{"host": "127.0.0.1"},
		"sup_api_open":  map[string]any{"host": "0.0.0.0"},
	}, config.BackendCommons{}, background)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sup_api_open")
	assert.Contains(t, err.Error(), "expose_api: true")
	assert.Empty(t, rec.snapshot(), "nothing is configured or started")

	rec2 := &recorder{}
	s2 := newTestSupervisor(t, rec2, nil, nil)
	logs := &lockedBuffer{}
	s2.logger = slog.New(slog.NewTextHandler(logs, nil))
	t.Cleanup(func() { s2.StopAll(context.Background()) })
	open := newStub(rec2, "api_open2")
	backend.Register("sup_api_open2", open)
	blank := newStub(rec2, "api_blank")
	backend.Register("sup_api_blank", blank)
	openEntry := map[string]any{"host": "0.0.0.0", "expose_api": true, "port": 8072}
	require.NoError(t, s2.ConfigureAll(map[string]any{
		"sup_api_open2": openEntry,
		"sup_api_blank": map[string]any{"host": ""},
	}, config.BackendCommons{}, background))
	assert.Equal(t, 1, rec2.count("start:api_open2"))
	assert.Equal(t, map[string]any{"host": "0.0.0.0", "port": 8072}, open.configuredWith, "expose_api never reaches Configure")
	assert.Equal(t, map[string]any{}, blank.configuredWith, "an empty host never reaches Configure")
	assert.Equal(t, true, openEntry["expose_api"], "the caller's entry keeps expose_api")
	assert.Contains(t, logs.String(), "backend API exposed off loopback")
	assert.Contains(t, logs.String(), "backend=sup_api_open2")
	assert.NotContains(t, logs.String(), "backend=sup_api_blank")
}

// lockedBuffer collects log output written from more than one goroutine.
type lockedBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// A Configure failure on an on-demand entry aborts the start like an eager
// one: a bad configuration must not wait for the first policy to surface.
func TestConfigureAllFailsWhenAnOnDemandEntryDoesNotConfigure(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	lazy := newStub(rec, "lazy_bad")
	lazy.configureErr = errors.New("bad port")
	backend.Register("sup_lazy_bad", lazy)

	err := s.ConfigureAll(map[string]any{"sup_lazy_bad": map[string]any{"start_mode": "on_demand"}}, config.BackendCommons{}, background)

	require.EqualError(t, err, "bad port")
	assert.Equal(t, 0, rec.count("start:lazy_bad"))
}

// EnsureStarted answers from the phase and launches at most one start for a
// Declared entry, without blocking its caller (it is called under the policy
// manager's apply mutex).
func TestEnsureStartedLaunchesOneStartForConcurrentCalls(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	lazy := newStub(rec, "lazy_once")
	lazy.startBlocks = make(chan struct{})
	backend.Register("sup_lazy_once", lazy)
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_lazy_once": map[string]any{"start_mode": "on_demand"}}, config.BackendCommons{}, background))
	rec.reset()

	var wg sync.WaitGroup
	states := make([]policymgr.StartState, 20)
	errs := make([]error, 20)
	for i := range states {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			states[i], errs[i] = s.EnsureStarted("sup_lazy_once")
		}(i)
	}
	wg.Wait()

	for i := range states {
		require.NoError(t, errs[i])
		assert.Equal(t, policymgr.StartStarting, states[i], "every caller is told the backend is starting")
	}
	require.Eventually(t, func() bool { return lazy.startCalls.Load() == 1 }, 5*time.Second, 5*time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	assert.Equal(t, int32(1), lazy.startCalls.Load(), "exactly one start is launched")
	p, _ := s.Phase("sup_lazy_once")
	assert.Equal(t, Starting, p)
	close(lazy.startBlocks)
	require.Eventually(t, func() bool { p, _ := s.Phase("sup_lazy_once"); return p == Running }, 5*time.Second, 5*time.Millisecond)
	state, err := s.EnsureStarted("sup_lazy_once")
	require.NoError(t, err)
	assert.Equal(t, policymgr.StartRunning, state)
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, int32(1), lazy.startCalls.Load(), "the other callers launched nothing: one goroutine, one start")
}

// A successful on-demand start registers the monitor once, marks the entry
// Running and hands the deferred policies to the applier; a restart later
// does not register the monitor again.
func TestOnDemandStartRegistersTheMonitorOnceAndReplays(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	lazy := newStub(rec, "lazy_ok")
	backend.Register("sup_lazy_ok", lazy)
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_lazy_ok": map[string]any{"start_mode": "on_demand"}}, config.BackendCommons{}, background))
	rec.reset()

	state, err := s.EnsureStarted("sup_lazy_ok")
	require.NoError(t, err)
	assert.Equal(t, policymgr.StartStarting, state)
	require.Eventually(t, func() bool { return rec.count("apply:sup_lazy_ok") == 1 }, 5*time.Second, 5*time.Millisecond, "the deferred policies are replayed after the start")

	assert.Equal(t, 1, rec.count("start:lazy_ok"))
	assert.Equal(t, 1, rec.count("monitor:sup_lazy_ok"))
	assert.Equal(t, 0, rec.count("configure:lazy_ok"), "configured at agent start, not again")
	require.NoError(t, s.Restart(context.Background(), "sup_lazy_ok", "health"))
	assert.Equal(t, 1, rec.count("monitor:sup_lazy_ok"), "the monitor binds the backend object once")
}

// The budget reaches the backend through its start context.
func TestOnDemandStartCarriesTheReadinessBudget(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	lazy := newStub(rec, "lazy_budget")
	var seen time.Duration
	lazy.onStart = func(ctx context.Context, _ context.CancelFunc) { seen = backend.ReadinessBudgetFrom(ctx) }
	backend.Register("sup_lazy_budget", lazy)
	eager := newStub(rec, "eager_budget")
	var eagerSeen time.Duration
	eager.onStart = func(ctx context.Context, _ context.CancelFunc) { eagerSeen = backend.ReadinessBudgetFrom(ctx) }
	backend.Register("sup_eager_budget", eager)
	require.NoError(t, s.ConfigureAll(map[string]any{
		"sup_lazy_budget":  map[string]any{"start_mode": "on_demand", "start_timeout": 7},
		"sup_eager_budget": nil,
	}, config.BackendCommons{}, background))

	_, err := s.EnsureStarted("sup_lazy_budget")
	require.NoError(t, err)
	require.Eventually(t, func() bool { p, _ := s.Phase("sup_lazy_budget"); return p == Running }, 5*time.Second, 5*time.Millisecond)

	assert.Equal(t, 7*time.Second, seen)
	assert.Equal(t, time.Duration(0), eagerSeen, "an eager start keeps the unbounded loop")
}

// A failed on-demand start leaves the entry Failed with the error registered
// and remembered: the next EnsureStarted answers that error instead of
// launching again (the retry timer, not the policy, drives the next
// attempt).
func TestOnDemandStartFailureIsRememberedByEnsureStarted(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	lazy := newStub(rec, "lazy_fail")
	lazy.startErrs = []error{errors.New("no binary")}
	backend.Register("sup_lazy_fail", lazy)
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_lazy_fail": map[string]any{"start_mode": "on_demand"}}, config.BackendCommons{}, background))
	rec.reset()

	_, err := s.EnsureStarted("sup_lazy_fail")
	require.NoError(t, err)
	require.Eventually(t, func() bool { p, _ := s.Phase("sup_lazy_fail"); return p == Failed }, 5*time.Second, 5*time.Millisecond)

	require.Eventually(t, func() bool { return rec.count("error:sup_lazy_fail:no binary") == 1 }, 5*time.Second, 5*time.Millisecond, "the start error is registered with the state manager")
	assert.Equal(t, 0, rec.count("monitor:sup_lazy_fail"))
	_, err = s.EnsureStarted("sup_lazy_fail")
	require.EqualError(t, err, "no binary")
	time.Sleep(20 * time.Millisecond)
	assert.Equal(t, int32(1), lazy.startCalls.Load(), "a Failed entry is not started again by a policy")
}

// A restart that brings a Failed on-demand entry up to Running clears the
// remembered start error; a later Failed reached by another route must not
// answer that stale error.
func TestEnsureStartedDoesNotAnswerAStaleErrorAfterARestartClearsIt(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	lazy := newStub(rec, "lazy_stale_fail")
	lazy.startErrs = []error{errors.New("no binary")}
	backend.Register("sup_lazy_stale_fail", lazy)
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_lazy_stale_fail": map[string]any{"start_mode": "on_demand"}}, config.BackendCommons{}, background))

	_, err := s.EnsureStarted("sup_lazy_stale_fail")
	require.NoError(t, err)
	require.Eventually(t, func() bool { p, _ := s.Phase("sup_lazy_stale_fail"); return p == Failed }, 5*time.Second, 5*time.Millisecond)
	_, err = s.EnsureStarted("sup_lazy_stale_fail")
	require.EqualError(t, err, "no binary", "the old error is remembered before the restart")

	require.NoError(t, s.Restart(context.Background(), "sup_lazy_stale_fail", "operator retry"))
	require.Eventually(t, func() bool { p, _ := s.Phase("sup_lazy_stale_fail"); return p == Running }, 5*time.Second, 5*time.Millisecond)

	e, _ := s.entryFor("sup_lazy_stale_fail")
	e.mu.Lock()
	e.phase = Failed
	e.mu.Unlock()

	_, err = s.EnsureStarted("sup_lazy_stale_fail")
	require.EqualError(t, err, "backend failed to start: sup_lazy_stale_fail", "the restart cleared the old error, so this Failed has none of its own")
}

// EnsureStarted on an undeclared name, on a stopped entry, and on an eager
// entry that is already running.
func TestEnsureStartedAnswersByPhase(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	backend.Register("sup_eager_es", newStub(rec, "eager_es"))
	lazy := newStub(rec, "lazy_es")
	backend.Register("sup_lazy_es", lazy)
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_eager_es": nil, "sup_lazy_es": map[string]any{"start_mode": "on_demand"}}, config.BackendCommons{}, background))

	_, err := s.EnsureStarted("sup_unknown_es")
	require.EqualError(t, err, "backend is not declared: sup_unknown_es")
	state, err := s.EnsureStarted("sup_eager_es")
	require.NoError(t, err)
	assert.Equal(t, policymgr.StartRunning, state)

	s.StopAll(context.Background())
	_, err = s.EnsureStarted("sup_lazy_es")
	require.ErrorIs(t, err, ErrStopped)
	time.Sleep(20 * time.Millisecond)
	assert.Equal(t, int32(0), lazy.startCalls.Load(), "nothing starts after stop")
}

// A Failed entry with no remembered error (an eager one whose upgrade
// restart failed) still answers an error, never a nil that would defer
// the policy with nothing to replay it.
func TestEnsureStartedAnswersAnErrorForAFailedEntryWithoutOne(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	backend.Register("sup_eager_failed", newStub(rec, "eager_failed"))
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_eager_failed": nil}, config.BackendCommons{}, background))
	e, _ := s.entryFor("sup_eager_failed")
	e.mu.Lock()
	e.phase = Failed
	e.mu.Unlock()

	_, err := s.EnsureStarted("sup_eager_failed")

	require.EqualError(t, err, "backend failed to start: sup_eager_failed")
}

// An eager entry is Declared only while ConfigureAll is configuring it; a
// policy arriving in that window must not launch a second start.
func TestEnsureStartedDoesNotStartAnEagerEntryStillBeingConfigured(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	eager := newStub(rec, "eager_cfg")
	var seen error
	eager.onConfigure = func() { _, seen = s.EnsureStarted("sup_eager_cfg") }
	backend.Register("sup_eager_cfg", eager)

	require.NoError(t, s.ConfigureAll(map[string]any{"sup_eager_cfg": nil}, config.BackendCommons{}, background))

	require.EqualError(t, seen, "backend is not started yet: sup_eager_cfg")
	assert.Equal(t, int32(1), eager.startCalls.Load(), "started once, by ConfigureAll")
}

// A stop landing during an on-demand start wins: the entry stays Stopped,
// the process that came up is stopped by StopAll's second loop, and no
// monitor or replay follows.
func TestOnDemandStartYieldsToStopAll(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	lazy := newStub(rec, "lazy_stop")
	lazy.startBlocks = make(chan struct{})
	lazy.ignoreCancel = true
	backend.Register("sup_lazy_stop", lazy)
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_lazy_stop": map[string]any{"start_mode": "on_demand"}}, config.BackendCommons{}, background))
	rec.reset()
	_, err := s.EnsureStarted("sup_lazy_stop")
	require.NoError(t, err)
	require.Eventually(t, func() bool { return lazy.startCalls.Load() == 1 }, 5*time.Second, 5*time.Millisecond)

	stopped := make(chan struct{})
	go func() { s.StopAll(context.Background()); close(stopped) }()
	require.Eventually(t, func() bool { p, _ := s.Phase("sup_lazy_stop"); return p == Stopped }, 5*time.Second, 5*time.Millisecond)
	close(lazy.startBlocks)
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("StopAll did not return")
	}

	assert.Equal(t, 1, rec.count("stop:lazy_stop"), "the process that came up is stopped by StopAll")
	assert.Equal(t, 0, rec.count("monitor:sup_lazy_stop"))
	assert.Equal(t, 0, rec.count("apply:sup_lazy_stop"))
}

// A restart that takes the entry's restart mutex before the launched
// on-demand start does brings the backend up itself; the start then finds
// the entry Running and starts nothing, instead of cancelling the run
// context the restart installed and starting a second process.
func TestStartDeclaredSkipsAnEntryARestartBroughtUp(t *testing.T) {
	rec := &recorder{}
	s := newTestSupervisor(t, rec, nil, nil)
	t.Cleanup(func() { s.StopAll(context.Background()) })
	lazy := newStub(rec, "lazy_raced")
	backend.Register("sup_lazy_raced", lazy)
	require.NoError(t, s.ConfigureAll(map[string]any{"sup_lazy_raced": map[string]any{"start_mode": "on_demand"}}, config.BackendCommons{}, background))
	e, _ := s.entryFor("sup_lazy_raced")
	rec.reset()

	// Hold the restart mutex as a restart in flight would, launch the
	// on-demand start, then bring the entry up the way that restart does.
	e.restartMu.Lock()
	state, err := s.EnsureStarted("sup_lazy_raced")
	require.NoError(t, err)
	assert.Equal(t, policymgr.StartStarting, state)
	e.mu.Lock()
	e.phase = Running
	e.mu.Unlock()
	e.restartMu.Unlock()

	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, int32(0), lazy.startCalls.Load(), "the launched start must not start a backend a restart brought up")
	p, _ := s.Phase("sup_lazy_raced")
	assert.Equal(t, Running, p)
	assert.Equal(t, 0, rec.count("apply:sup_lazy_raced"), "and it replays nothing: the restart's own replay covered the deferred policies")
}
