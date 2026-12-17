package policy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/config"
	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/gnmi"
	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/mapping"
	"github.com/netboxlabs/orb-agent/orb-discovery/gnmi-discovery/metrics"
)

// targetHostIP returns the bare IP literal from a policy target host, suitable
// for exact-matching against discovered address strings: strips any :port,
// unbrackets an IPv6 literal, and drops an IPv6 zone id. Returns "" for a host
// with no embedded IP (e.g. a DNS name) so AssignPrimaryIP no-ops.
func targetHostIP(host string) string {
	h := host
	if hp, _, err := net.SplitHostPort(host); err == nil {
		h = hp // strips :port; unbrackets [2001:db8::1]
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[") // bare bracketed IPv6 w/o port
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i] // drop zone id (fe80::1%eth0)
	}
	if net.ParseIP(h) == nil {
		return "" // DNS name / not an IP literal -> no primary-IP match
	}
	return h
}

// errEarlyStreamFailure marks a subscription that produced an error BEFORE it
// ever yielded a notification — i.e. the mode is unviable, not merely flapping.
// The real gnmic transport reports an ON_CHANGE rejection ASYNCHRONOUSLY on the
// error channel (Subscribe itself returns nil), so the auto ladder can only
// distinguish "mode unsupported" from "transient drop" by whether the stream was
// ever productive. The auto branch downgrades on this sentinel; explicit
// on_change/sample modes treat it like any other error (reconnect at same mode).
var errEarlyStreamFailure = errors.New("early stream failure")

// Runner owns the subscriptions for one policy.
type Runner struct {
	ctx      context.Context
	cancel   context.CancelFunc
	logger   *slog.Logger
	name     string
	policy   config.Policy
	client   diode.Client
	dialer   gnmi.Dialer
	store    *mapping.Store
	runStore *RunStore
	wg       sync.WaitGroup

	backoffBase  time.Duration // initial reconnect backoff; tests shorten it
	setupTimeout time.Duration // bounds Capabilities and the path probe; tests shorten it
	// backoffCap and credentialBackoffCap cap the reconnect backoff; see
	// setupHistory.slowBackoff. Tests shorten them.
	backoffCap, credentialBackoffCap time.Duration

	mu     sync.Mutex
	states map[string]*targetState // by host

	// subscribed records every host that has a target loop, so a rescan probes
	// only newcomers. It is deliberately not r.states: a later change that
	// recorded rejected addresses in states for visibility would make every
	// address a member and silently stop rescan from ever finding anything.
	// Entries are never removed — a loop retries for the life of the policy.
	subscribed map[string]struct{}
}

type targetState struct {
	ActiveMode     string
	FallbackReason string
	LastSync       time.Time // last completed initial-sync / snapshot boundary
	LastFlush      time.Time // last successful Diode ingest
	LastError      string
	DegradedReason string    // why the session runs degraded; cleared by a clean setup
	lastProfile    string    // last profile selected for this host; gates the selection log
	connWorked     time.Time // when the current connection first synced or flushed
	connDelivered  bool      // the current connection got a notification or a Get answer
}

// capsAttempts is how many consecutive transient Capabilities failures a target
// redials through before it goes on with the _base profile.
const capsAttempts = 3

const (
	// defaultBackoffCap is the longest wait between a target's connection attempts.
	defaultBackoffCap = 30 * time.Second
	// defaultCredentialBackoffCap replaces it while the target's credentials
	// have only ever been refused: retrying every 30 s only repeats the refusal.
	defaultCredentialBackoffCap = 15 * time.Minute
)

// setupHistory is what a target's earlier connections said about their setup.
// It lives as long as the target loop, and only that goroutine touches it.
type setupHistory struct {
	capsFailures int  // consecutive transient Capabilities failures
	credsRefused bool // this attempt's Capabilities refused the credentials
	credsWorked  bool // Capabilities answered, or a connection synced
	credsWarned  bool // a refusal of credentials that never worked was logged at WARN
}

// slowBackoff reports whether the attempt that just ended had its credentials
// refused, and they have never worked.
func (h *setupHistory) slowBackoff() bool {
	return h.credsRefused && !h.credsWorked
}

// quiet reports whether this attempt repeats a refusal of credentials that
// never worked, which has had its WARN: its lines say nothing new.
func (h *setupHistory) quiet() bool {
	return h.slowBackoff() && h.credsWarned
}

// logLevel is WARN, or DEBUG for a quiet attempt.
func (h *setupHistory) logLevel() slog.Level {
	if h.quiet() {
		return slog.LevelDebug
	}
	return slog.LevelWarn
}

// stepDownLevel is INFO for a ladder step-down line, or DEBUG when a quiet
// attempt's rung failed on the same refusal of the credentials.
func (h *setupHistory) stepDownLevel(rungErr error) slog.Level {
	if h.quiet() && credentialRefusal(rungErr) {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}

// attemptLogged notes, once an attempt is logged, that a refusal of credentials
// that never worked has had its one WARN.
func (h *setupHistory) attemptLogged() {
	if h.slowBackoff() {
		h.credsWarned = true
	}
}

// credentialRefusal reports whether a Capabilities error is the device
// refusing the credentials.
func credentialRefusal(err error) bool {
	switch status.Code(err) {
	case codes.Unauthenticated, codes.PermissionDenied:
		return true
	default:
		return false
	}
}

// reconnectBackoff is a target's delay between connection attempts.
type reconnectBackoff struct {
	base, next time.Duration
}

func newReconnectBackoff(base time.Duration) *reconnectBackoff {
	return &reconnectBackoff{base: base, next: base}
}

// delay returns the wait before the next attempt, capped at ceiling, and
// doubles it for the one after.
func (b *reconnectBackoff) delay(ceiling time.Duration) time.Duration {
	d := min(b.next, ceiling)
	b.next = min(2*d, ceiling)
	return d
}

// reset starts the delay again from the base.
func (b *reconnectBackoff) reset() { b.next = b.base }

// NewRunner creates a runner for a policy.
func NewRunner(ctx context.Context, logger *slog.Logger, name string, policy config.Policy,
	client diode.Client, dialer gnmi.Dialer, store *mapping.Store,
) (*Runner, error) {
	rctx, cancel := context.WithCancel(ctx)
	return &Runner{
		ctx: rctx, cancel: cancel, logger: logger, name: name, policy: policy,
		client: client, dialer: dialer, store: store,
		runStore:             NewRunStore(),
		backoffBase:          time.Second,
		backoffCap:           defaultBackoffCap,
		credentialBackoffCap: defaultCredentialBackoffCap,
		setupTimeout:         gnmi.SetupTimeout,
		states:               map[string]*targetState{},
		subscribed:           map[string]struct{}{},
	}, nil
}

// Runs returns the recent flush runs for this policy (newest first), for /status.
func (r *Runner) Runs() []*Run { return r.runStore.GetRunsForPolicy(r.name) }

// Start launches the target sweep, which expands and probes before starting one
// goroutine per admitted target.
//
// The wg.Add here is load-bearing and must stay on this side of the return:
// StartPolicy calls Start under the manager lock precisely so that wg.Add
// happens-before any StopPolicy's wg.Wait. An uncounted sweep goroutine would
// let Stop return while the sweep is still probing, leaving it to outlive its
// own runner, and would race wg.Add against an unblocking wg.Wait.
func (r *Runner) Start() {
	r.wg.Add(1)
	go r.sweep()
}

// Stop cancels all goroutines and waits.
func (r *Runner) Stop() error {
	r.cancel()
	r.wg.Wait()
	return nil
}

func (r *Runner) setState(host string, fn func(*targetState)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.states[host]; ok {
		fn(s)
	}
}

// markSynced records a completed sync of host's current connection.
func (r *Runner) markSynced(host string) {
	r.setState(host, func(s *targetState) {
		s.LastSync = time.Now()
		if s.connWorked.IsZero() {
			s.connWorked = s.LastSync
		}
	})
}

// markDelivered records that host's current connection got something from
// the device: a stream notification or a Get answer.
func (r *Runner) markDelivered(host string) {
	r.setState(host, func(s *targetState) { s.connDelivered = true })
}

// markWorking records that host's current connection flushed what the device
// delivered, so a target with no hostname leaf that ingests by netbox_id
// counts as working. A flush of nothing, as a SAMPLE tick makes, does not.
func (r *Runner) markWorking(host string) {
	r.setState(host, func(s *targetState) {
		if s.connDelivered && s.connWorked.IsZero() {
			s.connWorked = time.Now()
		}
	})
}

// connWorkedAt returns when host's connection first synced or flushed and
// starts the next connection's record; zero if it did neither.
func (r *Runner) connWorkedAt(host string) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.states[host]
	if !ok {
		return time.Time{}
	}
	at := s.connWorked
	s.connWorked = time.Time{}
	s.connDelivered = false
	return at
}

// targetLoop owns the per-target in-memory model and debouncer for the whole
// lifetime of the target (NOT per connection). This is what lets the model
// survive reconnects (spec §9): a flap reconnects, the fresh initial sync
// re-marks the live paths, and generation pruning removes only what genuinely
// disappeared — no full re-ingest churn, no leaked debouncer goroutines.
func (r *Runner) targetLoop(t config.Target, startDelay time.Duration) {
	defer r.wg.Done()
	if startDelay > 0 {
		select {
		case <-time.After(startDelay):
		case <-r.ctx.Done():
			return
		}
	}
	model := mapping.NewDeviceModel()
	deb := NewDebouncer(time.Duration(r.policy.Config.DebounceMs) * time.Millisecond)
	defer deb.Stop()

	metrics.GetTargetsActive().Add(r.ctx, 1)
	defer metrics.GetTargetsActive().Add(r.ctx, -1)

	// Single-flight, ctx-aware ingest retry (H-5): exactly one timer per target.
	// A failed flush Reset()s it (replacing any pending fire, never stacking);
	// it fires deb.Trigger only while the runner is still running, and is
	// stopped on shutdown so no flush happens post-cancel.
	retry := time.AfterFunc(time.Hour, func() {
		if r.ctx.Err() == nil {
			deb.Trigger()
		}
	})
	retry.Stop()
	defer retry.Stop()

	backoff := newReconnectBackoff(r.backoffBase)
	first := true
	var hist setupHistory
	for {
		if r.ctx.Err() != nil {
			return
		}
		if !first {
			metrics.GetReconnects().Add(r.ctx, 1)
		}
		first = false
		hist.credsRefused = false
		err := r.runOnce(t, model, deb, retry, &hist)
		if r.ctx.Err() != nil {
			return
		}
		if workedAt := r.connWorkedAt(t.Host); !workedAt.IsZero() {
			// A connection that synced, or flushed what the device delivered,
			// worked, whatever ended it. It
			// resets the backoff only if it then lasted, or a device that drops
			// right after each sync would be redialled at the base delay for ever.
			hist.credsWorked = true
			if time.Since(workedAt) >= max(r.backoffCap, backoff.next) {
				backoff.reset()
			}
		} else if hist.capsFailures >= capsAttempts {
			// A connection on _base that never synced earns no shortcut: the
			// next ones go through Capabilities again before giving up on it.
			hist.capsFailures = 0
		}
		if err != nil {
			r.logger.Log(r.ctx, hist.logLevel(), "gnmi target loop error", "policy", r.name, "host", t.Host, "error", err)
			r.setState(t.Host, func(s *targetState) { s.LastError = err.Error() })
		}
		hist.attemptLogged()
		ceiling := r.backoffCap
		if hist.slowBackoff() {
			ceiling = r.credentialBackoffCap
		}
		select {
		case <-time.After(backoff.delay(ceiling)):
		case <-r.ctx.Done():
			return
		}
	}
}

// runOnce dials, selects a profile, resolves the delivery mode, and runs ONE
// connection's worth of delivery. It returns when the connection ends (error or
// ctx). In auto mode it walks the fallback ladder on a subscribe-time rejection
// OR an early stream failure (a stream that errors before yielding any data —
// how the real gnmic transport reports an async ON_CHANGE rejection). A stream
// error AFTER data (a productive flap) is returned as-is so targetLoop reconnects
// and re-attempts the preferred mode — a transient ON_CHANGE drop never
// permanently demotes the target. Explicit on_change/sample modes never
// auto-downgrade; they return the error to reconnect at the same mode.
func (r *Runner) runOnce(t config.Target, model *mapping.DeviceModel, deb *Debouncer, retry *time.Timer, hist *setupHistory) error {
	tls := t.ResolvedTLS()
	sess, err := r.dialer.Dial(r.ctx, gnmi.TargetSpec{
		Host: t.Host, Username: t.ResolvedUsername(), Password: t.ResolvedPassword(),
		SkipVerify: tls.SkipVerify, Insecure: tls.Insecure, Origin: t.ResolvedOrigin(),
		CAFile: tls.CAFile, CertFile: tls.CertFile, KeyFile: tls.KeyFile,
		SetupTimeout: r.setupTimeout,
	})
	if err != nil {
		return err
	}
	defer func() { _ = sess.Close() }()

	// Why this connection runs with less than the device offers: recorded in
	// status as it is found. Setup's reasons hold for the connection, and the
	// last Get poll's is replaced by the next poll's.
	var setupReason, probeReason, pollReason string
	record := func() {
		var reasons []string
		for _, s := range []string{setupReason, probeReason, pollReason} {
			if s != "" {
				reasons = append(reasons, s)
			}
		}
		joined := strings.Join(reasons, "; ")
		r.setState(t.Host, func(s *targetState) { s.DegradedReason = joined })
	}
	// setupDone records how setup went once delivery starts, which clears the
	// reason after a clean setup. A stream also carries the paths its probe
	// kept without an answer; Get uses no probe.
	setupDone := func(streaming bool) {
		probeReason = ""
		if n := len(sess.InconclusivePaths()); streaming && n > 0 {
			probeReason = fmt.Sprintf("path probe got no answer for %d path(s); subscribed to them unverified", n)
		}
		record()
	}
	pollDone := func(carried int) {
		pollReason = ""
		if carried > 0 {
			pollReason = fmt.Sprintf("the last Get poll failed on some paths; %d value(s) kept from the poll before", carried)
		}
		record()
	}

	// Capabilities picks the profile and the encodings for the whole connection,
	// so a transient failure redials rather than settling for _base. After
	// capsAttempts in a row the target goes on with _base, as a device that
	// never answers Capabilities but serves Subscribe needs. Any other error is
	// the device's answer and falls back to _base at once.
	// How Capabilities failed when the connection goes on without it; the
	// reason is worded once the profile in use is known.
	var capsNote string
	afterSync := false
	capCtx, cancelCaps := context.WithTimeout(r.ctx, r.setupTimeout)
	caps, capErr := sess.Capabilities(capCtx)
	cancelCaps()
	if capErr != nil {
		if r.ctx.Err() != nil {
			return nil
		}
		metrics.GetCapabilityErrors().Add(r.ctx, 1)
		hist.credsRefused = credentialRefusal(capErr)
		if gnmi.Transient(capErr) {
			hist.capsFailures++
			if hist.capsFailures < capsAttempts {
				return fmt.Errorf("capabilities: %w", capErr)
			}
			if hist.capsFailures == capsAttempts {
				capsNote = fmt.Sprintf("capabilities failed on %d attempts in a row (%v)", capsAttempts, capErr)
			} else {
				// An earlier connection without Capabilities worked, so this one
				// did not redial.
				capsNote = fmt.Sprintf("capabilities failed (%v)", capErr)
				afterSync = true
			}
		}
		r.logger.Log(r.ctx, hist.logLevel(), "gnmi capabilities failed", "policy", r.name, "host", t.Host, "error", capErr)
		r.setState(t.Host, func(s *targetState) { s.LastError = "capabilities: " + capErr.Error() })
	} else {
		hist.capsFailures = 0
		hist.credsWorked = true
	}
	profile := r.selectProfile(t, caps)
	if capsNote != "" {
		using := "using the _base profile"
		if t.Profile != "" && profile.Name == t.Profile {
			using = "keeping the pinned profile " + profile.Name + ", without negotiated encodings"
		}
		setupReason = capsNote + "; " + using
		if afterSync {
			setupReason += ", as on an earlier connection that worked"
		}
		record()
	}
	if profile.Device.Hostname != "" {
		// The device's identity: no refused subscription is retried without it.
		sess.PinPaths(profile.Device.Hostname)
	}
	defaults := config.MergeDefaults(&r.policy.Config.Defaults, t.OverrideDefaults)
	// Capabilities vendor is the lowest-precedence discovered manufacturer source
	// (chassis mfg-name and the policy default both override it in Translate).
	discoveredVendor := ""
	if caps != nil {
		discoveredVendor = caps.Vendor
	}

	warnedNoIdentity := false // rate-limit the no-identity warning to once per connection
	// The downgrade to sample/get is logged, so without this a target that is
	// discovering normally over a fallback mode says only that on_change was
	// unavailable and nothing else, which reads as a failure. Logged once per
	// connection, like the warning above, so a steady target stays quiet.
	loggedFirstFlush := false

	// An unscoped VLAN is a config mistake, not an event: the policy either sets a
	// scope or it does not. Logged once per connection so a flush-driven backend
	// does not repeat it on every update. A fresh runOnce on reconnect re-arms it,
	// which is why this is a local and not a Runner field.
	var unscopedVLANs unscopedVLANWarner

	// Mapper warnings name the policy and host, and each skipped LAG membership
	// is logged once per connection rather than on every flush.
	mapLogger := r.logger.With("policy", r.name, "host", t.Host)
	var lagWarned mapping.LagWarnings

	// Config capture (options.capture_config): fetch the CONFIG datastore once per
	// connection — on the first flush, which fires right after the initial sync —
	// redact it, and cache it for subsequent flushes. A fresh runOnce on reconnect
	// resets these, so config is re-fetched after a re-sync. A fetch failure logs
	// WARN and leaves configRaw empty: the inventory flush proceeds without config.
	var configRaw []byte
	configFetched := false
	maybeCaptureConfig := func() {
		if !r.policy.Config.Options.ConfigCaptureEnabled() || configFetched {
			return
		}
		configFetched = true // attempt once per connection, regardless of outcome
		raw, cerr := sess.GetConfig(r.ctx)
		if cerr != nil {
			r.logger.Warn("config capture failed", "policy", r.name, "host", t.Host, "error", cerr)
			return
		}
		configRaw = mapping.RedactConfig(raw)
	}

	// asset_tag resolution (defaults.asset_tag): literal or a "/"-prefixed gNMI
	// path reference, resolved once per connection and cached. A path reference is
	// looked up in the snapshot first, then via a targeted Get (the curated
	// subscription does not collect arbitrary leaves), so an operator can point at
	// whatever leaf carries the asset tag — mirroring snmp-discovery's OID-or-literal
	// mechanism. Vetted (placeholder / 50-rune cap / non-printable); unresolved →
	// left unset.
	var assetTag string
	assetResolved := false
	resolveAssetTag := func(snap map[string]any) {
		if assetResolved {
			return
		}
		assetResolved = true
		raw := defaults.AssetTag
		if raw == "" {
			return
		}
		fetch := func(path string) (string, bool) {
			n, _, gerr := sess.GetOnce(r.ctx, []string{path})
			if gerr != nil {
				r.logger.Warn("asset_tag reference fetch failed", "policy", r.name, "host", t.Host, "path", path, "error", gerr)
				return "", false
			}
			for _, u := range n.Updates {
				if u.Path == path {
					return fmt.Sprintf("%v", u.Value), true
				}
			}
			return "", false
		}
		if at, ok := mapping.ResolveAssetTag(raw, snap, fetch); ok {
			assetTag = at
		}
	}

	flush := func() {
		maybeCaptureConfig()
		snap := model.Snapshot()
		resolveAssetTag(snap)
		entities := mapping.TranslateWithOptions(profile, snap, defaults, discoveredVendor, &r.policy.Config.Options, mapLogger, &lagWarned)
		dev, _ := entities[0].(*diode.Device) // Translate always emits the Device first
		// A hostname of only whitespace is no name, and is never sent: with a
		// netbox_id it would rename the matched device. The name, the asset_tag
		// and the netbox_id match are all settled before AssignPrimaryIP, which
		// copies the Device into the primary IP.
		blankName := dev != nil && dev.Name != nil && strings.TrimSpace(*dev.Name) == ""
		if blankName {
			dev.Name = nil
		}
		if dev != nil && assetTag != "" {
			dev.AssetTag = &assetTag
		}
		// Q2: thread target netbox_id onto the Device for explicit NetBox matching.
		if t.NetboxID != nil && dev != nil {
			if dev.Metadata == nil {
				dev.Metadata = diode.Metadata{}
			}
			dev.Metadata["source_match"] = diode.Metadata{"netbox_id": *t.NetboxID}
			dropPlaceholders(entities, dev)
		}
		primaryIP := mapping.AssignPrimaryIP(entities, targetHostIP(t.Host))
		// Attach the captured CONFIG datastore (already redacted) to the Device,
		// when capture_config is on and the fetch succeeded. Same post-Translate
		// decoration pattern as AssignPrimaryIP; no-op when configRaw is empty.
		if dev != nil {
			if dc := mapping.NewDeviceConfig(configRaw); dc != nil {
				dev.Config = dc
			}
		}
		// H-1: never ingest a nameless, unidentified device. A flush can fire from
		// an interface-only update or an empty/partial sync before the hostname
		// leaf has arrived; with neither a name nor a netbox_id there is no device
		// identity, so skip until one is known. MED-1: this is also the symptom of
		// a hostname-path mismatch for an unknown vendor on _base, which would
		// otherwise be a permanent silent no-ingest — so count it and warn once.
		hasName := dev != nil && dev.Name != nil
		if !hasName && t.NetboxID == nil {
			metrics.GetFlushSkippedNoIdentity().Add(r.ctx, 1)
			if !warnedNoIdentity {
				warnedNoIdentity = true
				msg := "skipping flush: no device identity (no hostname leaf / netbox_id) — " +
					"check the profile's device.hostname path for this vendor"
				if blankName {
					// The leaf arrived, so the profile is not at fault.
					msg = "skipping flush: no device identity (the hostname is blank and there is no netbox_id) — " +
						"set a hostname on the device, or the target's netbox_id"
				}
				r.logger.Warn(msg, "policy", r.name, "host", t.Host, "profile", profile.Name)
			}
			return
		}
		unscopedVLANs.warn(r.logger, entities, r.name, t.Host)
		// Per-flush run: create it, stamp run_id on every entity, ingest with the
		// run_id/policy in Diode metadata, then close the run completed/failed.
		run := r.runStore.CreateRun(r.name, t.Host)
		annotateEntitiesWithRunID(entities, run.ID)
		// Shrink the wire payload: replace nested Device/Interface references with
		// matcher-only stubs (after annotation, before Ingest). Critically, the
		// stub omits the Device's captured config.running, so the heavy blob rides
		// only on the single top-level Device instead of being duplicated onto
		// every interface/IP/module reference. Mirrors snmp-discovery (#392) and
		// device-discovery (#394).
		mapping.PruneNestedRefs(entities, dev, primaryIP)
		resp, ierr := r.ingest(t.Host, entities, diode.WithIngestMetadata(diode.Metadata{
			"policy_name": r.name, "run_id": run.ID, // keys match snmp/network backends
		}))
		// A nil Go error does NOT mean success — Diode reports per-entity
		// validation/ingestion failures in resp.Errors, which the other backends
		// also check. Distinguish the two: a Go error is a TRANSPORT failure
		// (Diode down) worth retrying; resp.Errors are DETERMINISTIC validation
		// failures that would fail identically on retry, so they are surfaced but
		// not retried (no retry storm).
		transportErr := ierr != nil
		if ierr == nil && resp != nil && len(resp.Errors) > 0 {
			ierr = fmt.Errorf("diode ingest errors: %v", resp.Errors)
		}
		if ierr != nil {
			r.runStore.UpdateRun(r.name, t.Host, run.ID, RunStatusFailed, ierr, len(entities))
			r.logger.Warn("diode ingest failed", "policy", r.name, "host", t.Host, "error", ierr)
			r.setState(t.Host, func(s *targetState) { s.LastError = ierr.Error() })
			metrics.GetIngestErrors().Add(r.ctx, 1)
			if transportErr {
				// MED-6 + H-5: single-flight bounded retry for transient transport
				// failures only. Reset replaces any pending fire (no stacking); the
				// timer's func is ctx-guarded and stopped on shutdown, so a Diode
				// outage self-heals without a flush storm or post-stop firing.
				retry.Reset(5 * time.Second)
			}
			return
		}
		r.runStore.UpdateRun(r.name, t.Host, run.ID, RunStatusCompleted, nil, len(entities))
		first, mode := false, ""
		r.markWorking(t.Host)
		r.setState(t.Host, func(s *targetState) {
			s.LastFlush = time.Now()
			s.LastError = ""
			if !loggedFirstFlush {
				loggedFirstFlush, first, mode = true, true, s.ActiveMode
			}
		})
		if first {
			r.logger.Info("discovery flushed", "policy", r.name, "host", t.Host,
				"active_mode", mode, "entities", len(entities))
		}
		metrics.GetFlushes().Add(r.ctx, 1)
	}

	mode := t.Mode
	if mode == "" {
		mode = r.policy.Config.Mode
	}
	sampleEvery := time.Duration(r.policy.Config.SampleIntervalMs) * time.Millisecond

	switch mode {
	case config.ModeGet:
		setupDone(false)
		r.setState(t.Host, func(s *targetState) { s.ActiveMode = "get" })
		return r.deliverGet(t.Host, sess, profile, model, deb, flush, pollDone)
	case config.ModeSample:
		notes, errs, serr := sess.Subscribe(r.ctx, gnmi.Sample, profile.SubscribePaths(), r.policy.Config.SampleIntervalMs)
		if serr != nil {
			return serr
		}
		setupDone(true)
		r.setState(t.Host, func(s *targetState) { s.ActiveMode = "sample" })
		return r.runOpenStream(t.Host, profile, sampleEvery, notes, errs, model, deb, flush)
	case config.ModeOnChange:
		notes, errs, serr := sess.Subscribe(r.ctx, gnmi.OnChange, profile.SubscribePaths(), 0)
		if serr != nil {
			return serr // explicit on_change: surface failure, do not degrade
		}
		setupDone(true)
		r.setState(t.Host, func(s *targetState) { s.ActiveMode = "on_change"; s.FallbackReason = "" })
		return r.runOpenStream(t.Host, profile, 0, notes, errs, model, deb, flush)
	default: // auto — walk the ladder on subscribe rejection OR early stream failure
		// LOW-2: gNMI advertises no per-path ON_CHANGE capability, so neither a
		// Subscribe error nor an early stream failure can be distinguished from a
		// transient gRPC blip. Either therefore causes a one-connection downgrade
		// to sample; it self-heals on the next reconnect (auto retries on_change
		// first), and the current mode is visible via active_mode/fallback_reason.
		//
		// Two rejection shapes are handled: (a) a SYNCHRONOUS Subscribe error
		// (serr != nil), and (b) the real gnmic transport's ASYNCHRONOUS rejection,
		// where Subscribe returns nil and the error arrives on the stream before any
		// data — surfaced by runOpenStream as errEarlyStreamFailure.
		notes, errs, serr := sess.Subscribe(r.ctx, gnmi.OnChange, profile.SubscribePaths(), 0)
		var ocReason string
		var ocErr error
		if serr == nil {
			setupDone(true)
			r.setState(t.Host, func(s *targetState) { s.ActiveMode = "on_change"; s.FallbackReason = "" })
			err := r.runOpenStream(t.Host, profile, 0, notes, errs, model, deb, flush)
			// A non-early error (productive flap, or ctx-cancel returning nil) goes
			// back to targetLoop to reconnect at the preferred mode — do NOT demote.
			if !errors.Is(err, errEarlyStreamFailure) {
				return err
			}
			ocErr = err
			ocReason = err.Error() // on_change unviable mid-stream → fall through to sample
		} else {
			ocErr = serr
			ocReason = serr.Error()
		}
		if r.ctx.Err() != nil {
			return nil // ctx cancelled during/after on_change attempt
		}

		r.logger.Log(r.ctx, hist.stepDownLevel(ocErr), "on_change not available, using sample", "policy", r.name, "host", t.Host, "reason", ocReason)
		metrics.GetModeFallbacks().Add(r.ctx, 1)
		notes, errs, s2 := sess.Subscribe(r.ctx, gnmi.Sample, profile.SubscribePaths(), r.policy.Config.SampleIntervalMs)
		if s2 == nil {
			setupDone(true)
			r.setState(t.Host, func(s *targetState) { s.ActiveMode = "sample"; s.FallbackReason = ocReason })
			err := r.runOpenStream(t.Host, profile, sampleEvery, notes, errs, model, deb, flush)
			if !errors.Is(err, errEarlyStreamFailure) {
				return err
			}
			s2 = err // sample unviable mid-stream → fall through to get
		}
		if r.ctx.Err() != nil {
			return nil // ctx cancelled during/after sample attempt
		}
		r.logger.Log(r.ctx, hist.stepDownLevel(s2), "sample not available, using get", "policy", r.name, "host", t.Host, "reason", s2)
		metrics.GetModeFallbacks().Add(r.ctx, 1)
		// Tear down the SAMPLE subscription before switching to Get on the same
		// session — Subscribe/Close are the only other teardown points and Close is
		// deferred until deliverGet exits, so without this an async-rejected SAMPLE
		// producer/gRPC stream would keep retrying in the background for the entire
		// GET fallback.
		sess.StopSubscribe()
		setupDone(false)
		r.setState(t.Host, func(s *targetState) { s.ActiveMode = "get"; s.FallbackReason = s2.Error() })
		return r.deliverGet(t.Host, sess, profile, model, deb, flush, pollDone)
	}
}

// runOpenStream tracks the active-subscription gauge around an already-opened
// stream, then reconciles it, propagating streamLoop's (possibly
// errEarlyStreamFailure-wrapped) error unchanged. Subscribe is done by the caller
// so a subscribe-time rejection stays distinguishable from a mid-stream error;
// the auto ladder downgrades on a sync rejection or an early (pre-data) stream
// failure, but not on a productive flap.
func (r *Runner) runOpenStream(host string, profile *mapping.Profile, pruneEvery time.Duration,
	notes <-chan gnmi.Notification, errs <-chan error, model *mapping.DeviceModel, deb *Debouncer, flush func(),
) error {
	metrics.GetSubscriptionsActive().Add(r.ctx, 1)
	defer metrics.GetSubscriptionsActive().Add(r.ctx, -1)
	return r.streamLoop(host, profile, pruneEvery, notes, errs, model, deb, flush)
}

// streamLoop reconciles an open subscription stream into the model and flushes
// on debounce. Cycle rotation keeps the model reflecting ONLY currently present
// data so departed interfaces simply stop being ingested (no NetBox delete is
// ever attempted — that is a Diode-side gap, tracked via metrics):
//   - pruneEvery == 0 (ON_CHANGE): rotate on the stream's sync_response boundary,
//     keep=1 (the initial dump is an authoritative full view).
//   - pruneEvery  > 0 (SAMPLE): rotate every interval, keep=2 — SAMPLE re-sends
//     the full set each cycle but emits no per-cycle marker, and a tick may land
//     mid-cycle, so a one-cycle TTL would partial-prune (HIGH-A). keep=2 tolerates
//     a misaligned tick / one quiet interval.
//
// rotate() also applies the empty-view guard (MED-B): if the device-anchor leaf
// was not seen this cycle, the cycle advances WITHOUT pruning so a partial/empty
// dump can never wipe a good persisted model.
func (r *Runner) streamLoop(host string, profile *mapping.Profile, pruneEvery time.Duration,
	notes <-chan gnmi.Notification, errs <-chan error, model *mapping.DeviceModel, deb *Debouncer, flush func(),
) error {
	keep := int64(1)
	var prune <-chan time.Time
	// MED-2 / Codex: BOTH modes hold the first flush until the initial full view
	// is complete, so a slow initial dump (longer than debounce_ms) can't ingest a
	// half-built device. gNMI STREAM subscriptions (ON_CHANGE *and* SAMPLE) emit a
	// sync_response after the initial full dump, so we gate on it for both — see
	// the SyncDone handling below. FALLBACK: rotate() also sets synced=true, so a
	// non-compliant target that never emits sync_response still ingests after the
	// first prune tick (SAMPLE) / never blocks indefinitely.
	synced := false
	if pruneEvery > 0 {
		keep = 2
		ticker := time.NewTicker(pruneEvery)
		defer ticker.Stop()
		prune = ticker.C
	}
	anchor := profile.Device.Hostname
	notif := metrics.GetNotifications() // LOW-1: resolve the hot-path counter once

	// Start this (re)connection's initial dump in a fresh model generation so the
	// post-sync rotate() can prune paths absent from the new full view. On a
	// reconnect the dump would otherwise share the cycle that prior steady-state
	// ON_CHANGE updates already stamped, and an object deleted while the stream was
	// down would survive EndCycle(keep=1) forever. See DeviceModel.BeginSync.
	model.BeginSync()

	// productive tracks whether the stream ever yielded a notification. A stream
	// error after ≥1 notification is a transient flap of a working mode (return it
	// raw → targetLoop reconnects at the preferred mode, no demote). A stream error
	// before ANY notification means the mode is unviable (e.g. a real gnmic async
	// ON_CHANGE rejection): wrap it as errEarlyStreamFailure so the auto ladder
	// downgrades. ctx-cancel always returns nil regardless.
	productive := false

	rotate := func(keepN int64) {
		trustworthy := anchor == "" || model.SeenInCycle(anchor)
		pruned := model.EndCycle(keepN, trustworthy)
		if len(pruned) > 0 {
			metrics.GetRemovalsBlocked().Add(r.ctx, int64(len(pruned)))
		}
		if trustworthy {
			r.markSynced(host)
		}
		synced = true // initial dump complete — debounced flushes may proceed
		deb.Trigger()
	}

	// earlyFailureErr wraps e as errEarlyStreamFailure when the stream never
	// produced data, or returns e as-is when it did (a productive flap). This
	// logic is shared by the errs-case and the notes-closed drain below.
	earlyFailureErr := func(e error) error {
		if !productive {
			// Wrap both, so errors.Is still matches the sentinel for the auto
			// ladder and status.Code reads the code the target refused with.
			return fmt.Errorf("subscription failed before any data: %w: %w", errEarlyStreamFailure, e)
		}
		return e
	}

	for {
		select {
		case <-r.ctx.Done():
			return nil
		case e, ok := <-errs:
			if !ok {
				errs = nil // MED-4: closed channel is always-ready; stop selecting on it
				continue
			}
			if e != nil {
				return earlyFailureErr(e)
			}
		case n, ok := <-notes:
			if !ok {
				// notes closed: the producer may have buffered a non-nil error on
				// errs before closing both channels. Drain it non-blocking so a
				// notes-close that wins the select race doesn't silently discard an
				// early-failure error, causing the auto ladder to see a clean exit
				// (return nil) and reconnect at on_change instead of downgrading.
				if errs != nil {
					select {
					case e := <-errs:
						if e != nil {
							return earlyFailureErr(e)
						}
					default:
					}
				}
				return nil
			}
			if !productive {
				productive = true
				r.markDelivered(host)
			}
			notif.Add(r.ctx, 1)
			n = r.filterNotification(n, profile) // B-1/M-2: drop non-curated updates and out-of-scope deletes
			if len(n.Deletes) > 0 {
				// M-1: count observed deletes as blocked removals (Diode can't propagate them).
				metrics.GetRemovalsBlocked().Add(r.ctx, int64(len(n.Deletes)))
			}
			if model.Apply(n) {
				deb.Trigger()
			}
			if n.SyncDone {
				if pruneEvery == 0 {
					rotate(keep) // ON_CHANGE: prune on the initial-sync boundary (keep=1), sets synced, triggers flush
				} else if !synced {
					// SAMPLE: the initial sync_response is a complete, authoritative
					// full view, so prune to it with keep=1 right here — paths absent
					// from it (e.g. objects deleted while the stream was down) must not
					// linger in the snapshot until the next prune tick (up to
					// sample_interval_ms). Ongoing pruning stays ticker-driven with the
					// keep=2 tolerance (misaligned mid-stream snapshots). rotate also
					// sets synced and triggers the flush.
					rotate(1)
				}
			}
		case <-prune:
			rotate(keep) // SAMPLE: prune per interval with keep=2 (nil channel blocks forever for ON_CHANGE)
		case <-deb.C():
			if synced {
				flush() // MED-2: suppressed until the initial ON_CHANGE sync completes
			}
		}
	}
}

// filterNotification drops updates whose path is not a curated leaf, and drops
// deletes that fall outside the curated subtrees (B-1 / M-2 / L-10). Bounding
// deletes to curated areas means a broad or unexpected delete from a target
// (e.g. /network-instances) cannot wipe curated model state. Dropped items are
// counted. A legitimate list-entry/subtree delete within /interfaces or
// /components is still allowed and applied subtree-aware by the model.
func (r *Runner) filterNotification(n gnmi.Notification, profile *mapping.Profile) gnmi.Notification {
	if len(n.Updates) > 0 {
		kept := make([]gnmi.Update, 0, len(n.Updates))
		for _, u := range n.Updates {
			if profile.AllowsPath(u.Path) {
				kept = append(kept, u)
			} else {
				metrics.GetNotificationsDropped().Add(r.ctx, 1)
			}
		}
		n.Updates = kept
	}
	if len(n.Deletes) > 0 {
		kept := make([]string, 0, len(n.Deletes))
		for _, d := range n.Deletes {
			if profile.AllowsDelete(d) {
				kept = append(kept, d)
			} else {
				metrics.GetNotificationsDropped().Add(r.ctx, 1)
			}
		}
		n.Deletes = kept
	}
	return n
}

// deliverGet polls the target with periodic Get over the profile's curated
// paths. Each Get is an authoritative full view (keep=1), reconciled into the
// shared model so a departed path drops out of the ingested snapshot — subject
// to the same empty-view guard as streaming (a Get that returns no device
// anchor must not wipe the model). A path whose Get failed with a transient
// code keeps the previous poll's entries instead; pollDone hears how many.
func (r *Runner) deliverGet(host string, sess gnmi.Session, profile *mapping.Profile, model *mapping.DeviceModel,
	deb *Debouncer, flush func(), pollDone func(carried int),
) error {
	paths := profile.SubscribePaths()
	anchor := profile.Device.Hostname
	ticker := time.NewTicker(time.Duration(r.policy.Config.GetIntervalMs) * time.Millisecond)
	defer ticker.Stop()
	do := func() error {
		n, failed, err := sess.GetOnce(r.ctx, paths)
		if err != nil {
			return err
		}
		r.markDelivered(host)
		metrics.GetNotifications().Add(r.ctx, 1)
		model.Apply(r.filterNotification(n, profile))
		var carried []string
		for p, perr := range failed {
			if gnmi.Transient(perr) {
				carried = append(carried, p)
			}
		}
		pollDone(model.Retain(carried))
		trustworthy := anchor == "" || model.SeenInCycle(anchor)
		pruned := model.EndCycle(1, trustworthy)
		if len(pruned) > 0 {
			metrics.GetRemovalsBlocked().Add(r.ctx, int64(len(pruned)))
		}
		if trustworthy {
			r.markSynced(host)
		}
		flush()
		return nil
	}
	if err := do(); err != nil {
		return err
	}
	for {
		select {
		case <-r.ctx.Done():
			return nil
		case <-ticker.C:
			if err := do(); err != nil {
				return err
			}
		case <-deb.C():
			// The single-flight ingest-retry timer triggers the debouncer on a
			// transient Diode transport failure; in GET mode we consume it here and
			// re-flush the current model snapshot (streamLoop consumes it the same
			// way). Without this the 5s retry was a no-op and a transient Diode
			// outage waited for the next get_interval_ms poll to recover.
			flush()
		}
	}
}

// selectProfile pins t.Profile if set, else matches caps, else _base.
func (r *Runner) selectProfile(t config.Target, caps *gnmi.CapabilitiesResult) *mapping.Profile {
	if t.Profile != "" {
		if p, ok := r.store.Get(t.Profile); ok {
			return p
		}
		// StartPolicy validates pinned profiles, so this is only reachable if the
		// profile vanished after start (e.g. profiles_dir changed). Don't silently
		// auto-match — record it so the operator sees why.
		r.logger.Warn("pinned profile not found; falling back to auto-detect",
			"policy", r.name, "host", t.Host, "profile", t.Profile)
		r.setState(t.Host, func(s *targetState) { s.LastError = "pinned profile not found: " + t.Profile })
	}
	in := mapping.MatchInput{}
	if caps != nil {
		// Profile selection prefers the network-OS hint over the hardware vendor:
		// a Dell-built SONiC box (Vendor "Dell", NOS "SONiC") selects the sonic
		// overlay while its manufacturer still resolves to Dell in Translate.
		in.Vendor = caps.Vendor
		if caps.NOS != "" {
			in.Vendor = caps.NOS
		}
	}
	p := r.store.Match(in)
	if p.Name == "_base" {
		metrics.GetProfileFallbacks().Add(r.ctx, 1) // count vendors that may need an overlay
	}
	// Log only when the selected profile changes for this host, so a flapping
	// target reconnecting on the backoff loop does not re-emit the line every time.
	changed := false
	r.setState(t.Host, func(s *targetState) {
		if s.lastProfile != p.Name {
			s.lastProfile = p.Name
			changed = true
		}
	})
	if changed {
		r.logger.Info("selected profile",
			"policy", r.name, "host", t.Host, "vendor", in.Vendor, "profile", p.Name)
	}
	return p
}

// TargetStatus is the externally-visible per-target state.
type TargetStatus struct {
	Host           string    `json:"host"`
	ActiveMode     string    `json:"active_mode"`
	FallbackReason string    `json:"fallback_reason,omitempty"`
	LastSync       time.Time `json:"last_sync,omitempty"`
	LastFlush      time.Time `json:"last_flush,omitempty"`
	// LastError carries the most recent error of any kind for the target —
	// dial/TLS, Capabilities, stream, or ingest — so it is named generically.
	LastError string `json:"last_error,omitempty"`
	// DegradedReason says why the current session runs with less than the
	// device offers. A clean connection setup clears it; a flush does not.
	DegradedReason string `json:"degraded_reason,omitempty"`
}

// TargetStatuses returns a snapshot of all target states.
func (r *Runner) TargetStatuses() []TargetStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]TargetStatus, 0, len(r.states))
	for host, s := range r.states {
		out = append(out, TargetStatus{
			Host: host, ActiveMode: s.ActiveMode, FallbackReason: s.FallbackReason,
			LastSync: s.LastSync, LastFlush: s.LastFlush, LastError: s.LastError,
			DegradedReason: s.DegradedReason,
		})
	}
	return out
}

// unscopedVLANWarner reports VLANs Diode cannot separate, once per connection.
// A type rather than an inline bool so the gate is reachable from a test: a
// review proved the inline form could be deleted with the suites still green.
type unscopedVLANWarner struct {
	logged bool
}

// warn logs at most once per connection. The flag is only ever set when the
// count is non-zero, so a flush with nothing to report cannot consume the one
// warning; counting is skipped once logged because the count is pure and its
// result would be discarded.
func (w *unscopedVLANWarner) warn(logger *slog.Logger, entities []diode.Entity, policy, host string) {
	if w.logged {
		return
	}
	n := mapping.CountUnscopedVLANs(entities)
	if n == 0 {
		return
	}
	w.logged = true
	logger.Warn(mapping.UnscopedVLANWarning, "policy", policy, "host", host, "vlans", n)
}
