package traps

import (
	"container/list"
	"context"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/netboxlabs/orb-agent/orb-telemetry/snmp-telemetry/metrics"
)

const (
	receivedName  = "snmp.traps_received"
	droppedName   = metrics.TrapsDroppedName
	datagramsName = "snmp.traps_datagrams"
	// agentDroppedName counts the datagrams from a source no policy names.
	// No policy's scope can carry them, so they are the agent's: the name
	// has the prefix the agent's own series have, and the agent's OTLP
	// bridge moves a series so named, from a scope that names no policy,
	// under the agent's own resource, where the platform keeps it as the
	// agent's. Its one reason is DropUnknownSource.
	agentDroppedName = "orb_agent_snmp_traps_dropped_total"
)

// policyDropReasons are the reasons a datagram from a policy's device is
// dropped for: every reason but DropUnknownSource, which is a datagram no
// policy claims. Each policy's dropped series is written for every one of
// them, from 0, so the first drop shows as an increase.
var policyDropReasons = []DropReason{
	DropOversized, DropMalformed, DropUnsupportedPDU, DropUnsupportedVersion, DropSeriesLimit,
	DropV3Unauthenticated, DropV3NotInTimeWindow, DropNoTrapOID,
}

// maxSeries bounds the distinct received series the tally holds. A v1 or v2c
// sender able to spoof a registered address can vary the source across a
// registered prefix and the trap name across the closed set, and every
// combination is a map entry that lives until its policy is withdrawn; a /16
// times two hundred names times three versions is tens of millions of them.
// The SDK's cardinality limit folds series only as the callback observes
// them, so it bounds the export and not this map. The cap is the same number,
// so nothing the tally exports is ever folded by the SDK either. Past it, a
// series that does not exist yet is counted under its policy's overflow
// series, device_ip and trap_name both OtherName, and the count survives.
//
// The overflow series need room of their own, or the first of them would be
// the entry past the limit and the SDK would fold an arbitrary series
// instead. So real series stop at seriesLimit, and a reserve below maxSeries
// holds one overflow series per overflowing policy and version. When the
// reserve is used up too, a trap whose policy has no overflow series yet is
// counted as a series_limit drop rather than under a series no policy owns:
// every series in the map carries the policy that can withdraw it. Nothing
// can push the map past maxSeries.
//
// maxSeries is one short of the SDK's limit: the SDK keeps its last slot for
// its own overflow point, so a tally offering exactly the limit would have
// one arbitrary series folded. Each policy's counter is its own instrument
// now, so the SDK's limit applies per policy; the tally's cap stays
// process-wide and is the stricter of the two.
const (
	maxSeries       = metrics.CardinalityLimit - 1
	overflowReserve = 100
	seriesLimit     = maxSeries - overflowReserve
)

type receivedKey struct {
	deviceIP, policy, trapName string
	version                    Version
	// attrs identifies the policy attributes the series carries
	// (deviceAttrs.id). A policy applied again with other attributes for an
	// address starts a series of its own rather than carrying the old set's
	// total into the new one.
	attrs attrsID
}

// attrsID identifies a set of policy attributes exactly. The default encoding
// writes every value as text, so it is paired with each value's type, in the
// same order, to tell rack_units "1" from rack_units 1.
type attrsID struct {
	enc, types string
}

func identify(kvs []attribute.KeyValue) attrsID {
	set := attribute.NewSet(slices.Clone(kvs)...)
	types := make([]byte, 0, set.Len())
	for iter := set.Iter(); iter.Next(); {
		types = append(types, byte(iter.Attribute().Value.Type()))
	}
	return attrsID{enc: set.Encoded(attribute.DefaultEncoder()), types: string(types)}
}

// series is one received series' total and whether it is exported. A
// withdrawn policy's series go dormant rather than away: the counter is
// monotonic and the SDK reports a series from the provider's start time, so
// a series that reappeared at one after a policy was deleted and recreated
// under the same name would read as a decrease. A dormant series is not
// observed, keeps its total, resumes from it when its key is counted again,
// and is the first thing evicted when the map is at its cap. attrs are the
// policy attributes it is exported with, the ones its key encodes.
type series struct {
	n     int64
	live  bool
	attrs []attribute.KeyValue
}

// deviceAttrs is the policy attributes the received series of one address
// carry, with the identity that goes into their key.
type deviceAttrs struct {
	kvs []attribute.KeyValue
	id  attrsID
}

// Tally holds the counts the receiver produces and exports them through
// observable counters, the way the collector exports gauges. A map the
// package owns is what makes Withdraw possible: a synchronous counter keeps
// every attribute set it ever saw for the life of the process, and a deleted
// policy would keep exporting its devices' trap series after every other
// series of theirs was gone.
type Tally struct {
	logger *slog.Logger

	mu        sync.Mutex
	received  map[receivedKey]*series
	dropped   map[DropReason]int64
	datagrams int64
	// policyDropped is, per policy, the datagrams from its devices that
	// were dropped, by reason (policyDropReasons). A policy has an entry
	// only once it dropped one, and keeps it when it is withdrawn, so its
	// counter does not start again below what it reported: the map grows
	// with the policy names that ever dropped a datagram, as the
	// provider's own cache of meters grows with every policy name.
	policyDropped map[string]map[DropReason]int64
	// withdrawn is every policy whose lease was released and not acquired
	// again. A count for one of them is kept but stays dormant: a datagram
	// past its registry lookup when the release happened must not bring
	// the policy's series back to life.
	withdrawn map[string]struct{}
	// polSeries counts the received entries and baselines each policy has,
	// its retained state; a withdrawn marker is kept only while this is
	// positive, so the withdrawn set is bounded by retained state rather
	// than by how many policies were ever deleted.
	polSeries map[string]int
	// dormant is the set of series not currently exported, kept beside the
	// map so the overflow path never scans it: with nothing dormant the
	// check is a length, and an eviction is one pop.
	dormant map[receivedKey]struct{}
	// baselines is the total of every series evicted while dormant, keyed
	// like the series and kept in eviction order, so a series that comes
	// back resumes from it and the counter never reads lower. It is bounded
	// at maxBaselines, dropping its oldest, so the tally's memory is bounded
	// at twice the cap.
	baselines     map[receivedKey]*list.Element
	baselineOrder *list.List
	// attrs is each policy's attributes by device address (SetAttributes),
	// read as a trap is counted.
	attrs map[string]map[string]*deviceAttrs

	regMu sync.Mutex
	// registration is the process-level counters' callback (drops and
	// datagrams). policyRegs holds one traps_received registration per
	// active policy, on that policy's meter, so a policy's trap counts leave
	// under the same scope as its polled series. active is every policy
	// Activate has seen and Withdraw has not, so a Register that runs after
	// an Activate attaches the counters it missed.
	registration metric.Registration
	policyRegs   map[string]metric.Registration
	active       map[string]struct{}
}

// NewTally returns an empty tally. Register attaches it to the meter.
func NewTally(logger *slog.Logger) *Tally {
	return &Tally{
		logger:        logger,
		received:      make(map[receivedKey]*series),
		dropped:       make(map[DropReason]int64),
		policyDropped: make(map[string]map[DropReason]int64),
		withdrawn:     make(map[string]struct{}),
		polSeries:     make(map[string]int),
		dormant:       make(map[receivedKey]struct{}),
		baselines:     make(map[receivedKey]*list.Element),
		baselineOrder: list.New(),
		attrs:         make(map[string]map[string]*deviceAttrs),
		policyRegs:    make(map[string]metric.Registration),
		active:        make(map[string]struct{}),
	}
}

// Received counts one trap for one policy's device. The address set is
// bounded by the policies an operator wrote, since the receiver drops every
// source no policy names before it counts anything, and the series set is
// bounded by maxSeries against a sender who can spoof inside that set.
//
// It reports whether the trap was counted. It is not when the series does
// not exist and there is no room for it, not even for the policy's overflow
// series; the receiver, which counts once per claiming policy, decides from
// the outcomes whether the datagram as a whole is a series_limit drop.
func (t *Tally) Received(deviceIP, policy, trapName string, v Version) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.receivedLocked(deviceIP, policy, trapName, v)
}

// Account runs fn with the tally locked, so everything fn records lands in
// one transaction: a datagram and its outcome are seen together by an
// export, never the datagram alone. The registry's read lock nests inside
// this one when the receiver visits the claims; nothing takes the two in
// the other order.
func (t *Tally) Account(fn func(a *Account)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	fn(&Account{t: t})
}

// Account is the tally as seen from inside one transaction.
type Account struct {
	t *Tally
}

// Datagram counts one datagram in the transaction.
func (a *Account) Datagram() { a.t.datagrams++ }

// Dropped counts one drop in the transaction.
func (a *Account) Dropped(r DropReason) { a.t.dropped[r]++ }

// DroppedFor counts, in the transaction, one datagram dropped for r under
// each of policies, the policies whose devices it came from. It is beside
// the datagram's one drop (Dropped), not in place of it.
func (a *Account) DroppedFor(r DropReason, policies ...string) {
	for _, policy := range policies {
		byReason := a.t.policyDropped[policy]
		if byReason == nil {
			byReason = make(map[DropReason]int64)
			a.t.policyDropped[policy] = byReason
		}
		byReason[r]++
	}
}

// Received counts one trap in the transaction and reports whether it was
// counted, as Tally.Received does.
func (a *Account) Received(deviceIP, policy, trapName string, v Version) bool {
	return a.t.receivedLocked(deviceIP, policy, trapName, v)
}

func (t *Tally) receivedLocked(deviceIP, policy, trapName string, v Version) bool {
	k := receivedKey{deviceIP: deviceIP, policy: policy, trapName: trapName, version: v}
	attrs := t.attrsFor(policy, deviceIP)
	if attrs != nil {
		k.attrs = attrs.id
	}
	if _, exists := t.received[k]; !exists && len(t.received) >= seriesLimit && !t.evictDormant() {
		// The overflow series stands for many devices, so it carries none of
		// their attributes.
		k = receivedKey{deviceIP: OtherName, policy: policy, trapName: OtherName, version: v}
		attrs = nil
		if _, exists := t.received[k]; !exists && len(t.received) >= maxSeries && !t.evictDormant() {
			return false
		}
	}
	sr := t.received[k]
	if sr == nil {
		sr = &series{n: t.takeBaseline(k)}
		if attrs != nil {
			sr.attrs = attrs.kvs
		}
		t.received[k] = sr
		// A brand-new key, not one taken back from a baseline, is a new
		// piece of retained state for its policy. takeBaseline returns a
		// positive total for a real baseline, since a series is at least
		// one before it can be evicted.
		if sr.n == 0 {
			t.polSeries[k.policy]++
		}
	}
	sr.n++
	if _, withdrawn := t.withdrawn[policy]; withdrawn {
		if !sr.live {
			t.dormant[k] = struct{}{}
		}
		return true
	}
	sr.live = true
	delete(t.dormant, k)
	return true
}

// SetAttributes records the policy attributes the policy's received series
// carry, per device address, replacing what the policy had. Every target
// claiming a trap's address shares one stream of traps, so the address
// carries only the attributes they all give the same value:
//   - targets of one policy at one address, apart by port, ID or context;
//   - a target written with a zone and one written without it, both of which
//     claim a trap from that interface.
//
// Devices an entry expanded to share one rendering of its attributes, and
// share one record here too, so a wide prefix costs a map entry per address
// rather than a copy of its attributes per address.
func (t *Tally) SetAttributes(policy string, devices []Device) {
	byAddr := make(map[string]*deviceAttrs)
	var last *deviceAttrs
	for _, d := range devices {
		a := canonical(d.Addr)
		if !a.IsValid() {
			continue
		}
		key := a.String()
		if held, seen := byAddr[key]; seen {
			byAddr[key] = &deviceAttrs{kvs: agreed(held.kvs, d.Attributes)}
			continue
		}
		if last == nil || !sameSlice(last.kvs, d.Attributes) {
			last = &deviceAttrs{kvs: d.Attributes}
		}
		byAddr[key] = last
	}
	// A zoned address beside its zoneless form keeps its record even when the
	// two agree on nothing: attrsFor would otherwise fall back to the zoneless
	// record, whose attributes the zoned target does not share.
	final := make(map[string]bool)
	for key, held := range byAddr {
		if addr, _, zoned := strings.Cut(key, "%"); zoned {
			if zoneless, ok := byAddr[addr]; ok {
				byAddr[key] = &deviceAttrs{kvs: agreed(held.kvs, zoneless.kvs)}
				final[key] = true
			}
		}
	}
	maps.DeleteFunc(byAddr, func(key string, da *deviceAttrs) bool { return len(da.kvs) == 0 && !final[key] })
	for _, da := range byAddr {
		if da.id == (attrsID{}) {
			da.id = identify(da.kvs)
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(byAddr) == 0 {
		delete(t.attrs, policy)
		return
	}
	t.attrs[policy] = byAddr
}

// agreed is the attributes of a that b carries with the same value.
func agreed(a, b []attribute.KeyValue) []attribute.KeyValue {
	return slices.DeleteFunc(slices.Clone(a), func(kv attribute.KeyValue) bool {
		return !slices.Contains(b, kv)
	})
}

// sameSlice reports whether two slices are one rendering, not merely equal.
func sameSlice(a, b []attribute.KeyValue) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// attrsFor is the policy attributes a received series of the policy and
// device address carries, or nil. A record for the address is final, empty
// or not; a zoned address with none takes the zoneless address's, since the
// policy names it only without a zone and its claims do the same. Needs mu.
func (t *Tally) attrsFor(policy, deviceIP string) *deviceAttrs {
	byAddr := t.attrs[policy]
	if da, ok := byAddr[deviceIP]; ok {
		return da
	}
	if addr, _, zoned := strings.Cut(deviceIP, "%"); zoned {
		return byAddr[addr]
	}
	return nil
}

// The dimensions a received series carries itself.
const (
	deviceIPAttr = "device_ip"
	trapNameAttr = "trap_name"
	versionAttr  = "version"
)

// ReservedAttributeName reports whether a policy attribute of this name would
// take the key of a dimension the received series carries itself.
func ReservedAttributeName(name string) bool {
	return name == deviceIPAttr || name == trapNameAttr || name == versionAttr
}

// Activate marks a policy acquired, so its counts are exported again, and
// attaches its counter to the policy's own scope. The pool calls it as a
// policy's lease is granted.
func (t *Tally) Activate(policy string) {
	t.mu.Lock()
	delete(t.withdrawn, policy)
	t.mu.Unlock()
	t.registerPolicy(policy)
}

// evictDormant removes one dormant series to make room for a live one and
// reports whether it found one. A retained total is worth less than a live
// series, so it goes before a live series is folded. The set makes this a
// pop rather than a scan, so a sender past the limit cannot turn every
// datagram into a walk of the map.
func (t *Tally) evictDormant() bool {
	for k := range t.dormant {
		t.keepBaseline(k, t.received[k].n)
		delete(t.dormant, k)
		delete(t.received, k)
		return true
	}
	return false
}

// baseline is one evicted series' total, kept in eviction order.
type baseline struct {
	key receivedKey
	n   int64
}

// maxBaselines bounds the baseline tier at the series limit.
const maxBaselines = maxSeries

// keepBaseline records an evicted series' total, dropping the oldest baseline
// when the tier is full.
func (t *Tally) keepBaseline(k receivedKey, n int64) {
	if el, ok := t.baselines[k]; ok {
		el.Value.(*baseline).n = n
		t.baselineOrder.MoveToFront(el)
		return
	}
	if t.baselineOrder.Len() >= maxBaselines {
		oldest := t.baselineOrder.Back()
		dropped := oldest.Value.(*baseline).key
		delete(t.baselines, dropped)
		t.baselineOrder.Remove(oldest)
		t.releaseSeries(dropped.policy)
	}
	t.baselines[k] = t.baselineOrder.PushFront(&baseline{key: k, n: n})
}

// releaseSeries records that a policy lost one retained entry and prunes its
// withdrawn marker once it has none left, so the marker cannot outlive the
// state it protects.
func (t *Tally) releaseSeries(policy string) {
	t.polSeries[policy]--
	if t.polSeries[policy] <= 0 {
		delete(t.polSeries, policy)
		delete(t.withdrawn, policy)
	}
}

// takeBaseline returns and forgets the baseline for a series, or zero.
func (t *Tally) takeBaseline(k receivedKey) int64 {
	el, ok := t.baselines[k]
	if !ok {
		return 0
	}
	delete(t.baselines, k)
	t.baselineOrder.Remove(el)
	return el.Value.(*baseline).n
}

// Dropped counts one datagram that produced no trap, by reason.
func (t *Tally) Dropped(r DropReason) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dropped[r]++
}

// Datagram counts one datagram. The receiver records it together with the
// datagram's outcome, a drop or a count, so the two sides of the accounting
// agree in every export, including a final one taken while a datagram is in
// flight.
func (t *Tally) Datagram() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.datagrams++
}

// Withdraw makes every received series the policy owns dormant, so a stopped
// policy stops exporting; the totals are kept so a series that reappears
// resumes rather than restarts. Drops and datagrams are process-level and
// are kept. The policy's counter is given back to the meter, so its scope
// exports nothing until it is activated again, and its attributes are
// forgotten, so it carries the ones it is next acquired with.
func (t *Tally) Withdraw(policy string) {
	t.mu.Lock()
	delete(t.attrs, policy)
	for k, sr := range t.received {
		if k.policy == policy {
			sr.live = false
			t.dormant[k] = struct{}{}
		}
	}
	// The marker only protects retained series from an in-flight count
	// reviving them; a policy with none needs none, which is what keeps
	// deleting uniquely named policies from accumulating markers.
	if t.polSeries[policy] > 0 {
		t.withdrawn[policy] = struct{}{}
	}
	t.mu.Unlock()
	t.unregisterPolicy(policy)
}

// Register attaches the observable counters: the process-level drop and
// datagram counters on the plain meter, and a traps_received counter on
// each active policy's meter. With no meter, which is the case whenever no
// OTLP endpoint is configured, it does nothing, and every count still lands
// in the maps so a later Register would export them.
func (t *Tally) Register() {
	t.regMu.Lock()
	defer t.regMu.Unlock()
	if t.registration == nil {
		t.registerProcessLocked()
	}
	for policy := range t.active {
		t.registerPolicyLocked(policy)
	}
}

// registerProcessLocked attaches the drop and datagram counters. It needs
// regMu.
func (t *Tally) registerProcessLocked() {
	m := metrics.GetMeter()
	if m == nil {
		return
	}
	dropped, err := m.Int64ObservableCounter(droppedName, metric.WithDescription("SNMP trap datagrams that produced no count, by reason"))
	if err != nil {
		t.logger.Error("Failed to create trap counter", "name", droppedName, "error", err)
		return
	}
	agentDropped, err := m.Int64ObservableCounter(agentDroppedName, metric.WithDescription("SNMP trap datagrams from a source no policy names, which no policy's series can count"))
	if err != nil {
		t.logger.Error("Failed to create trap counter", "name", agentDroppedName, "error", err)
		return
	}
	datagrams, err := m.Int64ObservableCounter(datagramsName, metric.WithDescription("SNMP trap datagrams read from the socket before any decision"))
	if err != nil {
		t.logger.Error("Failed to create trap counter", "name", datagramsName, "error", err)
		return
	}
	reg, err := m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		t.mu.Lock()
		defer t.mu.Unlock()
		for r, n := range t.dropped {
			o.ObserveInt64(dropped, n, metric.WithAttributes(attribute.String("reason", string(r))))
		}
		// From 0, so the first such datagram shows as an increase.
		o.ObserveInt64(agentDropped, t.dropped[DropUnknownSource], metric.WithAttributes(attribute.String("reason", string(DropUnknownSource))))
		o.ObserveInt64(datagrams, t.datagrams)
		return nil
	}, dropped, agentDropped, datagrams)
	if err != nil {
		t.logger.Error("Failed to register trap counter callback", "error", err)
		return
	}
	t.registration = reg
}

// registerPolicy marks the policy active and attaches its counter when a
// meter exists. Registering takes the SDK's pipeline lock but runs no
// callback, so holding regMu across it is safe; the tally's own mu is not
// held, since the callback takes it.
func (t *Tally) registerPolicy(policy string) {
	t.regMu.Lock()
	defer t.regMu.Unlock()
	t.active[policy] = struct{}{}
	t.registerPolicyLocked(policy)
}

// registerPolicyLocked attaches traps_received on the policy's meter, once
// per policy. The callback observes only that policy's live series, with
// the device attributes the polled series carry and the policy attributes the
// series was counted under (SetAttributes), its own dimensions last so they
// win. The scope names the policy, so no datapoint attribute does.
//
// The policy's traps_dropped is attached with it: the datagrams from the
// policy's devices that were dropped, for each reason one can be
// (policyDropReasons), from 0. It needs regMu.
func (t *Tally) registerPolicyLocked(policy string) {
	if _, ok := t.policyRegs[policy]; ok {
		return
	}
	m := metrics.PolicyMeter(policy)
	if m == nil {
		return
	}
	received, err := m.Int64ObservableCounter(receivedName, metric.WithDescription("SNMP traps received, by device, trap name and version"))
	if err != nil {
		t.logger.Error("Failed to create trap counter", "name", receivedName, "error", err)
		return
	}
	dropped, err := m.Int64ObservableCounter(droppedName, metric.WithDescription("SNMP trap datagrams from the policy's devices that produced no count, by reason"))
	if err != nil {
		t.logger.Error("Failed to create trap counter", "name", droppedName, "policy", policy, "error", err)
		return
	}
	reg, err := m.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		t.mu.Lock()
		defer t.mu.Unlock()
		for _, r := range policyDropReasons {
			o.ObserveInt64(dropped, t.policyDropped[policy][r], metric.WithAttributes(attribute.String("reason", string(r))))
		}
		for k, sr := range t.received {
			if k.policy != policy || !sr.live {
				continue
			}
			attrs := make([]attribute.KeyValue, 0, len(sr.attrs)+3)
			attrs = append(attrs, sr.attrs...)
			attrs = append(attrs,
				attribute.String(deviceIPAttr, k.deviceIP),
				attribute.String(trapNameAttr, k.trapName),
				attribute.String(versionAttr, string(k.version)),
			)
			o.ObserveInt64(received, sr.n, metric.WithAttributes(attrs...))
		}
		return nil
	}, received, dropped)
	if err != nil {
		t.logger.Error("Failed to register trap counter callback", "error", err)
		return
	}
	t.policyRegs[policy] = reg
}

// unregisterPolicy forgets the policy as active and gives its counter back.
// Unregister waits for a running collection, whose callback takes mu, so it
// runs with no tally lock held.
func (t *Tally) unregisterPolicy(policy string) {
	t.regMu.Lock()
	delete(t.active, policy)
	reg := t.policyRegs[policy]
	delete(t.policyRegs, policy)
	t.regMu.Unlock()
	if reg == nil {
		return
	}
	if err := reg.Unregister(); err != nil {
		t.logger.Warn("Failed to unregister trap counter callback", "policy", policy, "error", err)
	}
}

// namedRegistration pairs a registration with the policy it belongs to, so a
// failure to unregister it can be logged with that name. The process-level
// registration (drops and datagrams) belongs to no policy and carries "".
type namedRegistration struct {
	policy string
	reg    metric.Registration
}

// Close unregisters every callback, the process counters and each policy's.
// Safe to call without Register. The active set is kept: a policy still
// leased is still active, and only its lease's release withdraws it.
func (t *Tally) Close() {
	t.regMu.Lock()
	regs := make([]namedRegistration, 0, len(t.policyRegs)+1)
	if t.registration != nil {
		regs = append(regs, namedRegistration{reg: t.registration})
		t.registration = nil
	}
	for policy, reg := range t.policyRegs {
		regs = append(regs, namedRegistration{policy: policy, reg: reg})
		delete(t.policyRegs, policy)
	}
	t.regMu.Unlock()
	for _, nr := range regs {
		if err := nr.reg.Unregister(); err != nil {
			if nr.policy == "" {
				t.logger.Warn("Failed to unregister trap counter callback", "error", err)
				continue
			}
			t.logger.Warn("Failed to unregister trap counter callback", "policy", nr.policy, "error", err)
		}
	}
}

// Test accessors. Exported through _test.go only by convention: they are
// unexported and read under the lock.
// receivedCount is what the series exports: its total while live, zero
// while dormant.
func (t *Tally) receivedCount(deviceIP, policy, trapName string, v Version) int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if sr := t.received[receivedKey{deviceIP: deviceIP, policy: policy, trapName: trapName, version: v}]; sr != nil && sr.live {
		return sr.n
	}
	return 0
}

func (t *Tally) droppedCount(r DropReason) int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dropped[r]
}

func (t *Tally) policyDroppedCount(policy string, r DropReason) int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.policyDropped[policy][r]
}

func (t *Tally) baselineCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.baselines)
}

// retainedCount is a series' total whether or not it is exported.
func (t *Tally) retainedCount(deviceIP, policy, trapName string, v Version) int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if sr := t.received[receivedKey{deviceIP: deviceIP, policy: policy, trapName: trapName, version: v}]; sr != nil {
		return sr.n
	}
	return 0
}

func (t *Tally) withdrawnCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.withdrawn)
}

func (t *Tally) dormantCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.dormant)
}

func (t *Tally) seriesCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.received)
}

func (t *Tally) datagramCount() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.datagrams
}
