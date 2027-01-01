package neighbors

import (
	"cmp"
	"iter"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// How a link was confirmed.
const (
	// ConfirmedBothEnds is a link both of whose ports report the other.
	ConfirmedBothEnds = "both_ends"
	// ConfirmedOneEnd is a link only one of whose ports reports the other.
	ConfirmedOneEnd = "one_end"
)

// Why a one-end link has no word from its far port.
const (
	// WhyFarPortSilent is a far port that reports no neighbor.
	WhyFarPortSilent = "far_port_silent"
	// WhyFarDeviceNotRead is a far device whose neighbors were not read.
	WhyFarDeviceNotRead = "far_device_not_read"
	// WhyFarDeviceUnplaced is a far device with neighbors it could not place
	// on a port of its own.
	WhyFarDeviceUnplaced = "far_device_unplaced"
)

// Why a neighbor gets no cable.
const (
	// ReasonSeveralNeighbors is a port that reports more than one neighbor.
	ReasonSeveralNeighbors = "several_neighbors"
	// ReasonLocalPortNotSent is a neighbor heard on a port no cable goes to, or on none.
	ReasonLocalPortNotSent = "local_port_not_sent"
	// ReasonDeviceNotFound is a neighbor no stored device answers to.
	ReasonDeviceNotFound = "device_not_found"
	// ReasonChassisIDMismatch is a neighbor whose name finds only devices that gave another chassis ID.
	ReasonChassisIDMismatch = "chassis_id_mismatch"
	// ReasonDeviceAmbiguous is a neighbor that more than one device answers to.
	ReasonDeviceAmbiguous = "device_ambiguous"
	// ReasonPortNotFound is a neighbor whose port the far device does not have.
	ReasonPortNotFound = "port_not_found"
	// ReasonPortAmbiguous is a neighbor whose port could be more than one.
	ReasonPortAmbiguous = "port_ambiguous"
	// ReasonContradicted is a link the far port's own neighbors deny, or, when
	// the far port hears none, another row that puts one of its ports elsewhere.
	ReasonContradicted = "contradicted"
	// ReasonPortClaimedTwice is a link one of whose ports another link also takes.
	ReasonPortClaimedTwice = "port_claimed_twice"
	// ReasonNotConfirmed is a link on one end's word that needed the other's.
	ReasonNotConfirmed = "not_confirmed"
	// ReasonSelf is a neighbor that leads back to the port it was heard on.
	ReasonSelf = "self"
	// ReasonDeviceNotProven is a link this read's own rows on the port do not
	// prove: their chassis ID is not a MAC that is the far device's own chassis
	// ID or the MAC of one of its interfaces, or they give a system name that is
	// not one of the device's.
	ReasonDeviceNotProven = "device_not_proven"
)

// Result is what the store says about one record.
type Result struct {
	Links   []Link    // links that get a cable and that a row of this record proves on its own
	NoCable []NoCable // this record's neighbors whose link it does not send, one entry each
}

// End is one end of a link.
type End struct {
	Device  string
	Port    string
	Payload any
}

// Link is a cable between two ports.
type Link struct {
	A, B      End    // ordered by Device, then Port, as strings
	Confirmed string // ConfirmedBothEnds or ConfirmedOneEnd
	Why       string // for one end: WhyFarPortSilent, WhyFarDeviceNotRead, WhyFarDeviceUnplaced
}

// Heard is one cleaned neighbor: the rows of one chassis on one port.
type Heard struct {
	ChassisID   *ID
	SystemNames []string
	PortIDs     []ID
	PortDescs   []string
}

// NoCable is a neighbor that gets no cable, and why.
type NoCable struct {
	LocalPort string // as collected; "" for a neighbor the backend did not place
	Heard     Heard
	Reason    string
}

// port identifies an interface across records.
type port struct{ device, name string }

func portOf(rec *Record, i int) port {
	return port{rec.Interfaces[i].Device, rec.Interfaces[i].Name}
}

// rowRef names one row of a stored record.
type rowRef struct {
	key      string
	i        int
	unplaced bool
}

// neighbor is one cleaned neighbor and the rows it was made of.
type neighbor struct {
	first  Neighbor
	rows   []rowRef
	heard  Heard
	placed bool // heard on a port; else refused as local_port_not_sent
	port   port
	far    *farEnd
	// The chassis ID of each of its rows, in every form they gave: heard keeps
	// the first row's only.
	chassisIDs []ID
	// What heard and chassisIDs already hold, so that adding a row costs the
	// same however many came before it.
	names, descs map[string]struct{}
	portIDs, ids map[ID]struct{}
}

func newNeighbor(first Neighbor) *neighbor {
	return &neighbor{first: first, heard: Heard{ChassisID: first.ChassisID}}
}

// dropped is a row that names nothing to look for. It gets no reason, but the
// port it was heard on hears it: something else is plugged in there too.
func dropped(row Neighbor) bool {
	return row.ChassisID == nil && row.SystemName == ""
}

// rowAt is a row of a stored record and where it sits.
type rowAt struct {
	ref rowRef
	row Neighbor
}

// joinRows makes the neighbors of one port, or of a record's rows on no port,
// in the order rows started them, each led by its first row. Rows with a
// chassis ID join when SameID calls their chassis IDs the same, directly or
// through other rows, whatever their order. With equal set, a row without a
// chassis ID joins an equal row of another record: two records of one device
// report the same neighbor, while one record reporting it twice has two.
// Without it, such a row is a neighbor of its own. A row finds the rows it
// joins by map, so cleaning is linear in the rows.
func joinRows(rows []rowAt, equal bool, start func(first Neighbor) *neighbor) []*neighbor {
	root := make([]int, len(rows))
	find := func(i int) int {
		for root[i] != i {
			root[i] = root[root[i]]
			i = root[i]
		}
		return i
	}
	x := idIndex{macSubtype: ChassisSubtypeMAC}
	byEqual := map[noIDRow]*equalRows{}
	for i, r := range rows {
		root[i] = i
		if id := r.row.ChassisID; id != nil {
			for _, j := range x.same(*id) {
				a, b := find(i), find(j)
				root[max(a, b)] = min(a, b)
			}
			x.file(*id, i)
			continue
		}
		if !equal {
			continue
		}
		row := noIDRowOf(r.row)
		b := byEqual[row]
		if b == nil {
			b = &equalRows{key: r.ref.key}
			byEqual[row] = b
		}
		if at, ok := b.take(r.ref.key); ok {
			root[i] = at
		} else {
			b.at = append(b.at, i)
		}
	}
	var ns []*neighbor
	led := map[int]*neighbor{}
	for i, r := range rows {
		n := led[find(i)]
		if n == nil {
			n = start(r.row)
			led[find(i)] = n
			ns = append(ns, n)
		}
		n.add(r.ref, r.row)
	}
	return ns
}

// noIDRow is what two rows without a chassis ID must share to be equal.
type noIDRow struct {
	systemName, portDesc string
	hasPortID            bool
	portID               ID
}

func noIDRowOf(row Neighbor) noIDRow {
	r := noIDRow{systemName: row.SystemName, portDesc: row.PortDesc}
	if row.PortID != nil {
		r.hasPortID, r.portID = true, *row.PortID
	}
	return r
}

// equalRows are the neighbors that equal rows without a chassis ID started,
// by their first row. Rows come record by record, and the rows of one record
// join them in order, one each, among those started before it.
type equalRows struct {
	at          []int
	key         string // the record whose rows are being joined
	next, until int    // at[next:until] have no row of key yet
}

func (b *equalRows) take(key string) (int, bool) {
	if b.key != key {
		b.key, b.next, b.until = key, 0, len(b.at)
	}
	if b.next == b.until {
		return 0, false
	}
	b.next++
	return b.at[b.next-1], true
}

// idIndex finds the IDs that SameID calls the same as one, such as the chassis
// IDs of rows. No one key does: (7,"x") and (8,"x") are each the same as (0,"x"),
// not as each other. Two IDs that are not None are the same when their values are
// equal and their subtypes are equal or one is 0, or when both are the same
// MAC. The IDs filed under one key are the same, so each key keeps its first.
type idIndex struct {
	macSubtype int                    // as in SameID
	exact      map[ID]int             // by subtype and value
	value      map[string]map[int]int // by value, then subtype: what an ID without a subtype finds
	bare       map[string]int         // by value, without a subtype: what an ID with one finds
	mac        map[string]int         // by MAC
}

func (x *idIndex) file(id ID, at int) {
	if id.None(x.macSubtype) {
		return
	}
	if x.exact == nil {
		x.exact, x.value, x.bare, x.mac = map[ID]int{}, map[string]map[int]int{}, map[string]int{}, map[string]int{}
	}
	fileFirst(x.exact, id, at)
	if x.value[id.Value] == nil {
		x.value[id.Value] = map[int]int{}
	}
	fileFirst(x.value[id.Value], id.Subtype, at)
	if id.Subtype == 0 {
		fileFirst(x.bare, id.Value, at)
	}
	if mac, ok := id.MAC(x.macSubtype); ok {
		fileFirst(x.mac, mac, at)
	}
}

func (x *idIndex) same(id ID) []int {
	if id.None(x.macSubtype) {
		return nil
	}
	var found []int
	look := func(at int, has bool) {
		if has {
			found = append(found, at)
		}
	}
	if id.Subtype == 0 {
		for _, at := range x.value[id.Value] {
			found = append(found, at)
		}
	} else {
		look(lookUp(x.exact, id))
		look(lookUp(x.bare, id.Value))
	}
	if mac, isMAC := id.MAC(x.macSubtype); isMAC {
		look(lookUp(x.mac, mac))
	}
	return found
}

func fileFirst[K comparable](m map[K]int, k K, at int) {
	if _, ok := m[k]; !ok {
		m[k] = at
	}
}

func lookUp[K comparable](m map[K]int, k K) (int, bool) {
	at, ok := m[k]
	return at, ok
}

func (n *neighbor) add(ref rowRef, row Neighbor) {
	n.rows = append(n.rows, ref)
	if row.ChassisID != nil {
		n.chassisIDs = addOnce(n.chassisIDs, &n.ids, *row.ChassisID)
	}
	if row.SystemName != "" {
		n.heard.SystemNames = addOnce(n.heard.SystemNames, &n.names, row.SystemName)
	}
	if row.PortID != nil {
		n.heard.PortIDs = addOnce(n.heard.PortIDs, &n.portIDs, *row.PortID)
	}
	if row.PortDesc != "" {
		n.heard.PortDescs = addOnce(n.heard.PortDescs, &n.descs, row.PortDesc)
	}
}

// addOnce appends v to list unless seen, the set of list's values, holds it.
// The set is made only once list has a value.
func addOnce[T comparable](list []T, seen *map[T]struct{}, v T) []T {
	if len(list) == 0 {
		return append(list, v)
	}
	if *seen == nil {
		*seen = make(map[T]struct{}, len(list))
		for _, have := range list {
			(*seen)[have] = struct{}{}
		}
	}
	if _, dup := (*seen)[v]; dup {
		return list
	}
	(*seen)[v] = struct{}{}
	return append(list, v)
}

// view is a stored record with the local port of each of its rows.
type view struct {
	key     string
	rec     *Record
	rows    []Neighbor            // rec.Neighbors without the IDs that are no ID
	local   []int                 // per row of Neighbors: the index of its port, or unresolved
	on      map[port][]int        // the rows of Neighbors heard on each port, in order, those of twice too
	twice   map[int]port          // per row of Neighbors heard on a port it lists more than once: that port
	lost    bool                  // whether a row on no port was heard where no port it lists twice is
	own     map[rowRef]*neighbor  // the neighbors of the rows on no port, dropped rows left out
	leadsTo map[port][]port       // its ports by the ports their neighbors lead to; nil until asked
	doubtTo map[port][]port       // its ports whose neighbor leads to no one port, names another or needs the far end's word, by the ports it names; set with leadsTo
	offTo   map[port]bool         // the ports its rows on no port name; nil until asked
	said    map[port][]saying     // what its rows say of each port (said); nil until asked
	claims  map[port][]*candidate // the links of its ports that passed checks 1 and 2, by each end; nil until asked
}

// unresolved is the local port of a row that leads to no port.
const unresolved = -1

// keep files rows on no port under the neighbors of the record's own they make.
func (v *view) keep(rows []rowAt) {
	for _, n := range joinRows(rows, false, newNeighbor) {
		for _, ref := range n.rows {
			v.own[ref] = n
		}
	}
}

// farEnd is where a neighbor leads.
type farEnd struct {
	port    port
	confirm bool   // no port ID led to the port directly, so the link needs its word
	reason  string // why it leads to no port
	// proven is set when the neighbor's chassis ID found the device as a MAC,
	// its own chassis ID or an interface's, and every system name it gives is
	// one of the device's; also when it leads to no port.
	proven bool
}

// candidate is the link a port with one neighbor makes, after checks 1 and 2.
type candidate struct {
	near, far port
	reason    string // "" when it passed
	confirmed string
	why       string
	// deniedElsewhere is set when the far port hears nothing, another row puts
	// one of the two ports elsewhere and the link needs no confirmation: the
	// link is refused but still holds its far port.
	deniedElsewhere bool
}

func (c *candidate) ends() [2]port {
	if cmp.Or(strings.Compare(c.near.device, c.far.device), strings.Compare(c.near.name, c.far.name)) > 0 {
		return [2]port{c.far, c.near}
	}
	return [2]port{c.near, c.far}
}

// matcher answers one Put or Match. It remembers what it worked out, so each
// record and port is looked at once.
type matcher struct {
	s          *Store
	views      map[string]*view
	ports      map[port][]*neighbor
	rowNbr     map[rowRef]*neighbor
	candidates map[port]*candidate
	claims     map[port][]*candidate
	hearers    map[string][]string
	ownFar     map[keyPort]*farEnd
	devicesOf  map[string][]string
	readsOf    map[string][]string
	familyOf   map[string][]string
	withPort   map[port][]string
	hearOnly   map[port]bool
	finds      map[ID]*chassisFind
	filed      map[*Record]map[ifLookup][]int
	shared     map[*Record]*idIndex // of its SharedPortIDs
	walks      map[*Record]*unitWalk
	descs      map[*Record]map[string]*descFind // by text
	descSets   map[*Record]map[string]*descFind // by the interfaces a text names, so texts naming the same share one
	descKept   map[*Record]int                  // how many interfaces the record's kept finds name, together
	spare      map[unitStep]reach               // a long walk's carried map, cleared, for the next walk that starts with none
	rowsFiled  map[*Record]map[lookup][]*Neighbor
	asked      map[string]*asking[saying]
	arounds    map[string]*asking[*candidate]
}

// keyPort is a port as one record's rows see it.
type keyPort struct {
	key string
	p   port
}

func (s *Store) match(key string) Result {
	return newMatcher(s).result(key)
}

func newMatcher(s *Store) *matcher {
	return &matcher{
		s:          s,
		views:      map[string]*view{},
		ports:      map[port][]*neighbor{},
		rowNbr:     map[rowRef]*neighbor{},
		candidates: map[port]*candidate{},
		claims:     map[port][]*candidate{},
		hearers:    map[string][]string{},
		ownFar:     map[keyPort]*farEnd{},
		devicesOf:  map[string][]string{},
		readsOf:    map[string][]string{},
		familyOf:   map[string][]string{},
		withPort:   map[port][]string{},
		hearOnly:   map[port]bool{},
		finds:      map[ID]*chassisFind{},
		filed:      map[*Record]map[ifLookup][]int{},
		shared:     map[*Record]*idIndex{},
		walks:      map[*Record]*unitWalk{},
		descs:      map[*Record]map[string]*descFind{},
		descSets:   map[*Record]map[string]*descFind{},
		descKept:   map[*Record]int{},
		rowsFiled:  map[*Record]map[lookup][]*Neighbor{},
		asked:      map[string]*asking[saying]{},
		arounds:    map[string]*asking[*candidate]{},
	}
}

func (m *matcher) result(key string) Result {
	v := m.view(key)
	var res Result
	seen := map[[2]port]bool{}
	for _, f := range v.rec.Interfaces {
		// The read sends only links a row of its own proves, and it places rows only
		// on interfaces it takes for ports.
		if !CanCable(f.Type) {
			continue
		}
		p := port{f.Device, f.Name}
		for _, c := range m.claimsOn(p) {
			ends := c.ends()
			if seen[ends] || m.verdict(c) != "" {
				continue
			}
			seen[ends] = true
			if !m.sentBy(c, key) {
				continue
			}
			res.Links = append(res.Links, Link{
				A:         End{Device: ends[0].device, Port: ends[0].name, Payload: m.payload(v, ends[0])},
				B:         End{Device: ends[1].device, Port: ends[1].name, Payload: m.payload(v, ends[1])},
				Confirmed: c.confirmed,
				Why:       c.why,
			})
		}
	}
	slices.SortFunc(res.Links, func(a, b Link) int {
		return cmp.Or(strings.Compare(a.A.Device, b.A.Device), strings.Compare(a.A.Port, b.A.Port),
			strings.Compare(a.B.Device, b.B.Device), strings.Compare(a.B.Port, b.B.Port))
	})

	reported := map[*neighbor]bool{}
	report := func(n *neighbor, localPort string) {
		if n == nil || reported[n] || dropped(n.first) {
			return
		}
		reported[n] = true
		if reason := m.reasonOf(n, key); reason != "" {
			res.NoCable = append(res.NoCable, NoCable{LocalPort: localPort, Heard: n.heard, Reason: reason})
		}
	}
	for i, row := range v.rec.Neighbors {
		report(m.neighborOfRow(v, i), row.LocalPort)
	}
	for i, row := range v.rec.Unplaced {
		report(v.own[rowRef{key: key, i: i, unplaced: true}], row.LocalPort)
	}
	return res
}

// neighborOfRow returns the neighbor a row of Neighbors went to, nil for a dropped row.
func (m *matcher) neighborOfRow(v *view, i int) *neighbor {
	if v.local[i] == unresolved {
		return v.own[rowRef{key: v.key, i: i}]
	}
	m.neighborsOf(portOf(v.rec, v.local[i]))
	return m.rowNbr[rowRef{key: v.key, i: i}]
}

// reasonOf says why the read of key sends no cable for a neighbor of its own.
func (m *matcher) reasonOf(n *neighbor, key string) string {
	switch {
	case !n.placed || m.hearsOnly(n.port):
		return ReasonLocalPortNotSent
	case len(m.neighborsOf(n.port)) > 1:
		return ReasonSeveralNeighbors
	}
	c := m.candidate(n.port)
	if reason := m.verdict(c); reason != "" || m.sentBy(c, key) {
		return reason
	}
	// The rows of every read of the device together can lead elsewhere than
	// this read's own rows, when the reads give the far device's chassis ID in
	// different forms.
	switch fe := m.ownFarEnd(key, n.port); {
	case fe.reason != "":
		return fe.reason
	case fe.port.device != c.far.device:
		return ReasonDeviceAmbiguous
	case fe.port != c.far:
		return ReasonPortAmbiguous
	case fe.proven:
		return ReasonNotConfirmed
	}
	return ReasonDeviceNotProven
}

// sentBy reports whether the read of key sends a link that passed every
// check: a row of its own on one of the link's ports must prove it.
func (m *matcher) sentBy(c *candidate, key string) bool {
	return m.proves(key, c, c.near, c.far) || m.proves(key, c, c.far, c.near)
}

// proves reports whether a row of key on port p, by itself and without the
// rows of any other record, leads to port q and proves the device it heard,
// with the far port's word when it needs it. Another read's row may confirm
// or deny a link, but it may be old: the read that sends the link must be the
// one that heard the far device and knows which it is.
func (m *matcher) proves(key string, c *candidate, p, q port) bool {
	fe := m.ownFarEnd(key, p)
	return fe != nil && fe.reason == "" && fe.port == q && fe.proven &&
		(!fe.confirm || c.confirmed == ConfirmedBothEnds)
}

// ownFarEnd returns where the rows of key on port p lead, taken without the
// rows of any other record; nil when key has no row there, or when p has
// several neighbors and so no link.
func (m *matcher) ownFarEnd(key string, p port) *farEnd {
	at := keyPort{key, p}
	if fe, ok := m.ownFar[at]; ok {
		return fe
	}
	var fe *farEnd
	var mine []rowRef
	ns := m.neighborsOf(p)
	if len(ns) == 1 {
		for _, r := range ns[0].rows {
			if r.key != key {
				continue
			}
			// The record cannot tell which of the interfaces it lists twice
			// heard a row there, so it sends nothing from the port, whatever
			// its other rows there say.
			if m.view(key).local[r.i] == unresolved {
				fe = &farEnd{reason: ReasonLocalPortNotSent}
				m.ownFar[at] = fe
				return fe
			}
			mine = append(mine, r)
		}
	}
	switch {
	case len(mine) == 0:
	case len(mine) > 1:
		fe = m.oneRowProves(key, mine)
	case len(ns[0].rows) == 1:
		fe = m.farEnd(ns[0])
	default:
		// Another read of the device joined the neighbor: its rows may be old,
		// and their names must not stand for this read's.
		fe = m.findFarEnd(m.ownNeighbor(key, mine...))
	}
	m.ownFar[at] = fe
	return fe
}

// oneRowProves returns where several rows of key that joined on one port lead.
// One of them must prove the link by itself: its chassis ID proves the device
// and its port IDs find the far port. The chassis ID of none of them may find
// more than one device, and all of them together must lead to no other port,
// in any read the chassis ID of one of them finds, and name no other device.
// Rows of one neighbor give the same chassis ID in forms that can find
// different reads of a device, so each is tried in turn, and their order does
// not matter. Without a link, the reason is the first that holds of those the
// README lists for several rows on one port.
func (m *matcher) oneRowProves(key string, mine []rowRef) *farEnd {
	v := m.view(key)
	// A row whose chassis ID is no MAC can join one whose is, when one of them
	// gives the text without a subtype. Only their text agrees, so they may
	// come from two devices, and none of them proves anything.
	if slices.ContainsFunc(mine, func(r rowRef) bool {
		_, isMAC := v.rows[r.i].ChassisID.MAC(ChassisSubtypeMAC)
		return !isMAC
	}) {
		return &farEnd{reason: ReasonDeviceNotProven}
	}
	// A chassis ID can find reads of the far device that do not hold the same
	// devices, such as two reads of a stack taken before and after a member
	// left it, or the device listed again: it leaves the device in doubt, as
	// it does alone, whatever the other rows prove.
	var reads []string
	for _, r := range mine {
		keys, _, why := m.farDevice(m.ownNeighbor(key, r))
		if why == ReasonDeviceAmbiguous {
			return &farEnd{reason: ReasonDeviceAmbiguous}
		}
		for _, k := range keys {
			if !slices.Contains(reads, k) {
				reads = append(reads, k)
			}
		}
	}
	// Without a row that proves the link alone, the rows that prove the device
	// tell why: a port one of them cannot settle, before none they find.
	reason := ReasonDeviceNotProven
	var best *farEnd
	// A chassis ID that proves the device finds the same reads of it in any
	// form, the reads that gave its MAC as a MAC, so the rows together are
	// followed once, under the first row that proves the link alone.
	var together *farEnd
	for _, r := range mine {
		switch alone := m.findFarEnd(m.ownNeighbor(key, r)); {
		case !alone.proven:
		case alone.reason == ReasonPortAmbiguous:
			reason = ReasonPortAmbiguous
		case alone.reason == ReasonPortNotFound && reason == ReasonDeviceNotProven:
			reason = ReasonPortNotFound
		case alone.reason == "":
			if together == nil {
				together = m.findFarEnd(m.ownNeighbor(key, append([]rowRef{r}, mine...)...))
			}
			if together.reason == "" && together.proven && (best == nil || best.confirm && !alone.confirm) {
				best = &farEnd{port: alone.port, confirm: alone.confirm, proven: true}
			}
		}
	}
	// When a row proves the link alone, the rows together must lead to its
	// port, in every read their chassis IDs find, and then name the device.
	switch {
	case together == nil:
		return &farEnd{reason: reason}
	case together.reason != "":
		return &farEnd{reason: together.reason}
	case m.leadsElsewhere(key, mine, m.family(reads), together.port):
		return &farEnd{reason: ReasonPortAmbiguous}
	case !together.proven:
		return &farEnd{reason: ReasonDeviceNotProven}
	}
	return best
}

// leadsElsewhere reports whether rows of key that joined on one port lead, all
// together, to a port other than p, or to several, in one of reads: the reads
// of the far device that the chassis ID of one of them finds. Another form of
// the MAC that proves the device can find a read the proving form does not:
// one that gave the same value with no subtype, which no MAC proves, such as
// six bytes from a walk that missed the subtype. Such a read can hold the link
// back, but it need not find the port: a walk that missed the subtype often
// missed the port IDs too.
func (m *matcher) leadsElsewhere(key string, mine []rowRef, reads []string, p port) bool {
	all := m.ownNeighbor(key, mine...)
	return slices.ContainsFunc(reads, func(k string) bool {
		rec := m.s.record(k)
		idx, _, why := m.farPortIn(rec, all.heard)
		return why == ReasonPortAmbiguous || idx != unresolved && portOf(rec, idx) != p
	})
}

// ownNeighbor joins rows of the record key into one neighbor, the first
// leading with its chassis ID.
func (m *matcher) ownNeighbor(key string, rows ...rowRef) *neighbor {
	v := m.view(key)
	n := newNeighbor(v.rows[rows[0].i])
	for _, r := range rows {
		n.add(r, v.rows[r.i])
	}
	return n
}

func (m *matcher) view(key string) *view {
	if v, ok := m.views[key]; ok {
		return v
	}
	rec := m.s.record(key)
	v := &view{
		key:   key,
		rec:   rec,
		rows:  make([]Neighbor, len(rec.Neighbors)),
		local: make([]int, len(rec.Neighbors)),
		on:    map[port][]int{},
		twice: map[int]port{},
		own:   map[rowRef]*neighbor{},
	}
	m.views[key] = v
	var locals [][2]string
	byLocal := map[[2]string][]rowAt{}
	units := m.unitWalk(rec)
	places := map[[2]string]heardPlace{}
	for i, row := range rec.Neighbors {
		row = withoutNoneIDs(row)
		v.rows[i], v.local[i] = row, unresolved
		at := [2]string{row.LocalDevice, row.LocalPort}
		h, ok := places[at]
		if !ok {
			h = units.heardAt(row)
			places[at] = h
		}
		if h.idx != unresolved && !h.twice {
			v.local[i] = h.idx
			v.on[h.p] = append(v.on[h.p], i)
			continue
		}
		// The record cannot tell which of a port's copies heard the row, so the
		// row sends nothing; but the port heard it.
		if h.twice {
			v.on[h.p] = append(v.on[h.p], i)
			v.twice[i] = h.p
		}
		if dropped(row) {
			continue
		}
		v.lost = v.lost || !h.twice
		if byLocal[at] == nil {
			locals = append(locals, at)
		}
		byLocal[at] = append(byLocal[at], rowAt{ref: rowRef{key: key, i: i}, row: row})
	}
	for _, at := range locals {
		v.keep(byLocal[at])
	}
	var unplaced []rowAt
	for i, row := range rec.Unplaced {
		if row = withoutNoneIDs(row); !dropped(row) {
			unplaced = append(unplaced, rowAt{ref: rowRef{key: key, i: i, unplaced: true}, row: row})
			v.lost = true
		}
	}
	v.keep(unplaced)
	return v
}

// heardOn returns the port a row of Neighbors was heard on: its local port, or
// a port its record lists twice.
func heardOn(v *view, i int) (port, bool) {
	if v.local[i] != unresolved {
		return portOf(v.rec, v.local[i]), true
	}
	p, ok := v.twice[i]
	return p, ok
}

// heardPlace is where a read heard a row: the port's index, unresolved for no
// port; twice says the read cannot tell which copy of it heard the row.
type heardPlace struct {
	idx   int
	p     port
	twice bool
}

// unitWalk finds the ports the interfaces of one record stand for: an
// interface that can carry a cable is a port; one that cannot stands for the
// interfaces under the parent name it gives on its own device, and so up to
// the ports. It remembers each step, so the rows of a record share the walk.
type unitWalk struct {
	m      *matcher
	rec    *Record
	loops  map[int]bool // interfaces whose parents come back to their own name
	groups map[port]*unitGroup
	steps  map[unitStep]reach // steps that carry no MAC from below, for every row
	// carried holds the steps that carry a MAC given below, up to a bound
	// (fresh): kept for every row they would grow with names times MACs.
	carried map[unitStep]reach
	// borrowed says carried is the match's spare, taken by start for this
	// walk: fresh gives it back.
	borrowed bool
}

// unitGroup is the interfaces under one name, sorted by where they lead.
type unitGroup struct {
	n     int             // interfaces under the name
	noMAC bool            // one of them gives no MAC
	macs  map[string]bool // the MACs they give
	ports []int           // those that can carry a cable
	own   []unitStep      // where units that give a MAC go
	carry []port          // the parent names of units that give none
	fixed *reach          // where ports and own lead, once walked
}

// unitStep is a parent's name reached from a unit that gives mac, its own MAC
// or else the nearest one given below it on the way.
type unitStep struct {
	parent port
	mac    string
}

// reach is where interfaces lead: a port, whether they lead to ports of
// several names, and whether a name on the way gives several interfaces.
// portSplit says the way splits at a name the record lists as a port and as
// an interface that leads to another port.
type reach struct {
	idx       int
	split     bool
	twice     bool
	portSplit bool
}

func (r *reach) add(rec *Record, o reach) {
	r.split = r.split || o.split
	r.twice = r.twice || o.twice
	r.portSplit = r.portSplit || o.portSplit
	switch {
	case o.idx == unresolved:
	case r.idx == unresolved:
		r.idx = o.idx
	case portOf(rec, r.idx) != portOf(rec, o.idx):
		r.split = true
	}
}

func (m *matcher) unitWalk(rec *Record) *unitWalk {
	if w, ok := m.walks[rec]; ok {
		return w
	}
	w := &unitWalk{m: m, rec: rec, groups: map[port]*unitGroup{}, steps: map[unitStep]reach{}, carried: map[unitStep]reach{}}
	m.walks[rec] = w
	return w
}

// start begins a walk: one that carries nothing takes the match's spare map,
// whose room a long walk left.
func (w *unitWalk) start() {
	if len(w.carried) == 0 && w.m.spare != nil {
		w.carried, w.m.spare, w.borrowed = w.m.spare, nil, true
	}
}

// fresh ends a walk. The steps that carry a MAC from below are kept across
// walks while they are few, and dropped when they grow past a bound: names
// times MACs would not fit. Far past it the map, cleared, becomes the match's
// spare, so a match that walks many records keeps one long map, not one each.
// A walk that took the spare gives it back, cleared: a short one keeps its
// few steps in a map of its own size.
func (w *unitWalk) fresh() {
	borrowed := w.borrowed
	w.borrowed = false
	switch bound := 4*len(w.rec.Interfaces) + 64; {
	case len(w.carried) > 2*bound:
		clear(w.carried)
		w.m.spare, w.carried = w.carried, map[unitStep]reach{}
	case len(w.carried) > bound:
		clear(w.carried)
		if borrowed {
			w.m.spare, w.carried = w.carried, map[unitStep]reach{}
		}
	case borrowed:
		own := make(map[unitStep]reach, len(w.carried))
		maps.Copy(own, w.carried)
		clear(w.carried)
		w.m.spare, w.carried = w.carried, own
	}
}

// lead returns the port interface i leads up to, as for a row heard on it:
// unresolved when its way leads nowhere or to ports of several names.
func (w *unitWalk) lead(i int) int {
	w.start()
	defer w.fresh()
	if r := w.from(i, ""); !r.split {
		return r.idx
	}
	return unresolved
}

// splitsApart reports whether the way of an interface in found splits between
// ports other than at a name listed as a port.
func (w *unitWalk) splitsApart(found []int) bool {
	w.start()
	defer w.fresh()
	for _, i := range found {
		if r := w.from(i, ""); r.split && !r.portSplit {
			return true
		}
	}
	return false
}

// heardAt returns the port a row was heard on: the port the interface it
// names stands for. An interface whose way leads nowhere adds nothing: the
// row is on no port when no interface it names leads to one, or when they
// lead to different ports. twice says the record lists the port, or an
// interface on the way to it, more than once: several interfaces of one
// device under one name, which NetBox keeps as one interface.
func (w *unitWalk) heardAt(row Neighbor) heardPlace {
	var found []int
	if row.LocalDevice == "" {
		found, _ = w.m.nameLookup(w.rec, row.LocalPort)
	} else {
		// The backend already said which interface it means: no name rule applies.
		found = w.m.interfacesAt(w.rec, port{row.LocalDevice, row.LocalPort})
	}
	w.start()
	defer w.fresh()
	r := reach{idx: unresolved, twice: len(found) > 1}
	for _, i := range found {
		r.add(w.rec, w.from(i, ""))
	}
	if r.idx == unresolved || r.split {
		return heardPlace{idx: unresolved}
	}
	return heardPlace{idx: r.idx, p: portOf(w.rec, r.idx), twice: r.twice}
}

// from returns where interface i leads, reached from below carrying mac. A
// lane of its parent, a unit that names no parent, and a unit in a loop lead
// nowhere; a unit that gives no MAC carries the one below it.
func (w *unitWalk) from(i int, mac string) reach {
	f := w.rec.Interfaces[i]
	switch {
	case CanCable(f.Type):
		return reach{idx: i}
	case f.Parent == "" || isLane(f.Name, f.Parent) || w.inLoop(i):
		return reach{idx: unresolved}
	}
	if own := macOf(f); own != "" {
		return w.step(unitStep{parent: port{f.Device, f.Parent}, mac: own}, false)
	}
	return w.step(unitStep{parent: port{f.Device, f.Parent}, mac: mac}, mac != "")
}

// step returns where the interfaces under a parent's name lead from a unit
// that gives mac: nowhere when every one of them gives another MAC. carried
// says the MAC was given below the unit, not by it.
func (w *unitWalk) step(s unitStep, carried bool) reach {
	memo := w.steps
	if carried {
		memo = w.carried
	}
	if r, ok := memo[s]; ok {
		return r
	}
	g := w.group(s.parent)
	r := reach{idx: unresolved}
	if g.n > 0 && (s.mac == "" || g.noMAC || g.macs[s.mac]) {
		if g.fixed == nil {
			f := reach{idx: unresolved}
			for _, i := range g.ports {
				f.add(w.rec, reach{idx: i})
			}
			for _, o := range g.own {
				f.add(w.rec, w.step(o, false))
			}
			g.fixed = &f
		}
		r = *g.fixed
		r.twice = r.twice || g.n > 1
		for _, p := range g.carry {
			r.add(w.rec, w.step(unitStep{parent: p, mac: s.mac}, s.mac != ""))
		}
		r.portSplit = r.portSplit || r.split && len(g.ports) > 0
	}
	memo[s] = r
	return r
}

// group sorts the interfaces under a name once.
func (w *unitWalk) group(at port) *unitGroup {
	if g, ok := w.groups[at]; ok {
		return g
	}
	g := &unitGroup{macs: map[string]bool{}}
	own, carry := map[unitStep]bool{}, map[port]bool{}
	for _, i := range w.m.interfacesAt(w.rec, at) {
		f := w.rec.Interfaces[i]
		g.n++
		if a := macOf(f); a == "" {
			g.noMAC = true
		} else {
			g.macs[a] = true
		}
		switch {
		case CanCable(f.Type):
			g.ports = append(g.ports, i)
		case f.Parent == "" || isLane(f.Name, f.Parent) || w.inLoop(i):
		case macOf(f) != "":
			if o := (unitStep{parent: port{f.Device, f.Parent}, mac: macOf(f)}); !own[o] {
				own[o] = true
				g.own = append(g.own, o)
			}
		default:
			if p := (port{f.Device, f.Parent}); !carry[p] {
				carry[p] = true
				g.carry = append(g.carry, p)
			}
		}
	}
	w.groups[at] = g
	return g
}

// inLoop reports whether the parents of unit i come back to its own name: its
// name and its parent's are in one cycle of names, each name pointing to the
// parents its units give.
func (w *unitWalk) inLoop(i int) bool {
	if w.loops == nil {
		w.loops = w.findLoops()
	}
	return w.loops[i]
}

// findLoops marks the units whose name and parent's name are in one strongly
// connected component of the graph of names (Tarjan).
func (w *unitWalk) findLoops() map[int]bool {
	edges := map[port][]port{}
	for _, f := range w.rec.Interfaces {
		if !CanCable(f.Type) && f.Parent != "" && !isLane(f.Name, f.Parent) {
			from := port{f.Device, f.Name}
			edges[from] = append(edges[from], port{f.Device, f.Parent})
		}
	}
	index, low, comp := map[port]int{}, map[port]int{}, map[port]int{}
	onStack := map[port]bool{}
	var stack []port
	var visit func(n port)
	visit = func(n port) {
		index[n], low[n] = len(index), len(index)
		stack = append(stack, n)
		onStack[n] = true
		for _, p := range edges[n] {
			if _, seen := index[p]; !seen {
				visit(p)
				low[n] = min(low[n], low[p])
			} else if onStack[p] {
				low[n] = min(low[n], index[p])
			}
		}
		if low[n] == index[n] {
			for {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				onStack[top] = false
				comp[top] = index[n]
				if top == n {
					break
				}
			}
		}
	}
	for _, f := range w.rec.Interfaces {
		if n := (port{f.Device, f.Name}); len(edges[n]) > 0 {
			if _, seen := index[n]; !seen {
				visit(n)
			}
		}
	}
	loops := map[int]bool{}
	for i, f := range w.rec.Interfaces {
		if !CanCable(f.Type) && f.Parent != "" && !isLane(f.Name, f.Parent) {
			if comp[port{f.Device, f.Name}] == comp[port{f.Device, f.Parent}] {
				loops[i] = true
			}
		}
	}
	return loops
}

// withoutNoneIDs drops the IDs of a row that are no ID.
func withoutNoneIDs(row Neighbor) Neighbor {
	if row.ChassisID != nil && row.ChassisID.None(ChassisSubtypeMAC) {
		row.ChassisID = nil
	}
	if row.PortID != nil && row.PortID.None(PortSubtypeMAC) {
		row.PortID = nil
	}
	return row
}

// neighborsOf returns the neighbors heard on a port.
func (m *matcher) neighborsOf(p port) []*neighbor {
	if ns, ok := m.ports[p]; ok {
		return ns
	}
	var rows []rowAt
	for _, key := range m.keysWithPort(p) {
		v := m.view(key)
		for _, i := range v.on[p] {
			rows = append(rows, rowAt{ref: rowRef{key: key, i: i}, row: v.rows[i]})
		}
	}
	ns := joinRows(rows, true, func(first Neighbor) *neighbor {
		n := newNeighbor(first)
		n.placed, n.port = true, p
		return n
	})
	for _, n := range ns {
		for _, ref := range n.rows {
			m.rowNbr[ref] = n
		}
	}
	m.ports[p] = ns
	return ns
}

// hit is where a lookup on one record leads.
type hit struct {
	idx       int // the port's index in Interfaces, or -1
	ambiguous bool
	viaParent bool // reached through an interface's Parent or through parentName
	ownID     bool // found by the port ID the far device gave of its own port
	byMAC     bool // found by the MAC the far device's read gave the port
}

var noHit = hit{idx: -1}

// macOf returns an interface's MAC, "" when it has none.
func macOf(f Interface) string {
	if f.MAC == zeroMACText {
		return ""
	}
	return f.MAC
}

// deviceMAC returns the MAC of an interface that tells which device it is on, "" when
// it has none. One the read does not send may have the MAC of another device, as a
// host's port for a guest does.
func deviceMAC(f Interface) string {
	if f.Unsent {
		return ""
	}
	return macOf(f)
}

// unsentMACs returns the MACs of the interfaces of a device that its read does not send.
func unsentMACs(rec *Record) []string {
	macs := slices.Clone(rec.UnsentMACs)
	for _, f := range rec.Interfaces {
		if mac := macOf(f); f.Unsent && mac != "" {
			macs = append(macs, mac)
		}
	}
	return macs
}

// ifLookup is one thing an interface of a record is filed under in the
// record's interface index.
type ifLookup struct {
	kind ifKind
	text string
	name string // the interface name of an ifPort lookup, whose text is the device
}

// ifKind says what an ifLookup finds an interface by.
type ifKind uint8

const (
	ifNameKey   ifKind = iota // its name or an alias, by nameKey
	ifMAC                     // its MAC, for one the read sends
	ifUnsentMAC               // its MAC, for one it does not send
	ifPortID                  // the port ID its device gave, by value
	ifPortIDMAC               // the port ID its device gave, as a MAC
	ifPort                    // its device and name
)

// interfaces returns, in order, the indexes of the interfaces of rec filed
// under any of ls that keep accepts. A record's interfaces are filed once per
// match: a port is looked up in a record with thousands of them many times.
// The index only narrows the search: keep decides.
func (m *matcher) interfaces(rec *Record, ls []ifLookup, keep func(Interface) bool) []int {
	filed := m.filedIn(rec)
	var found []int
	for _, l := range ls {
		found = append(found, filed[l]...)
	}
	if len(ls) > 1 {
		slices.Sort(found)
		found = slices.Compact(found)
	}
	return slices.DeleteFunc(found, func(i int) bool { return !keep(rec.Interfaces[i]) })
}

func (m *matcher) filedIn(rec *Record) map[ifLookup][]int {
	filed := m.filed[rec]
	if filed == nil {
		filed = fileInterfaces(rec)
		m.filed[rec] = filed
	}
	return filed
}

// fileInterfaces files each interface of a record under everything an
// ifLookup finds it by, each list in interface order.
func fileInterfaces(rec *Record) map[ifLookup][]int {
	filed := map[ifLookup][]int{}
	file := func(l ifLookup, i int) {
		if at := filed[l]; len(at) == 0 || at[len(at)-1] != i {
			filed[l] = append(at, i)
		}
	}
	for i, f := range rec.Interfaces {
		file(ifLookup{kind: ifPort, text: f.Device, name: f.Name}, i)
		file(ifLookup{kind: ifNameKey, text: nameKey(f.Name)}, i)
		for _, alt := range f.AltNames {
			file(ifLookup{kind: ifNameKey, text: nameKey(alt)}, i)
		}
		if mac := macOf(f); mac != "" {
			kind := ifMAC
			if f.Unsent {
				kind = ifUnsentMAC
			}
			file(ifLookup{kind: kind, text: mac}, i)
		}
		if f.PortID != nil {
			for _, l := range portIDLookups(*f.PortID) {
				file(l, i)
			}
		}
	}
	return filed
}

// portIDLookups returns where the port IDs SameID calls the same as id are
// filed: under its value, and under its MAC when it is one.
func portIDLookups(id ID) []ifLookup {
	ls := []ifLookup{{kind: ifPortID, text: id.Value}}
	if mac, ok := id.MAC(PortSubtypeMAC); ok {
		ls = append(ls, ifLookup{kind: ifPortIDMAC, text: mac})
	}
	return ls
}

// interfacesAt returns, in order, the interfaces of rec with p's device and name.
func (m *matcher) interfacesAt(rec *Record, p port) []int {
	return m.interfaces(rec, []ifLookup{{kind: ifPort, text: p.device, name: p.name}}, func(f Interface) bool {
		return f.Device == p.device && f.Name == p.name
	})
}

// pick takes the one interface a lookup found to its port. ok is false when
// the lookup found none.
func (m *matcher) pick(rec *Record, found []int) (h hit, ok bool) {
	switch len(found) {
	case 0:
		return noHit, false
	case 1:
		return m.toPort(rec, found[0]), true
	}
	return hit{idx: unresolved, ambiguous: true}, true
}

// toPort goes from an interface to the port it stands for: itself, or the
// parent it names on its own device when that is a port, the interface is not
// a lane of it, and no MAC says the two are different hardware.
func (m *matcher) toPort(rec *Record, i int) hit {
	f := rec.Interfaces[i]
	if CanCable(f.Type) {
		return hit{idx: i}
	}
	if f.Parent == "" || isLane(f.Name, f.Parent) {
		return noHit
	}
	parents := m.interfacesAt(rec, port{f.Device, f.Parent})
	if len(parents) != 1 || !CanCable(rec.Interfaces[parents[0]].Type) {
		return noHit
	}
	if a, b := macOf(f), macOf(rec.Interfaces[parents[0]]); a != "" && b != "" && a != b {
		return noHit
	}
	return hit{idx: parents[0], viaParent: true}
}

// byName finds the port a text names in one record.
func (m *matcher) byName(rec *Record, text string) hit {
	found, viaParent := m.nameLookup(rec, text)
	h, ok := m.pick(rec, found)
	if !ok {
		return noHit
	}
	h.viaParent = h.viaParent || viaParent
	return h
}

// nameLookup returns the interfaces a text names in one record: among the
// ports first, then among the other interfaces, then once more for the parent
// of the name, unless the name is a lane of that parent. viaParent says the
// parent's name found them.
func (m *matcher) nameLookup(rec *Record, text string) (found []int, viaParent bool) {
	return m.nameLookupOn(rec, text, nil)
}

// nameLookupOn is nameLookup among the interfaces of the devices in on, or of
// every device when on is nil.
func (m *matcher) nameLookupOn(rec *Record, text string, on map[string]bool) (found []int, viaParent bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil, false
	}
	if found := m.nameGroups(rec, text, on); len(found) > 0 {
		return found, false
	}
	if parent := m.s.parentName(text); parent != "" && !isLane(text, parent) {
		return m.nameGroups(rec, strings.TrimSpace(parent), on), true
	}
	return nil, false
}

// isLane reports whether name is a channel or breakout lane of parent, such
// as "1/1/49:1" of "1/1/49": a port of its own, never a unit of the parent,
// so a name the far device no longer has, or that the read did not send,
// does not stand for the parent.
func isLane(name, parent string) bool {
	return strings.HasPrefix(name, parent) && strings.HasPrefix(name[len(parent):], ":")
}

// nameGroups is steps 1 and 2 of the name procedure: the first group of
// interfaces a text names, among the ports or else among the others, of the
// devices in on, or of every device when on is nil.
func (m *matcher) nameGroups(rec *Record, text string, on map[string]bool) []int {
	for _, ports := range [...]bool{true, false} {
		if found := m.nameGroup(rec, text, ports, on); len(found) > 0 {
			return found
		}
	}
	return nil
}

// nameGroup returns the interfaces a text names, among the ports or among the others:
// those whose names fit it best. Each has a name with the same nameKey as text. Of ports
// that have it as their ifName and are one interface in NetBox, the other names count too.
func (m *matcher) nameGroup(rec *Record, text string, ports bool, on map[string]bool) []int {
	found := fitBest(rec, text, ports, m.interfaces(rec, []ifLookup{{kind: ifNameKey, text: nameKey(text)}}, func(f Interface) bool {
		return CanCable(f.Type) == ports && (on == nil || on[f.Device])
	}))
	if len(found) > 1 && !slices.ContainsFunc(found, func(i int) bool { return !areOne(&rec.Interfaces[i], &rec.Interfaces[found[0]]) }) {
		return fitBest(rec, text, false, found)
	}
	return found
}

// fitBest returns those of the interfaces whose names fit the text best (see nameFit).
func fitBest(rec *Record, text string, port bool, among []int) []int {
	var found []int
	best := 1
	for _, i := range among {
		f := rec.Interfaces[i]
		fit := nameFit(text, f.IfName, port, append([]string{f.Name}, f.AltNames...)...)
		if fit > best {
			best, found = fit, nil
		}
		if fit == best {
			found = append(found, i)
		}
	}
	return found
}

// byPortID finds the port a port ID leads to in one record.
func (m *matcher) byPortID(rec *Record, pid ID) hit {
	found, how := m.portLookup(rec, pid)
	h, ok := m.pick(rec, found)
	if !ok {
		return noHit
	}
	h.ownID, h.byMAC = how.ownID, how.byMAC
	h.viaParent = h.viaParent || how.viaParent
	return h
}

// portLookup returns the interfaces a port ID finds in one record, at the
// first step that finds any: the port ID the far device gave of its own port,
// then the port's MAC, then its name. how has the step's flag set. One that does not
// tell which of the far device's own LLDP ports it is finds none.
func (m *matcher) portLookup(rec *Record, pid ID) (found []int, how hit) {
	if m.isShared(rec, pid) {
		return nil, hit{ownID: true}
	}
	if found := m.interfaces(rec, portIDLookups(pid), func(f Interface) bool {
		return f.PortID != nil && SameID(*f.PortID, pid, PortSubtypeMAC)
	}); len(found) > 0 {
		return found, hit{ownID: true}
	}
	if mac, isMAC := pid.MAC(PortSubtypeMAC); isMAC {
		// A MAC that a port the read sends shares with one it does not send, as a
		// bridge does with its port, finds the one it sends: a cable to a port found
		// by its MAC needs what that port hears too.
		for _, kind := range [...]ifKind{ifMAC, ifUnsentMAC} {
			if found := m.interfaces(rec, []ifLookup{{kind: kind, text: mac}}, func(f Interface) bool {
				return CanCable(f.Type) && macOf(f) == mac
			}); len(found) > 0 {
				return found, hit{byMAC: true}
			}
		}
	}
	switch pid.Subtype {
	case 0, PortSubtypeInterfaceName, PortSubtypeLocal:
		viaParent := false
		for name, on := range m.pathEnds(rec, pid.Value) {
			if at, up := m.nameLookupOn(rec, name, on); len(at) > 0 {
				found, viaParent = at, up
			}
		}
		if viaParent {
			// A name the far device did not send finds the port its parent
			// name names, not a unit of it: the far side follows one parent.
			found = slices.DeleteFunc(found, func(i int) bool { return !CanCable(rec.Interfaces[i].Type) })
		}
		return found, hit{viaParent: viaParent}
	}
	return nil, hit{}
}

// isShared reports whether a port ID is one of the record's SharedPortIDs.
func (m *matcher) isShared(rec *Record, pid ID) bool {
	x := m.shared[rec]
	if x == nil {
		x = &idIndex{macSubtype: PortSubtypeMAC}
		for i, id := range rec.SharedPortIDs {
			x.file(id, i)
		}
		m.shared[rec] = x
	}
	return len(x.same(pid)) > 0
}

// pathEnds gives the names a port ID can end at, each with the devices to find
// it on, nil for every device: all of it, and what follows each name before the
// port's in a path of names. RouterOS can give a port of a bridge or a bond with
// their names before its own, as in "bridge1/bond1/ether2". Each name before the
// port's must be a bridge's or a LAG's of the same device, so a name that has
// slashes itself, such as "1/1/2", is no path. Nor is one that an interface has.
// A later name counts before an earlier one: "bridge1.10/ether2" names ether2,
// not a unit of bridge1.
func (m *matcher) pathEnds(rec *Record, text string) iter.Seq2[string, map[string]bool] {
	return func(yield func(string, map[string]bool) bool) {
		var on map[string]bool // the devices that have the names so far
		for range 2 {          // a bridge's, and a bond's in it
			if !yield(text, on) {
				return
			}
			name, rest, isPath := strings.Cut(text, "/")
			if !isPath {
				return
			}
			name = strings.TrimSpace(name)
			above := m.interfaces(rec, []ifLookup{{kind: ifNameKey, text: nameKey(name)}}, func(f Interface) bool {
				return (f.Type == "bridge" || f.Type == "lag") && (on == nil || on[f.Device]) && equalFoldASCII(strings.TrimSpace(f.Name), name)
			})
			if len(above) == 0 || len(m.nameGroups(rec, strings.TrimSpace(text), on)) > 0 {
				return
			}
			text, on = rest, devicesAt(rec, above)
		}
		yield(text, on)
	}
}

// devicesAt gives the devices of interfaces of a record.
func devicesAt(rec *Record, at []int) map[string]bool {
	devices := map[string]bool{}
	for _, i := range at {
		devices[rec.Interfaces[i].Device] = true
	}
	return devices
}

// farDevice returns the records of the device a neighbor leads to, and
// whether its chassis ID is a MAC of the device: the device's own chassis ID or
// the MAC of one of its interfaces. That of an interface the read does not send
// counts only for a device its system name finds.
func (m *matcher) farDevice(n *neighbor) ([]string, bool, string) {
	keys, byMAC, reason := m.farReads(n)
	switch {
	case reason != "":
		return nil, false, reason
	case !m.oneDevice(n.heard.ChassisID, keys):
		return nil, false, ReasonDeviceAmbiguous
	}
	return keys, byMAC, ""
}

// oneDevice is copies for the records farReads found. When the chassis ID
// found them, every neighbor that gives it finds the same records, so the
// answer is kept with what the ID finds: many neighbors can give one ID.
func (m *matcher) oneDevice(id *ID, keys []string) bool {
	if id == nil {
		return m.copies(keys)
	}
	f := m.findChassis(*id)
	if len(f.keys) == 0 {
		return m.copies(keys)
	}
	if f.copies == nil {
		copies := m.copies(f.keys)
		f.copies = &copies
	}
	return *f.copies
}

// farReads returns the records a neighbor's chassis ID or system names find,
// whether or not they are reads of one device.
func (m *matcher) farReads(n *neighbor) ([]string, bool, string) {
	id := n.heard.ChassisID
	var keys []string
	byMAC := false
	if id != nil {
		keys, byMAC = m.byChassisID(*id)
	}
	if len(keys) == 0 {
		var named []string
		for _, name := range n.heard.SystemNames {
			named = append(named, m.s.keysNamed(name)...)
		}
		slices.Sort(named)
		// A device that gave a chassis ID is not one heard under another.
		for _, key := range slices.Compact(named) {
			if id == nil || !m.gaveChassisID(key) {
				keys = append(keys, key)
			}
		}
		if len(named) > 0 && len(keys) == 0 {
			return nil, false, ReasonChassisIDMismatch
		}
		byMAC = id != nil && slices.ContainsFunc(m.findChassis(*id).unsent, func(key string) bool {
			return slices.Contains(keys, key)
		})
	}
	if len(keys) == 0 {
		return nil, false, ReasonDeviceNotFound
	}
	return keys, byMAC, ""
}

// byChassisID returns the records a chassis ID finds, and whether it found
// them as a MAC: the records that gave it, or, for a MAC none gave, those with
// an interface of that MAC.
func (m *matcher) byChassisID(id ID) ([]string, bool) {
	f := m.findChassis(id)
	return f.keys, f.byMAC
}

// chassisFind is what a chassis ID finds: see byChassisID. Its keys are
// shared, so they are not to be changed.
type chassisFind struct {
	keys   []string
	byMAC  bool
	unsent []string // for a MAC that finds none: the records with it on an interface they do not send
	copies *bool    // whether keys are copies of one device; nil until asked
}

// findChassis returns what a chassis ID finds, worked out once per match.
func (m *matcher) findChassis(id ID) *chassisFind {
	if f, ok := m.finds[id]; ok {
		return f
	}
	f := &chassisFind{}
	m.finds[id] = f
	mac, isMAC := id.MAC(ChassisSubtypeMAC)
	if keys := m.s.keysWithChassisID(id); len(keys) > 0 {
		// The device's own chassis ID proves it only when the device gave it as a MAC.
		f.keys, f.byMAC = keys, isMAC && !slices.ContainsFunc(keys, func(key string) bool {
			_, own := m.s.record(key).ChassisID.MAC(ChassisSubtypeMAC)
			return !own
		})
	} else if isMAC {
		f.keys = m.s.keysWithMAC(mac)
		f.byMAC = len(f.keys) > 0
		if !f.byMAC {
			f.unsent = m.s.keysWithUnsentMAC(mac)
		}
	}
	return f
}

// everyRead returns the records the chassis ID of any row of a neighbor finds,
// and, when one finds none, every record its system names find, even one that
// gave another chassis ID: the reads of the far device whichever row leads it.
// A neighbor without a name may also be a device that does not send the interface
// with the MAC it gives.
func (m *matcher) everyRead(n *neighbor) []string {
	var keys []string
	byName := len(n.chassisIDs) == 0
	for _, id := range n.chassisIDs {
		found := m.findChassis(id)
		keys = append(keys, found.keys...)
		if len(n.heard.SystemNames) == 0 {
			keys = append(keys, found.unsent...)
		}
		byName = byName || len(found.keys) == 0
	}
	if byName {
		for _, name := range n.heard.SystemNames {
			keys = append(keys, m.s.keysNamed(name)...)
		}
	}
	return m.family(keys)
}

// idReads returns the records the chassis IDs of a neighbor's rows find or,
// when none finds any, everyRead: a device only a system name finds beside
// them does not leave the far device in doubt.
func (m *matcher) idReads(n *neighbor) []string {
	var keys []string
	for _, id := range n.chassisIDs {
		found, _ := m.byChassisID(id)
		keys = append(keys, found...)
	}
	if len(keys) == 0 {
		return m.everyRead(n)
	}
	return keys
}

// named returns the ports a neighbor's port IDs find, each alone, in the
// records everyRead gives: the ports it may have been heard on, whichever row
// leads it. A port ID that finds several ports names each of them.
func (m *matcher) named(n *neighbor) []port {
	var ports []port
	for _, key := range m.everyRead(n) {
		rec := m.s.record(key)
		for _, pid := range n.heard.PortIDs {
			for _, i := range m.holdPorts(rec, pid) {
				ports = append(ports, portOf(rec, i))
			}
		}
	}
	return ports
}

// namesAgree reports whether every system name a neighbor gives is a name of
// the device the records hold, by the device name rule, counting the names of
// every read of the device. A device with no names gives nothing to disagree
// with, but a name another device has says the neighbor is that one.
func (m *matcher) namesAgree(heard, keys []string) bool {
	var names []string
	for _, key := range keys {
		for _, read := range m.reads(key) {
			names = append(names, m.s.record(read).Names...)
		}
	}
	if len(names) == 0 {
		return !slices.ContainsFunc(heard, func(h string) bool { return len(m.s.keysNamed(h)) > 0 })
	}
	return !slices.ContainsFunc(heard, func(h string) bool {
		return !slices.ContainsFunc(names, func(name string) bool { return DeviceNamesMatch(name, h) })
	})
}

// gaveChassisID reports whether a record, or any record that has one of its
// devices, gave a chassis ID of its own.
func (m *matcher) gaveChassisID(key string) bool {
	return slices.ContainsFunc(m.reads(key), func(k string) bool {
		id := m.s.record(k).ChassisID
		return id != nil && !id.None(ChassisSubtypeMAC)
	})
}

// reads returns a record and every record that has one of its devices.
func (m *matcher) reads(key string) []string {
	if keys, ok := m.readsOf[key]; ok {
		return keys
	}
	keys := []string{key}
	for _, device := range m.devices(key) {
		keys = append(keys, m.s.keysWithDevice(device)...)
	}
	m.readsOf[key] = keys
	return keys
}

// copies reports whether the records, and every read of the same device as
// one of them (family), all hold the same set of devices.
func (m *matcher) copies(keys []string) bool {
	all := m.family(keys)
	if len(all) == 0 {
		return true
	}
	first := m.devices(all[0])
	for _, key := range all[1:] {
		if !slices.Equal(first, m.devices(key)) {
			return false
		}
	}
	return true
}

// family returns the records and every record that is a read of the same
// device as one of them (see ties), directly or through other records, sorted.
func (m *matcher) family(keys []string) []string {
	if len(keys) == 1 {
		return m.familyOfOne(keys[0])
	}
	seen := map[string]bool{}
	var all []string
	for _, key := range keys {
		if seen[key] {
			continue
		}
		for _, k := range m.familyOfOne(key) {
			if !seen[k] {
				seen[k] = true
				all = append(all, k)
			}
		}
	}
	slices.Sort(all)
	return all
}

// familyOfOne returns, sorted, a record and every record that is a read of
// the same device as it, directly or through other records. The relation goes
// both ways, so every record it returns has this family, which is worked out
// once for all of them. What ties a record to others (its chassis ID, a MAC it could
// be, a device it holds) is looked up once for the whole family, so a family of
// many records that gave one chassis ID costs no more than the records it has.
func (m *matcher) familyOfOne(key string) []string {
	if all, ok := m.familyOf[key]; ok {
		return all
	}
	seen := map[string]bool{key: true}
	all := []string{key}
	looked := map[string]bool{}
	for i := 0; i < len(all); i++ {
		for _, t := range ties(m.s.record(all[i])) {
			if looked[t.what] {
				continue
			}
			looked[t.what] = true
			for _, k := range m.others(all[i], t.ls, t.keep) {
				if !seen[k] {
					seen[k] = true
					all = append(all, k)
				}
			}
		}
	}
	slices.Sort(all)
	for _, k := range all {
		m.familyOf[k] = all
	}
	return all
}

// tie is one way a record is a read of the same device as others: where those
// records are filed and which of them it takes. What it ties depends only on
// what, so one lookup serves every record with the same what.
type tie struct {
	what string
	ls   []lookup
	keep func(*Record) bool
}

// ties returns the ways a record is a read of the same device as others: the
// two gave the same chassis ID, or chassis IDs that could be the same MAC; one
// gave a chassis ID that could be a MAC, and the other gave no chassis MAC and
// has an interface with that MAC (another entry or read of the device whose
// neighbor walk failed or missed the chassis subtype); or both hold the same
// device (a stack read before and after a member left). A port MAC two records
// share does not count: the units of a firewall pair share theirs. Which reads
// may be of one device only holds links back, so a chassis ID counts here in
// forms that prove nothing, such as six bytes without a subtype. The zero MAC,
// in any form, ties nothing: many devices can give it.
func ties(rec *Record) []tie {
	var ts []tie
	if id := rec.ChassisID; id != nil && !id.None(ChassisSubtypeMAC) && !id.zeroMAC() {
		ts = append(ts, tie{
			what: "chassis " + strconv.Itoa(id.Subtype) + " " + id.Value,
			ls:   idLookups(chassisIDIndex, chassisMACIndex, *id),
			keep: func(r *Record) bool { return r.ChassisID != nil && SameID(*r.ChassisID, *id, ChassisSubtypeMAC) },
		})
		if mac, ok := id.anyMAC(ChassisSubtypeMAC); ok {
			ts = append(ts, couldBe(mac), tie{
				what: "carries " + mac,
				ls:   []lookup{{kind: macIndex, text: mac}},
				keep: func(r *Record) bool {
					_, gave := chassisMAC(r)
					return !gave && slices.ContainsFunc(r.Interfaces, func(f Interface) bool { return deviceMAC(f) == mac })
				},
			})
		}
	}
	// A record that gave no chassis MAC is a read of a device whose chassis MAC
	// is the MAC of one of its interfaces.
	_, gave := chassisMAC(rec)
	for _, f := range rec.Interfaces {
		if x := deviceMAC(f); !gave && x != "" {
			ts = append(ts, couldBe(x))
		}
		device := f.Device
		ts = append(ts, tie{
			what: "device " + device,
			ls:   []lookup{{kind: deviceIndex, text: device}},
			keep: func(r *Record) bool {
				return slices.ContainsFunc(r.Interfaces, func(f Interface) bool { return f.Device == device })
			},
		})
	}
	return ts
}

// couldBe ties the records whose chassis ID could be a MAC.
func couldBe(mac string) tie {
	return tie{
		what: "could be " + mac,
		ls:   []lookup{{kind: chassisAnyMACIndex, text: mac}},
		keep: func(r *Record) bool {
			if r.ChassisID == nil {
				return false
			}
			x, ok := r.ChassisID.anyMAC(ChassisSubtypeMAC)
			return ok && x == mac
		},
	}
}

// others returns, sorted, the keys other than self filed under any of ls whose
// records keep accepts. Self is not read again.
func (m *matcher) others(self string, ls []lookup, keep func(*Record) bool) []string {
	var keys []string
	for _, l := range ls {
		for k := range m.s.index[l] {
			if k != self {
				keys = append(keys, k)
			}
		}
	}
	slices.Sort(keys)
	return slices.DeleteFunc(slices.Compact(keys), func(k string) bool { return !keep(m.s.record(k)) })
}

// chassisMAC returns the MAC a record gave as its own chassis ID, if it gave one.
func chassisMAC(rec *Record) (string, bool) {
	if rec.ChassisID == nil || rec.ChassisID.None(ChassisSubtypeMAC) {
		return "", false
	}
	return rec.ChassisID.MAC(ChassisSubtypeMAC)
}

// devices returns the devices of a record, sorted, each once.
func (m *matcher) devices(key string) []string {
	if devices, ok := m.devicesOf[key]; ok {
		return devices
	}
	var devices []string
	for _, f := range m.s.record(key).Interfaces {
		devices = append(devices, f.Device)
	}
	slices.Sort(devices)
	devices = slices.Compact(devices)
	m.devicesOf[key] = devices
	return devices
}

// farPortIn returns the index of the port a neighbor leads to in one record,
// and whether the link then needs the far port's word. Text someone typed, a
// description or an alias or port component the far device did not give as
// its own port ID, finds no port: sites use it for many things, the name of
// the port at the far end among them, and it is not changed when a cable
// moves. It can only stop a find.
func (m *matcher) farPortIn(rec *Record, h Heard) (idx int, confirm bool, reason string) {
	found := unresolved
	direct, stored := false, false
	for _, pid := range h.PortIDs {
		x := m.byPortID(rec, pid)
		if x.ambiguous || x.idx != unresolved && found != unresolved && x.idx != found {
			return unresolved, false, ReasonPortAmbiguous
		}
		if x.idx == unresolved {
			continue
		}
		found = x.idx
		stored = stored || x.ownID || x.byMAC
		// What the far device's last read gave for a port, its own port ID or
		// the port's MAC, is as old as that read: ports are renumbered after a
		// reboot, relabeled, split into lanes and joined back, and a MAC stays
		// with the hardware. Only a port ID that is the port's name finds it on
		// one end's word.
		weak := x.byMAC || x.ownID && !m.isName(rec, pid, x.idx)
		direct = direct || !x.viaParent && !weak
	}
	if found == unresolved {
		return unresolved, false, ReasonPortNotFound
	}
	// A port ID that finds no port can still name one the neighbor may be on.
	for _, pid := range h.PortIDs {
		if m.byPortID(rec, pid).idx == unresolved && (m.isShared(rec, pid) ||
			slices.ContainsFunc(m.holdPorts(rec, pid), func(i int) bool { return portOf(rec, i) != portOf(rec, found) })) {
			return unresolved, false, ReasonPortAmbiguous
		}
	}
	// A description is fresh: it must not name another port than the one found
	// through the far device's last read.
	if stored && slices.ContainsFunc(h.PortDescs, func(text string) bool { return m.namesOther(rec, text, found) }) {
		return unresolved, false, ReasonPortAmbiguous
	}
	return found, !direct, ""
}

// holdPorts returns the ports a port ID names to hold a link back: the ports
// the interfaces it finds lead up to, as for a row heard on them, and for a
// name not found by its own ID or MAC, those holdUp gives. It names ports it
// may not find: it never sends a link.
func (m *matcher) holdPorts(rec *Record, pid ID) []int {
	found, how := m.portLookup(rec, pid)
	if !how.ownID && !how.byMAC {
		switch pid.Subtype {
		case 0, PortSubtypeInterfaceName, PortSubtypeLocal:
			var ports []int
			for name, on := range m.pathEnds(rec, pid.Value) {
				if held := m.holdUp(rec, name, on); len(held) > 0 {
					ports = held
				}
			}
			return ports
		}
	}
	return m.leadUp(rec, found)
}

// holdUp returns the ports a name names: those the interfaces it finds lead
// up to, or, when it finds none or none of them leads up to a port, those of
// the nearest parent name above it, never through a lane of its parent. A
// unit the far device sent names the port above it when its way there breaks
// or splits at a port: a parent it did not send, a MAC of its own that its
// parent does not give, or a parent name the far device lists both as a port
// and as a unit of another port. A way that splits between units of two ports,
// which only a hand-built parent gives, ends the climb. The interfaces are of
// the devices in on, or of any when on is nil. Once a name finds some, the climb
// keeps to their devices: in a stack's read, a unit one member sent is on no port
// of another.
func (m *matcher) holdUp(rec *Record, text string, on map[string]bool) []int {
	kept := false
	for text = strings.TrimSpace(text); text != ""; {
		if found := m.nameGroups(rec, text, on); len(found) > 0 {
			if ports := m.leadUp(rec, found); len(ports) > 0 {
				return ports
			}
			if m.unitWalk(rec).splitsApart(found) {
				return nil
			}
			if !kept {
				on, kept = devicesAt(rec, found), true
			}
		}
		parent := m.s.parentName(text)
		if parent == "" || isLane(text, parent) {
			return nil
		}
		text = strings.TrimSpace(parent)
	}
	return nil
}

// leadUp returns the ports interfaces lead up to, as for rows heard on them.
func (m *matcher) leadUp(rec *Record, found []int) []int {
	w := m.unitWalk(rec)
	var ports []int
	for _, i := range found {
		if p := w.lead(i); p != unresolved {
			ports = append(ports, p)
		}
	}
	return ports
}

// isName reports whether a port ID the far device gave as its own for port
// idx is that port's name: not typed text, and a name that leads to the port
// itself, not through a unit of it.
func (m *matcher) isName(rec *Record, pid ID, idx int) bool {
	h := m.byName(rec, pid.Value)
	return !typed(pid) && h.idx == idx && !h.viaParent
}

// namesOther reports whether a description names something of the record
// other than found: interfaces its name or its parent's name finds, none of
// which leads up to found, where an interface that names a parent counts even
// when it leads up to no port and one that names none (a LAG) only when it is
// a port; the port found is a lane of; or a lane the record lacks of one of
// its ports. A name of found itself names nothing else, whatever else has it.
// A description is free text: it is read no further up.
func (m *matcher) namesOther(rec *Record, text string, found int) bool {
	text = strings.TrimSpace(text)
	f := rec.Interfaces[found]
	if sameName(f.Name, text) || slices.ContainsFunc(f.AltNames, func(name string) bool { return sameName(name, text) }) {
		return false
	}
	named := m.descFind(rec, text)
	if len(named.ports) > 0 {
		return !named.ports[portOf(rec, found)]
	}
	if named.unit {
		return true
	}
	if m.isLaneOf(f.Name, text) {
		return true
	}
	parent := m.s.parentName(text)
	return parent != "" && isLane(text, parent) && m.byName(rec, parent).idx != unresolved
}

// descFind is what a description names in one record: the ports the
// interfaces its name or its parent's name finds lead up to, or, when they
// lead up to none, whether one of them names a parent.
type descFind struct {
	ports map[port]bool
	unit  bool
}

// descFind reads a description's text once per record: rows that give the
// same text, as a generic one many ports carry, look its interfaces up once.
// Texts that name the same interfaces, such as one text in other cases, share
// one find. Texts that name many different sets would keep texts times
// interfaces, so past 32 times the record's size its finds start over: rows
// that cycle through up to 64 sets of half its interfaces keep them all.
func (m *matcher) descFind(rec *Record, text string) *descFind {
	if d, ok := m.descs[rec][text]; ok {
		return d
	}
	if m.descs[rec] == nil {
		m.descs[rec], m.descSets[rec] = map[string]*descFind{}, map[string]*descFind{}
	}
	named, _ := m.nameLookup(rec, text)
	set := make([]byte, 0, 4*len(named))
	for _, i := range named {
		set = strconv.AppendInt(set, int64(i), 36)
		set = append(set, ',')
	}
	d, ok := m.descSets[rec][string(set)]
	if !ok {
		if m.descKept[rec]+len(named) > 32*len(rec.Interfaces)+64 {
			clear(m.descs[rec])
			clear(m.descSets[rec])
			m.descKept[rec] = 0
		}
		m.descKept[rec] += len(named)
		d = &descFind{}
		if len(named) > 0 {
			if ports := m.leadUp(rec, named); len(ports) > 0 {
				d.ports = make(map[port]bool, len(ports))
				for _, i := range ports {
					d.ports[portOf(rec, i)] = true
				}
			} else {
				d.unit = slices.ContainsFunc(named, func(i int) bool { return rec.Interfaces[i].Parent != "" })
			}
		}
		m.descSets[rec][string(set)] = d
	}
	m.descs[rec][text] = d
	return d
}

// isLaneOf reports whether name is a lane of the port a text names, by the
// port name rule.
func (m *matcher) isLaneOf(name, text string) bool {
	parent := m.s.parentName(name)
	return parent != "" && isLane(name, parent) && PortNamesMatch(parent, text)
}

// typed reports whether a port ID is text someone typed: an interface alias
// or a port component.
func typed(pid ID) bool {
	return pid.Subtype == PortSubtypeInterfaceAlias || pid.Subtype == PortSubtypePortComponent
}

// farEnd returns where a neighbor leads. Every read of the far device must
// give the same port.
func (m *matcher) farEnd(n *neighbor) *farEnd {
	if n.far == nil {
		n.far = m.findFarEnd(n)
	}
	return n.far
}

func (m *matcher) findFarEnd(n *neighbor) *farEnd {
	keys, byMAC, reason := m.farDevice(n)
	if reason != "" {
		return &farEnd{reason: reason}
	}
	fe := farEnd{proven: byMAC && m.namesAgree(n.heard.SystemNames, keys)}
	found := 0
	for _, key := range keys {
		rec := m.s.record(key)
		idx, confirm, reason := m.farPortIn(rec, n.heard)
		switch {
		case reason == ReasonPortAmbiguous, idx != unresolved && found > 0 && portOf(rec, idx) != fe.port:
			return &farEnd{reason: ReasonPortAmbiguous, proven: fe.proven}
		case idx != unresolved:
			fe.port, fe.confirm = portOf(rec, idx), fe.confirm || confirm
			found++
		}
	}
	switch {
	case found == 0:
		return &farEnd{reason: ReasonPortNotFound, proven: fe.proven}
	case found < len(keys):
		return &farEnd{reason: ReasonPortAmbiguous, proven: fe.proven}
	}
	return &fe
}

// candidate returns the link a port makes when it has exactly one neighbor.
func (m *matcher) candidate(p port) *candidate {
	if c, ok := m.candidates[p]; ok {
		return c
	}
	var c *candidate
	if ns := m.neighborsOf(p); len(ns) == 1 {
		c = &candidate{near: p}
		switch fe := m.farEnd(ns[0]); {
		case fe.reason != "":
			c.reason = fe.reason
		case fe.port == p:
			c.reason = ReasonSelf
		default:
			c.far = fe.port
			m.checkFarPort(c, fe.confirm, m.strays(ns[0]))
		}
	}
	m.candidates[p] = c
	return c
}

// verdict adds check 3 to checks 1 and 2: "" when the link gets a cable. One on
// a port that only hears gets none, but stands against other links as it is.
func (m *matcher) verdict(c *candidate) string {
	switch {
	case m.hearsOnly(c.near):
		return ReasonLocalPortNotSent
	case m.hearsOnly(c.far):
		return ReasonPortNotFound
	case c.reason != "":
		return c.reason
	}
	for _, p := range [2]port{c.near, c.far} {
		for _, other := range m.claimsOn(p) {
			if other.ends() != c.ends() {
				return ReasonPortClaimedTwice
			}
		}
	}
	return ""
}

// hearsOnly reports whether a read of the device says that no cable ends on p.
func (m *matcher) hearsOnly(p port) bool {
	only, ok := m.hearOnly[p]
	if !ok {
		only = slices.ContainsFunc(m.keysWithPort(p), func(key string) bool {
			rec := m.s.record(key)
			return slices.ContainsFunc(m.interfacesAt(rec, p), func(i int) bool { return rec.Interfaces[i].HearsOnly })
		})
		m.hearOnly[p] = only
	}
	return only
}

// strays says why a neighbor that leads to one port may have been heard on
// another: the chassis IDs of its rows find reads that do not hold the same
// devices, or it names another port. "" when it names that port only.
func (m *matcher) strays(n *neighbor) string {
	fe := m.farEnd(n)
	switch {
	case !m.copies(m.idReads(n)):
		return ReasonDeviceAmbiguous
	case slices.ContainsFunc(m.named(n), func(p port) bool { return p != fe.port }):
		return ReasonPortAmbiguous
	}
	return ""
}

// checkFarPort is check 2: what the far port's own neighbors say. A link on
// one end's word is not sent when that end's neighbor strays.
func (m *matcher) checkFarPort(c *candidate, confirm bool, strays string) {
	back := m.neighborsOf(c.far)
	switch {
	case len(back) == 0 && strays != "":
		c.reason = strays
	case len(back) == 0 && m.putElsewhere(c.near, c.far):
		// One end's word against another row's on where its ports are plugged. A
		// link that needs confirmation keeps no claim: alone it takes nothing either.
		c.reason, c.deniedElsewhere = ReasonContradicted, !confirm
	case len(back) == 0:
		if confirm || m.s.opts.RequireBothEnds {
			c.reason = ReasonNotConfirmed
			return
		}
		c.confirmed, c.why = ConfirmedOneEnd, m.why(c.far)
	case len(back) == 1 && m.farEnd(back[0]).reason == "" && m.farEnd(back[0]).port == c.near:
		c.confirmed = ConfirmedBothEnds
	default:
		c.reason = ReasonContradicted
	}
}

// putElsewhere reports whether a row other than the link's own puts one of its
// ports elsewhere: a row on another port that leads to the near port, or that
// leads to the far port from a port with several neighbors, a neighbor on
// another port that names either while it leads to no one port, names
// another, or leads there only with the far end's word, or a row on no port
// that names either, in a record without the other. A row on a port with one
// neighbor that leads to the far port by itself is a claim, left to check 3;
// a row on no port in a record with the other port may be that port's own.
// Such rows sit in the records that have either port and in their hearers.
func (m *matcher) putElsewhere(near, far port) bool {
	nearKeys := m.keysWithPort(near)
	farKeys := m.keysWithPort(far)
	// A neighbor can name either port through a read of the same device as
	// one of these, so each such read and its hearers are asked too.
	for _, keys := range [2][]string{nearKeys, farKeys} {
		asked := m.askedOf(m.family(keys))
		for s := range asked.at(near, m.said) {
			if s.kind == saysOff && !slices.Contains(farKeys, s.key) || s.kind != saysOff && s.on != far {
				return true
			}
		}
		for s := range asked.at(far, m.said) {
			switch s.kind {
			case saysTo:
				if s.on != near && len(m.neighborsOf(s.on)) > 1 {
					return true
				}
			case saysDoubt:
				if s.on != near {
					return true
				}
			case saysOff:
				if !slices.Contains(nearKeys, s.key) {
					return true
				}
			}
		}
	}
	return false
}

// askedOf returns the records putElsewhere asks for a family of reads: the
// reads and their hearers.
func (m *matcher) askedOf(family []string) *asking[saying] {
	// Quoted, keys cannot run into each other, whatever bytes they hold.
	var b strings.Builder
	for _, key := range family {
		b.WriteString(strconv.Quote(key))
	}
	id := b.String()
	if a, ok := m.asked[id]; ok {
		return a
	}
	var keys []string
	for _, key := range family {
		keys = append(keys, key)
		keys = append(keys, m.hearersOf(key)...)
	}
	a := &asking[saying]{keys: onceEach(keys)}
	m.asked[id] = a
	return a
}

// saying is what a row of a record says of a port: that the neighbor on port
// on leads there (saysTo) or may (saysDoubt), or that a row on no port names
// it (saysOff).
type saying struct {
	kind sayingKind
	on   port
	key  string
}

// sayingKind says how a row says a port.
type sayingKind uint8

const (
	saysTo sayingKind = iota
	saysDoubt
	saysOff
)

// said returns what the rows of a record say of ports, by port: leadsTo,
// doubtTo and offTo, in that order.
func (m *matcher) said(key string) map[port][]saying {
	v := m.view(key)
	if v.said != nil {
		return v.said
	}
	v.said = map[port][]saying{}
	for far, ons := range m.leadsTo(v) {
		for _, on := range ons {
			v.said[far] = append(v.said[far], saying{kind: saysTo, on: on, key: key})
		}
	}
	for far, ons := range v.doubtTo {
		for _, on := range ons {
			v.said[far] = append(v.said[far], saying{kind: saysDoubt, on: on, key: key})
		}
	}
	for far := range m.offTo(v) {
		v.said[far] = append(v.said[far], saying{kind: saysOff, key: key})
	}
	return v.said
}

// asking is a set of records asked, one port at a time, what they say of it.
// What each record says is kept, so the first asks read the records one by
// one. Once those reads have cost about what merging what they say costs, it
// is merged: a set of many records asked about many ports, such as the
// hearers of a core switch, costs the size of what they say, while a few
// records asked once cost no more than reading them, though one of them is
// a core switch that says much. An ask that stops early counts the records it
// read up to there.
type asking[T any] struct {
	keys   []string
	spent  int  // the records the asks read
	size   int  // how much the records say in all, once sized
	sized  bool // whether size is worked out
	merged map[port][]T
}

// at yields what the records say of p, record by record in the order of
// keys, as says gives it for each.
func (a *asking[T]) at(p port, says func(key string) map[port][]T) iter.Seq[T] {
	return func(yield func(T) bool) {
		if a.merged != nil {
			for _, t := range a.merged[p] {
				if !yield(t) {
					return
				}
			}
			return
		}
		size := 0
		for i, key := range a.keys {
			all := says(key)
			size += len(all)
			for _, t := range all[p] {
				if !yield(t) {
					a.spend(i+1, says)
					return
				}
			}
		}
		a.size, a.sized = size, true
		a.spend(len(a.keys), says)
	}
}

// spend counts n more records read, and merges what the records say once the
// reads have cost about what the merge costs: first the number of records,
// to learn how much they say, then that much.
func (a *asking[T]) spend(n int, says func(key string) map[port][]T) {
	if a.spent += n; a.spent < len(a.keys) {
		return
	}
	if !a.sized {
		for _, key := range a.keys {
			a.size += len(says(key))
		}
		a.sized = true
	}
	if a.spent >= a.size {
		a.merged = map[port][]T{}
		for _, key := range a.keys {
			for q, ts := range says(key) {
				a.merged[q] = append(a.merged[q], ts...)
			}
		}
	}
}

// onceEach returns keys without the repeats, in the order each first appears.
func onceEach(keys []string) []string {
	seen := map[string]bool{}
	return slices.DeleteFunc(keys, func(k string) bool {
		if seen[k] {
			return true
		}
		seen[k] = true
		return false
	})
}

// leadsTo files the ports of a record by the ports their neighbors lead to.
// A row on no port is left out: where it was heard is not known, unless the
// record lists that port twice. A neighbor that leads to no one port, that
// strays, or that leads to one only with the far end's word (a MAC, an own
// port ID, a sub-interface) claims none, but each port it names is filed in
// doubtTo: that port may be the one plugged there, and the far end's word may
// be old.
func (m *matcher) leadsTo(v *view) map[port][]port {
	if v.leadsTo != nil {
		return v.leadsTo
	}
	v.leadsTo, v.doubtTo = map[port][]port{}, map[port][]port{}
	filed, doubted := map[[2]port]bool{}, map[[2]port]bool{}
	file := func(to map[port][]port, seen map[[2]port]bool, far, on port) {
		if !seen[[2]port{far, on}] {
			seen[[2]port{far, on}] = true
			to[far] = append(to[far], on)
		}
	}
	done := map[*neighbor]bool{}
	for i := range v.local {
		on, ok := heardOn(v, i)
		if !ok {
			continue
		}
		m.neighborsOf(on)
		n := m.rowNbr[rowRef{key: v.key, i: i}]
		if done[n] {
			continue
		}
		done[n] = true
		if fe := m.farEnd(n); fe.reason == "" && !fe.confirm && m.strays(n) == "" {
			file(v.leadsTo, filed, fe.port, on)
			continue
		}
		for _, far := range m.named(n) {
			file(v.doubtTo, doubted, far, on)
		}
	}
	return v.leadsTo
}

// offTo files the ports a record's rows on no port name, those heard on a port
// it lists twice left to leadsTo. A neighbor of own joins rows heard on
// different ports: the rows say together which device it is, and each port ID
// alone which port.
func (m *matcher) offTo(v *view) map[port]bool {
	if v.offTo != nil {
		return v.offTo
	}
	v.offTo = map[port]bool{}
	done := map[*neighbor]bool{}
	for ref, joined := range v.own {
		if _, twice := v.twice[ref.i]; done[joined] || twice && !ref.unplaced {
			continue
		}
		done[joined] = true
		for _, far := range m.named(joined) {
			v.offTo[far] = true
		}
	}
	return v.offTo
}

// why tells a far port that is silent from one whose device may have heard
// the near port without saying where.
func (m *matcher) why(p port) string {
	keys := m.keysWithPort(p)
	switch {
	case !slices.ContainsFunc(keys, func(k string) bool { return m.s.record(k).LLDPRead }):
		return WhyFarDeviceNotRead
	case slices.ContainsFunc(keys, func(k string) bool { return m.view(k).lost }):
		return WhyFarDeviceUnplaced
	}
	return WhyFarPortSilent
}

// claimsOn returns the links that claim p, as claimsIn files them: those of
// the ports of the records that have p and of their hearers.
func (m *matcher) claimsOn(p port) []*candidate {
	if cs, ok := m.claims[p]; ok {
		return cs
	}
	var cs []*candidate
	var seen map[*candidate]bool
	for _, key := range m.keysWithPort(p) {
		for c := range m.around(key).at(p, m.claimsOf) {
			if seen == nil {
				seen = map[*candidate]bool{}
			}
			if !seen[c] {
				seen[c] = true
				cs = append(cs, c)
			}
		}
	}
	m.claims[p] = cs
	return cs
}

// around returns a record and its hearers, as claimsOn asks them.
func (m *matcher) around(key string) *asking[*candidate] {
	if a, ok := m.arounds[key]; ok {
		return a
	}
	a := &asking[*candidate]{keys: onceEach(append([]string{key}, m.hearersOf(key)...))}
	m.arounds[key] = a
	return a
}

// claimsOf is claimsIn for the record of key.
func (m *matcher) claimsOf(key string) map[port][]*candidate {
	return m.claimsIn(m.view(key))
}

// claimsIn files the links of a record's ports that passed checks 1 and 2
// under each of their two ends, and those that keep their far port though
// another row puts one of their ports elsewhere (deniedElsewhere) under that
// far end.
func (m *matcher) claimsIn(v *view) map[port][]*candidate {
	if v.claims != nil {
		return v.claims
	}
	v.claims = map[port][]*candidate{}
	looked := map[port]bool{}
	for i := range v.local {
		p, ok := heardOn(v, i)
		if !ok || looked[p] {
			continue
		}
		looked[p] = true
		switch c := m.candidate(p); {
		case c == nil:
		case c.reason == "":
			v.claims[c.near] = append(v.claims[c.near], c)
			v.claims[c.far] = append(v.claims[c.far], c)
		case c.deniedElsewhere:
			// The near end's word may still be right, so the far port may be taken.
			// The near port needs no claim: its own neighbor denies any other link onto it.
			v.claims[c.far] = append(v.claims[c.far], c)
		}
	}
	return v.claims
}

// hearersOf returns the records whose rows may lead to the device of key.
func (m *matcher) hearersOf(key string) []string {
	if keys, ok := m.hearers[key]; ok {
		return keys
	}
	rec := m.s.record(key)
	var keys []string
	if id := rec.ChassisID; id != nil && !id.None(ChassisSubtypeMAC) {
		keys = append(keys, m.hearing(idLookups(heardIDIndex, heardMACIndex, *id), func(row *Neighbor) bool {
			return row.ChassisID != nil && SameID(*row.ChassisID, *id, ChassisSubtypeMAC)
		})...)
	}
	macs := unsentMACs(rec)
	for _, f := range rec.Interfaces {
		if mac := deviceMAC(f); mac != "" {
			macs = append(macs, mac)
		}
	}
	// Interfaces often share a MAC, such as the chassis MAC on every
	// sub-interface: each MAC is looked up once.
	slices.Sort(macs)
	for _, mac := range slices.Compact(macs) {
		keys = append(keys, m.hearing([]lookup{{kind: heardMACIndex, text: mac}}, func(row *Neighbor) bool {
			if row.ChassisID == nil {
				return false
			}
			heard, ok := row.ChassisID.MAC(ChassisSubtypeMAC)
			return ok && heard == mac
		})...)
	}
	for _, name := range rec.Names {
		keys = append(keys, m.hearing(nameLookups(heardNameIndex, heardNameCutIndex, name), func(row *Neighbor) bool {
			return DeviceNamesMatch(row.SystemName, name)
		})...)
	}
	slices.Sort(keys)
	keys = slices.Compact(keys)
	m.hearers[key] = keys
	return keys
}

// hearing returns, in key order, the records with a row, on a port or on
// none, filed under any of ls that keep accepts. A record's rows are filed
// once per match, so a record with thousands of rows is not read whole for
// each device it may have heard. The index only narrows the search: keep
// decides.
func (m *matcher) hearing(ls []lookup, keep func(*Neighbor) bool) []string {
	return m.s.keysWhere(ls, func(r *Record) bool {
		rows := m.rowsFiled[r]
		if rows == nil {
			rows = fileRows(r)
			m.rowsFiled[r] = rows
		}
		return slices.ContainsFunc(ls, func(l lookup) bool { return slices.ContainsFunc(rows[l], keep) })
	})
}

// fileRows files each row of a record, on a port or on none, under what the
// store files the record under for it (rowLookups).
func fileRows(rec *Record) map[lookup][]*Neighbor {
	rows := map[lookup][]*Neighbor{}
	for _, list := range [2][]Neighbor{rec.Neighbors, rec.Unplaced} {
		for i := range list {
			for _, l := range rowLookups(list[i]) {
				rows[l] = append(rows[l], &list[i])
			}
		}
	}
	return rows
}

// payload comes from the record asked about when it has the port, else from
// the record with the smallest key that has it.
func (m *matcher) payload(v *view, p port) any {
	if pl, ok := m.portPayload(v.rec, p); ok {
		return pl
	}
	for _, key := range m.keysWithPort(p) {
		if pl, ok := m.portPayload(m.s.record(key), p); ok {
			return pl
		}
	}
	return nil
}

func (m *matcher) portPayload(rec *Record, p port) (any, bool) {
	for _, i := range m.interfacesAt(rec, p) {
		if f := rec.Interfaces[i]; CanCable(f.Type) {
			return f.Payload, true
		}
	}
	return nil, false
}

// keysWithPort returns the records that have an interface with p's device and
// name, worked out once per match.
func (m *matcher) keysWithPort(p port) []string {
	if keys, ok := m.withPort[p]; ok {
		return keys
	}
	keys := m.s.keysWhere([]lookup{{kind: interfaceIndex, text: p.device, name: p.name}}, func(r *Record) bool {
		return len(m.interfacesAt(r, p)) > 0
	})
	m.withPort[p] = keys
	return keys
}
