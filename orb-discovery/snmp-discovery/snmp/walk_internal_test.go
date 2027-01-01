package snmp

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// feed builds a walk function that delivers the given rows in order.
func feed(names ...string) func(fn gosnmp.WalkFunc) error {
	return func(fn gosnmp.WalkFunc) error {
		for _, n := range names {
			if err := fn(gosnmp.SnmpPDU{Name: n, Type: gosnmp.Integer, Value: 1}); err != nil {
				return err
			}
		}
		return nil
	}
}

// Rows an agent returns out of index order are all kept: the check that
// refused them ended the table and, with it, the target, for a quirk no
// operator can correct from our side.
func TestCollectWalkKeepsRowsOutOfOrder(t *testing.T) {
	rows, err := collectWalk(context.Background(), ".1.3.6.1.2.1.2.2.1.2", feed(".1.3.6.1.2.1.17.7.1.4.5.1.1.18", ".1.3.6.1.2.1.17.7.1.4.5.1.1.48", ".1.3.6.1.2.1.17.7.1.4.5.1.1.19"), 1)
	require.NoError(t, err)
	assert.Len(t, rows, 3)
	assert.Equal(t, 1, rows[".1.3.6.1.2.1.17.7.1.4.5.1.1.48"].IdentifierSize)
}

// A repeated OID is the one way a walk without the ordering check can loop,
// so it ends the table with the rows collected before it, reported the way a
// truncation is: the table may be incomplete, and the caller should say so.
func TestCollectWalkEndsTheTableOnARepeatedOID(t *testing.T) {
	rows, err := collectWalk(context.Background(), ".1.3.6.1.2.1.2.2.1.2", feed(".1.3.6.1.2.1.2.2.1.2.1", ".1.3.6.1.2.1.2.2.1.2.2", ".1.3.6.1.2.1.2.2.1.2.1", ".1.3.6.1.2.1.2.2.1.2.3"), 1)
	assert.ErrorIs(t, err, ErrWalkRepeated)
	assert.Len(t, rows, 2, "the walk stops at the repeat; nothing after it is read")
}

// Any other error the walk reports still fails the table.
func TestCollectWalkReportsOtherErrors(t *testing.T) {
	boom := errors.New("request timeout")
	_, err := collectWalk(context.Background(), ".1.3.6.1.2.1.2.2.1.2", func(fn gosnmp.WalkFunc) error {
		_ = fn(gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.2.2.1.2.1", Type: gosnmp.Integer, Value: 1})
		return boom
	}, 1)
	assert.ErrorIs(t, err, boom)
}

// A repeated OID is not the only shape of a runaway walk: an agent can hand
// back a new, non-increasing OID on every request, and the ordering check
// that would have ended it is off. A table therefore ends at a hard row cap,
// with what was collected and the truncation reported, never failing.
func TestCollectWalkEndsTheTableAtTheRowCap(t *testing.T) {
	endless := func(fn gosnmp.WalkFunc) error {
		// Every row a new OID, each below the one before, none repeated.
		for i := 2_000_000_000; ; i-- {
			name := fmt.Sprintf(".1.3.6.1.2.1.17.1.4.1.2.%d", i)
			if err := fn(gosnmp.SnmpPDU{Name: name, Type: gosnmp.Integer, Value: 1}); err != nil {
				return err
			}
		}
	}
	rows, err := collectWalk(context.Background(), ".1.3.6.1.2.1.2.2.1.2", endless, 1)
	require.ErrorIs(t, err, ErrWalkTruncated)
	assert.Len(t, rows, maxWalkRows, "the rows collected before the cap are kept")
}

// The policy's context reaches the walk and ends it: a row delivered after
// the context ended is not collected, and the table reports the context's
// error, so a runaway agent costs at most the policy's timeout plus one
// request, and the runner's timeout actually stops the walker.
func TestCollectWalkStopsWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	delivered := 0
	endless := func(fn gosnmp.WalkFunc) error {
		for i := 2_000_000_000; ; i-- {
			delivered++
			if delivered == 3 {
				cancel()
			}
			if err := fn(gosnmp.SnmpPDU{Name: fmt.Sprintf(".1.3.6.1.2.1.2.2.1.2.%d", i), Type: gosnmp.Integer, Value: 1}); err != nil {
				return err
			}
		}
	}
	_, err := collectWalk(ctx, ".1.3.6.1.2.1.2.2.1.2", endless, 1)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 3, delivered, "the walk ends on the first row after the context ended")
}

// A walk that delivers no rows never reaches the row callback, so the
// context is checked once the walk returns as well: a table that ended
// empty after the deadline reports the context's error, not success.
func TestCollectWalkChecksTheContextAfterAnEmptyWalk(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := collectWalk(ctx, ".1.3.6.1.2.1.2.2.1.2", func(gosnmp.WalkFunc) error { return nil }, 1)
	require.ErrorIs(t, err, context.Canceled)
}

// A caller that needs fewer rows than the cap sets its own in the walk's
// context for the tables under an object ID: such a table then ends there,
// with the rows collected and ErrWalkCapped reported, and any other table is
// read past it.
func TestCollectWalkEndsTheTableAtTheContextsRowCap(t *testing.T) {
	const table = ".1.0.8802.1.1.2.1.4.1.1.7"
	names := make([]string, 5)
	for i := range names {
		names[i] = fmt.Sprintf("%s.0.1.%d", table, i+1)
	}
	capped := WithMaxRows(context.Background(), 3, ".1.0.8802.1.1.2.1.4.1")
	rows, err := collectWalk(capped, table, feed(names...), 1)
	require.ErrorIs(t, err, ErrWalkCapped)
	require.ErrorIs(t, err, ErrWalkTruncated, "a capped table is a truncated one")
	assert.Len(t, rows, 3)

	rows, err = collectWalk(capped, ".1.0.8802.1.1.2.1.3.7.1.3", feed(names...), 1)
	require.NoError(t, err, "a table outside the cap's object ID is read past it")
	assert.Len(t, rows, 5)

	rows, err = collectWalk(WithMaxRows(context.Background(), 5, ".1.0.8802.1.1.2.1.4.1"), table, feed(names...), 1)
	require.NoError(t, err, "a table of exactly the cap is whole")
	assert.Len(t, rows, 5)
}

// MaxRows is the cap a walk's context sets for the tables at or below its
// object ID, or the walk's own; a cap above the walk's own does not raise it.
func TestMaxRows(t *testing.T) {
	const under = ".1.0.8802.1.1.2.1.4.1"
	assert.Equal(t, maxWalkRows, MaxRows(context.Background(), under))
	ctx := WithMaxRows(context.Background(), 10, under)
	assert.Equal(t, 10, MaxRows(ctx, under))
	assert.Equal(t, 10, MaxRows(ctx, under+".1.4"))
	assert.Equal(t, maxWalkRows, MaxRows(ctx, ".1.0.8802.1.1.2.1.4.10"), "an object ID that only starts with the same digits")
	assert.Equal(t, maxWalkRows, MaxRows(ctx, ".1.0.8802.1.1.2.1.3.7.1.3"))
	assert.Equal(t, 10, MaxRows(WithMaxRows(context.Background(), 10, under+"."), under+".1.4"), "a trailing dot")
	assert.Equal(t, maxWalkRows, MaxRows(WithMaxRows(context.Background(), maxWalkRows+1, under), under))
	assert.Equal(t, maxWalkRows, MaxRows(WithMaxRows(context.Background(), 0, under), under))
}

// statusAgent answers GETNEXT and GET from the object IDs it holds, in their
// order, and past the last one ends its MIB. status, when set, is asked first
// with the object ID the answer would hold ("" past the last) and gives the
// error status to answer with. alter, when set, changes any other answer. One
// it leaves without a PDU type is not sent.
type statusAgent struct {
	mu       sync.Mutex
	holds    []string
	status   func(a *statusAgent, next string) gosnmp.SNMPError
	alter    func(reply *gosnmp.SnmpPacket)
	requests int
}

func (a *statusAgent) reply(req *gosnmp.SnmpPacket) *gosnmp.SnmpPacket {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.requests++
	asked, next := req.Variables[0].Name, ""
	for _, oid := range a.holds {
		if req.PDUType == gosnmp.GetNextRequest && oidAfter(oid, asked) || req.PDUType == gosnmp.GetRequest && oid == asked {
			next = oid
			break
		}
	}
	out := &gosnmp.SnmpPacket{Version: req.Version, Community: req.Community, PDUType: gosnmp.GetResponse, RequestID: req.RequestID}
	if a.status != nil {
		out.Error = a.status(a, next)
	}
	switch {
	case out.Error == gosnmp.TooBig: // it names nothing (RFC 3416, section 4.2.2)
	case out.Error != gosnmp.NoError || next == "" && req.Version == gosnmp.Version1:
		out.Error, out.ErrorIndex = cmp.Or(out.Error, gosnmp.NoSuchName), 1
		out.Variables = []gosnmp.SnmpPDU{{Name: asked, Type: gosnmp.Null}}
	case next != "":
		out.Variables = []gosnmp.SnmpPDU{{Name: next, Type: gosnmp.Integer, Value: 1}}
	case req.PDUType == gosnmp.GetRequest:
		out.Variables = []gosnmp.SnmpPDU{{Name: asked, Type: gosnmp.NoSuchInstance}}
	default:
		out.Variables = []gosnmp.SnmpPDU{{Name: asked, Type: gosnmp.EndOfMibView}}
	}
	if a.alter != nil && out.Error == gosnmp.NoError {
		a.alter(out)
	}
	return out
}

func (a *statusAgent) start(t *testing.T) uint16 {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	udp, ok := conn.LocalAddr().(*net.UDPAddr)
	require.True(t, ok)
	require.LessOrEqual(t, udp.Port, math.MaxUint16)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			req, err := (&gosnmp.GoSNMP{}).SnmpDecodePacket(buf[:n])
			if err != nil || len(req.Variables) == 0 {
				continue
			}
			reply := a.reply(req)
			if reply.PDUType == 0 {
				continue
			}
			if out, err := reply.MarshalMsg(); err == nil {
				_, _ = conn.WriteTo(out, addr)
			}
		}
	}()
	return uint16(udp.Port)
}

// An agent that answers a request with an SNMP error status, as one does when
// the process that serves the table is slow or gone, has not ended the table.
// WalkComplete asks again, up to the retries, and refuses the table when the
// status stays or the table ends right after it. It refuses one it cannot read
// to its end for any other reason too.
func TestWalkCompleteReadsEveryRowOrNone(t *testing.T) {
	const (
		table, leaf, after = ".1.0.8802.1.1.2.1.4.1.1.6", ".1.3.6.1.2.1.1.5.0", ".1.3.6.1.2.1.1.6.0"
		genErr             = "walk ended at an SNMP error: GenErr"
	)
	rows := []string{table + ".0.1.1", table + ".0.2.1", table + ".0.3.1"}
	more := append(slices.Clone(rows), leaf)
	type answer = func(a *statusAgent, next string) gosnmp.SNMPError
	// failing answers with status, times over, instead of with the row at.
	failing := func(at string, times int, status gosnmp.SNMPError) answer {
		return func(_ *statusAgent, next string) gosnmp.SNMPError {
			if next != at || times == 0 {
				return gosnmp.NoError
			}
			times--
			return status
		}
	}
	// leavingWith is failing once and holding none of the table from then on.
	leavingWith := func(at string, status gosnmp.SNMPError) answer {
		return func(a *statusAgent, next string) gosnmp.SNMPError {
			if next != at {
				return gosnmp.NoError
			}
			a.holds = slices.DeleteFunc(slices.Clone(a.holds), func(oid string) bool { return strings.HasPrefix(oid, table) })
			return status
		}
	}
	leaving := func(at string) answer { return leavingWith(at, gosnmp.GenErr) }
	// altered changes the answer that names at.
	altered := func(at string, change func(reply *gosnmp.SnmpPacket)) func(*gosnmp.SnmpPacket) {
		return func(reply *gosnmp.SnmpPacket) {
			if reply.Variables[0].Name == at {
				change(reply)
			}
		}
	}
	twice, twiceMore := failing(rows[0], 2, gosnmp.GenErr), failing(rows[2], 2, gosnmp.ResourceUnavailable)
	const noName = "walk ended at an SNMP error: NoSuchName"
	firstErr, noNameSince := failing(rows[1], 1, gosnmp.GenErr), failing(rows[1], -1, gosnmp.NoSuchName)
	nextErr, noNameToGet := failing(after, 1, gosnmp.GenErr), failing("", -1, gosnmp.NoSuchName)

	tests := []struct {
		name    string
		version string // SNMPv2c when empty
		root    string
		holds   []string
		status  answer
		alter   func(*gosnmp.SnmpPacket)
		retries int
		maxRows int // the walk's own when zero
		want    []string
		refused string // the error, when the table is refused
	}{
		{name: "never", root: table, holds: more, retries: 1, want: rows},
		{name: "never, a root without its dot", root: table[1:], holds: more, retries: 1, want: rows},
		{name: "never, and the MIB ends with the table", root: table, holds: rows, retries: 1, want: rows},
		{name: "never, SNMPv1", version: ProtocolVersion1, root: table, holds: rows, retries: 1, want: rows},
		{name: "never, a table without rows", root: table, holds: more[3:]},
		{name: "never, one object", root: leaf, holds: []string{leaf, after}, want: []string{leaf}},
		{name: "never, one object the agent does not have", root: leaf, holds: []string{after}},
		{name: "once", root: table, holds: more, status: failing(rows[1], 1, gosnmp.GenErr), retries: 1, want: rows},
		{name: "once, SNMPv1", version: ProtocolVersion1, root: table, holds: more, status: failing(rows[1], 1, gosnmp.GenErr), retries: 1, want: rows},
		{name: "once, one object", root: leaf, holds: []string{leaf, after}, status: failing(leaf, 1, gosnmp.GenErr), retries: 1, want: []string{leaf}},
		{name: "once, at what follows one object", root: leaf, holds: []string{leaf, after}, status: failing(after, 1, gosnmp.GenErr), retries: 1, want: []string{leaf}},
		{
			name: "as often as the retries, at two rows", root: table, holds: more, retries: 2, want: rows,
			status: func(a *statusAgent, next string) gosnmp.SNMPError { return max(twice(a, next), twiceMore(a, next)) },
		},
		{name: "once, without retries", root: table, holds: more, status: failing(rows[1], 1, gosnmp.GenErr), refused: genErr},
		{name: "more often than the retries", root: table, holds: more, status: failing(rows[1], 2, gosnmp.GenErr), retries: 1, refused: genErr},
		{name: "always, at the first row", root: table, holds: more, status: failing(rows[0], -1, gosnmp.GenErr), retries: 1, refused: genErr},
		{name: "always, one object", root: leaf, holds: []string{leaf, after}, status: failing(leaf, -1, gosnmp.GenErr), retries: 1, refused: genErr},
		{name: "always, too big", root: table, holds: more, status: failing(rows[2], -1, gosnmp.TooBig), retries: 1, refused: "walk ended at an SNMP error: TooBig"},
		{name: "once, and the table is gone", root: table, holds: more, status: leaving(rows[1]), retries: 1, refused: genErr},
		{name: "once at the first row, and the table is gone", root: table, holds: more, status: leaving(rows[0]), retries: 1, refused: genErr},
		{name: "once, and no table", root: table, holds: more[3:], status: failing(leaf, 1, gosnmp.GenErr), retries: 1, refused: genErr},
		{name: "once, and the MIB is gone", root: table, holds: rows, status: leaving(rows[1]), retries: 1, refused: genErr},
		{name: "once, and the MIB is gone, SNMPv1", version: ProtocolVersion1, root: table, holds: rows, status: leaving(rows[1]), retries: 1, refused: genErr},
		{name: "once, and one object the agent does not have", root: leaf, holds: []string{after}, status: failing(after, 1, gosnmp.GenErr), retries: 1, refused: genErr},
		{
			name: "once, and one object of a MIB the agent does not have", root: leaf, holds: []string{after}, status: failing(after, 1, gosnmp.GenErr), retries: 1, refused: genErr,
			alter: altered(leaf, func(reply *gosnmp.SnmpPacket) { reply.Variables[0].Type = gosnmp.NoSuchObject }),
		},
		// noSuchName ends an SNMPv1 agent's MIB. Under a later version it is an error, but
		// some agents send it for the end there too, and then they keep to it.
		{name: "no such name once", root: table, holds: more, status: failing(rows[1], 1, gosnmp.NoSuchName), retries: 1, want: rows},
		{name: "no such name as often as the retries", root: table, holds: more, status: failing(rows[1], 2, gosnmp.NoSuchName), retries: 2, want: rows},
		{name: "no such name always", root: table, holds: more, status: noNameSince, retries: 2, want: rows[:1]},
		{name: "no such name once, without retries", root: table, holds: more, status: failing(rows[1], 1, gosnmp.NoSuchName), want: rows[:1]},
		{name: "no such name once, SNMPv1", version: ProtocolVersion1, root: table, holds: more, status: failing(rows[1], 1, gosnmp.NoSuchName), retries: 1, want: rows[:1]},
		{name: "no such name once, and the table is gone", root: table, holds: more, status: leavingWith(rows[1], gosnmp.NoSuchName), retries: 1, refused: noName},
		{
			name: "an error, and no such name from then on", root: table, holds: more, retries: 2, refused: genErr,
			status: func(a *statusAgent, next string) gosnmp.SNMPError {
				return max(firstErr(a, next), noNameSince(a, next))
			},
		},
		{
			name: "an error, and no such name for one object", root: leaf, holds: []string{after}, retries: 1, refused: genErr,
			status: func(a *statusAgent, next string) gosnmp.SNMPError {
				return max(nextErr(a, next), noNameToGet(a, next))
			},
		},
		{
			name: "an answer without a value", root: table, holds: more, refused: "walk ended at an SNMP error: a GetResponse with 0 values",
			alter: altered(rows[1], func(reply *gosnmp.SnmpPacket) { reply.Variables = nil }),
		},
		{
			name: "a value of a type no table has", root: table, holds: more, refused: "unhandled SNMP type: Null",
			alter: altered(rows[1], func(reply *gosnmp.SnmpPacket) { reply.Variables[0].Type = gosnmp.Null }),
		},
		{
			name: "a report for an answer", root: table, holds: more, refused: "walk ended at an SNMP error: a Report with 1 values",
			alter: altered(rows[1], func(reply *gosnmp.SnmpPacket) { reply.PDUType = gosnmp.Report }),
		},
		{
			name: "no answer", root: table, holds: more, refused: "request timeout",
			alter: altered(rows[1], func(reply *gosnmp.SnmpPacket) { reply.PDUType = 0 }),
		},
		{
			name: "a row again", root: table, holds: more, refused: ErrWalkRepeated.Error(),
			alter: altered(rows[2], func(reply *gosnmp.SnmpPacket) { reply.Variables[0].Name = rows[0] }),
		},
		{name: "more rows than the caller reads", root: table, holds: more, maxRows: 2, refused: ErrWalkCapped.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			agent := &statusAgent{holds: tt.holds, status: tt.status, alter: tt.alter}
			host := NewHost("127.0.0.1", agent.start(t), tt.retries, time.Second,
				&config.Authentication{ProtocolVersion: cmp.Or(tt.version, ProtocolVersion2c), Community: "public"}, slog.New(slog.DiscardHandler), NewClient)
			ctx := t.Context()
			if tt.maxRows > 0 {
				ctx = WithMaxRows(ctx, tt.maxRows, table)
			}
			got, err := host.WalkComplete(ctx, map[string]int{tt.root: 1})
			if tt.refused != "" {
				require.ErrorContains(t, err, tt.refused)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.want, slices.Collect(maps.Keys(got)))
		})
	}
}

// Walk takes an SNMP error status for the end of the table, as gosnmp does, and
// asks no more: a device that never answers for one of its tables is discovered
// from the rest. Under WithEveryRow it asks again first, and a table the status
// still ends is kept with a warning and named by InPart.
func TestWalkKeepsATableAnsweredWithAnErrorStatus(t *testing.T) {
	const table, whole = ".1.3.6.1.2.1.2.2.1.2", ".1.3.6.1.2.1.2.2.1.3"
	rows := []string{table + ".1", table + ".2", table + ".3", whole + ".1"}
	for _, tt := range []struct {
		name     string
		everyRow bool
		times    int // row 2 is answered with a status, -1 for always
		requests int
		want     []string
		inPart   []string
	}{
		{name: "once", times: 1, requests: 4, want: []string{rows[0], rows[3]}},
		{name: "once, under WithEveryRow", everyRow: true, times: 1, requests: 7, want: rows},
		{name: "always, under WithEveryRow", everyRow: true, times: -1, requests: 7, want: []string{rows[0], rows[3]}, inPart: []string{table}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			agent := &statusAgent{holds: rows, status: func(_ *statusAgent, next string) gosnmp.SNMPError {
				if next != rows[1] || tt.times == 0 {
					return gosnmp.NoError
				}
				tt.times--
				return gosnmp.GenErr
			}}
			logs := &bytes.Buffer{}
			host := NewHost("127.0.0.1", agent.start(t), 3, time.Second,
				&config.Authentication{ProtocolVersion: ProtocolVersion2c, Community: "public"}, slog.New(slog.NewTextHandler(logs, nil)), NewClient)
			ctx := t.Context()
			if tt.everyRow {
				ctx = WithEveryRow(ctx)
			}
			got, err := host.Walk(ctx, map[string]int{table: 1, whole: 1})
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.want, slices.Collect(maps.Keys(got)))
			assert.Equal(t, tt.inPart, host.InPart())
			warnings := 0
			if tt.inPart != nil {
				warnings = 1
				assert.Contains(t, logs.String(), "object_id="+table+" rows=1 error=\"walk ended at an SNMP error: GenErr\"")
			}
			assert.Equal(t, warnings, strings.Count(logs.String(), "level=WARN msg=\"table walk ended at an SNMP error; keeping what was collected\""))
			agent.mu.Lock()
			requests := agent.requests
			agent.mu.Unlock()
			assert.Equal(t, tt.requests, requests)

			// WalkAgain asks for every row by itself, and fails when it cannot.
			again, err := host.WalkAgain(t.Context(), table, 1)
			if tt.inPart != nil {
				require.ErrorIs(t, err, ErrWalkErrored)
				assert.Nil(t, again)
				return
			}
			require.NoError(t, err)
			assert.ElementsMatch(t, rows[:3], slices.Collect(maps.Keys(again)))
		})
	}
}

// A MIB can leave the agent during the walk without an error, with the process
// that serves it: its other tables then look empty. WalkComplete refuses the
// walk when the last table that had a row, the walk's last one aside, has none
// at the end. Neighbors that a new process has yet to hear count as gone too.
func TestWalkCompleteRefusesTablesThatLeftDuringTheWalk(t *testing.T) {
	const none, local, remote = ".1.0.8802.1.1.2.1.3.1", ".1.0.8802.1.1.2.1.3.7.1.3", ".1.0.8802.1.1.2.1.4.1.1.5"
	const system, after = ".1.3.6.1.2.1.1.5.0", ".1.3.6.1.2.1.1.6.0"
	inLocal, inRemote := []string{local + ".1", local + ".2"}, []string{remote + ".0.1.1", remote + ".0.2.1"}
	gone := []string{system, after}
	for _, tt := range []struct {
		name     string
		holds    []string
		after    int      // how many requests it answers before it changes, 0 when it does not
		then     []string // what it holds from there on
		requests int
		refused  string
	}{
		// Two for a table without rows or one object, three for the others,
		// and two for the table it reads again.
		{name: "it stays", holds: slices.Concat(inLocal, inRemote, gone), requests: 12},
		{name: "a device without it", holds: gone, requests: 8},
		{name: "after a table", holds: slices.Concat(inLocal, inRemote, gone), after: 5, then: gone, refused: local + " has no rows left at the end of the walk"},
		{name: "within a table", holds: slices.Concat(inLocal, inRemote, gone), after: 6, then: gone, refused: remote + " has no rows left at the end of the walk"},
		{name: "within a table, and back without neighbors", holds: slices.Concat(inLocal, inRemote, gone), after: 6, then: slices.Concat(inLocal, gone), refused: remote + " has no rows left at the end of the walk"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			agent := &statusAgent{holds: tt.holds, status: func(a *statusAgent, _ string) gosnmp.SNMPError {
				if a.requests == tt.after {
					a.holds = tt.then
				}
				return gosnmp.NoError
			}}
			host := NewHost("127.0.0.1", agent.start(t), 0, time.Second,
				&config.Authentication{ProtocolVersion: ProtocolVersion2c, Community: "public"}, slog.New(slog.DiscardHandler), NewClient)
			got, err := host.WalkComplete(t.Context(), map[string]int{none: 1, local: 1, remote: 3, system: 1})
			if tt.refused != "" {
				require.EqualError(t, err, tt.refused)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.holds[:len(tt.holds)-1], slices.Collect(maps.Keys(got)))
			agent.mu.Lock()
			defer agent.mu.Unlock()
			assert.Equal(t, tt.requests, agent.requests)
		})
	}
}
