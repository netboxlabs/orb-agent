package snmp

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/gosnmp/gosnmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
