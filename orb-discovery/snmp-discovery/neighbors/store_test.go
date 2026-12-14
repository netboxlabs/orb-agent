package neighbors

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func noParent(string) string { return "" }

// testRecord is a read of a device with one port that hears each of hears,
// a system name and a port, on that port.
func testRecord(device, name, port, mac string, payload any, hears ...[2]string) Record {
	rec := Record{
		Names:      []string{name},
		LLDPRead:   true,
		Interfaces: []Interface{{Device: device, Name: port, Type: "1000base-t", MAC: mac, Payload: payload}},
	}
	for _, h := range hears {
		rec.Neighbors = append(rec.Neighbors, Neighbor{LocalPort: port, SystemName: h[0], PortID: &ID{Value: h[1]}})
	}
	return rec
}

var (
	hearsA = [2]string{"sw-a", "Ethernet1"}
	hearsB = [2]string{"sw-b", "Ethernet7"}
)

func recordA(payload any, hears ...[2]string) Record {
	return testRecord("dev-a", "sw-a", "Ethernet1", "00005e005311", payload, hears...)
}

func recordB(payload any, hears ...[2]string) Record {
	return testRecord("dev-b", "sw-b", "Ethernet7", "00005e005327", payload, hears...)
}

// ends is a link without its payloads.
type ends struct {
	A, B      [2]string
	Confirmed string
	Why       string
}

var (
	abBothEnds = ends{A: [2]string{"dev-a", "Ethernet1"}, B: [2]string{"dev-b", "Ethernet7"}, Confirmed: ConfirmedBothEnds}
	abOneEnd   = ends{
		A: [2]string{"dev-a", "Ethernet1"}, B: [2]string{"dev-b", "Ethernet7"},
		Confirmed: ConfirmedOneEnd, Why: WhyFarPortSilent,
	}
)

func linksOf(res Result) []ends {
	var out []ends
	for _, l := range res.Links {
		out = append(out, ends{
			A: [2]string{l.A.Device, l.A.Port}, B: [2]string{l.B.Device, l.B.Port},
			Confirmed: l.Confirmed, Why: l.Why,
		})
	}
	return out
}

func reasonsOf(res Result) []string {
	var out []string
	for _, n := range res.NoCable {
		out = append(out, n.LocalPort+" "+n.Reason)
	}
	return out
}

func TestPutReturnsLinkWithSecondEnd(t *testing.T) {
	s := NewStore(noParent, Options{})

	res := s.Put("t1", recordA(nil, hearsB))
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonDeviceNotFound}, reasonsOf(res))

	res = s.Put("t2", recordB(nil, hearsA))
	assert.Equal(t, []ends{abBothEnds}, linksOf(res))
	assert.Equal(t, []ends{abBothEnds}, linksOf(s.Match("t1")))
}

func TestPutReplacesRecord(t *testing.T) {
	s := NewStore(noParent, Options{})
	s.Put("t1", recordA(nil, hearsB))
	require.Equal(t, []ends{abOneEnd}, linksOf(s.Put("t2", recordB(nil))))

	s.Put("t1", recordA(nil))
	assert.Empty(t, s.Match("t2").Links)
}

func TestRemoveDropsLinks(t *testing.T) {
	s := NewStore(noParent, Options{})
	s.Put("t1", recordA(nil, hearsB))
	require.Equal(t, []ends{abBothEnds}, linksOf(s.Put("t2", recordB(nil, hearsA))))

	s.Remove("t2")
	res := s.Match("t1")
	assert.Empty(t, res.Links)
	assert.Equal(t, []string{"Ethernet1 " + ReasonDeviceNotFound}, reasonsOf(res))
	assert.Equal(t, Result{}, s.Match("t2"))

	s.Remove("t9")
	assert.Equal(t, res, s.Match("t1"))
}

func TestPayloadsComeBackUntouched(t *testing.T) {
	pa, pb := &struct{ n int }{1}, &struct{ n int }{2}
	s := NewStore(noParent, Options{})
	a, b := recordA(pa, hearsB), recordB(pb, hearsA)

	s.Put("t1", a)
	res := s.Put("t2", b)
	require.Len(t, res.Links, 1)
	assert.Same(t, pa, res.Links[0].A.Payload)
	assert.Same(t, pb, res.Links[0].B.Payload)

	res = s.Match("t1")
	require.Len(t, res.Links, 1)
	assert.Same(t, pa, res.Links[0].A.Payload)
	assert.Same(t, pb, res.Links[0].B.Payload)

	s.Put("t2", b)
	assert.Equal(t, recordA(pa, hearsB), a)
	assert.Equal(t, recordB(pb, hearsA), b)
}

func TestPayloadComesFromTheRecordBeingPut(t *testing.T) {
	p1, p4, pb := &struct{ n int }{1}, &struct{ n int }{4}, &struct{ n int }{2}
	s := NewStore(noParent, Options{})
	s.Put("t1", recordA(p1, hearsB))
	s.Put("t2", recordB(pb, hearsA))

	res := s.Put("t4", recordA(p4, hearsB))
	require.Equal(t, []ends{abBothEnds}, linksOf(res))
	assert.Same(t, p4, res.Links[0].A.Payload)
	assert.Same(t, pb, res.Links[0].B.Payload)

	res = s.Put("t2", recordB(pb, hearsA))
	require.Equal(t, []ends{abBothEnds}, linksOf(res))
	assert.Same(t, p1, res.Links[0].A.Payload)
	assert.Same(t, pb, res.Links[0].B.Payload)
}

func TestStoreSurvivesAPanicInMatching(t *testing.T) {
	s := NewStore(func(string) string { panic("parent name") }, Options{})
	// A local port no interface is named reaches parentName.
	bad := recordA(nil)
	bad.Neighbors = []Neighbor{{LocalPort: "Ethernet9", SystemName: "sw-b"}}
	require.Panics(t, func() { s.Put("t1", bad) })

	returned := make(chan Result, 1)
	go func() {
		s.Remove("t1")
		returned <- s.Put("t2", recordB(nil, hearsA))
	}()
	select {
	case res := <-returned:
		assert.Equal(t, []string{"Ethernet7 " + ReasonDeviceNotFound}, reasonsOf(res))
	case <-time.After(5 * time.Second):
		t.Fatal("the store stayed locked after a panic in matching")
	}
	assert.Equal(t, Result{}, s.Match("t1"))
}

func TestPutDoesNotScanTheStore(t *testing.T) {
	s := NewStore(noParent, Options{})
	for i := range 1000 {
		rec := testRecord(fmt.Sprintf("dev-%04d", i), fmt.Sprintf("sw-%04d", i), "Ethernet1", "", nil)
		rec.Neighbors = []Neighbor{{
			LocalPort:  "Ethernet1",
			ChassisID:  &ID{Value: fmt.Sprintf("chassis-%04d", i)},
			SystemName: fmt.Sprintf("gone-%04d", i),
		}}
		s.Put(fmt.Sprintf("r%04d", i), rec)
	}

	s.examined = 0
	res := s.Put("new", testRecord("dev-new", "sw-new", "Ethernet1", "", nil, [2]string{"sw-0500", "Ethernet1"}))
	// The far port hears someone else: the Put did reach the record it hears.
	require.Equal(t, []string{"Ethernet1 " + ReasonContradicted}, reasonsOf(res))
	assert.Less(t, s.examined, 20, "a Put in a store of 1000 records examined %d of them", s.examined)
}

// touch reads every field of a result, so that the race detector sees each read.
func touch(res Result) int {
	n := 0
	for _, l := range res.Links {
		for _, e := range [2]End{l.A, l.B} {
			n += len(e.Device) + len(e.Port)
			if p, ok := e.Payload.(*struct{ n int }); ok {
				n += p.n
			}
		}
		n += len(l.Confirmed) + len(l.Why)
	}
	for _, c := range res.NoCable {
		n += len(c.LocalPort) + len(c.Reason)
		if id := c.Heard.ChassisID; id != nil {
			n += id.Subtype + len(id.Value)
		}
		for _, name := range c.Heard.SystemNames {
			n += len(name)
		}
		for _, id := range c.Heard.PortIDs {
			n += id.Subtype + len(id.Value)
		}
		for _, desc := range c.Heard.PortDescs {
			n += len(desc)
		}
	}
	return n
}

func TestStoreUnderRace(t *testing.T) {
	s := NewStore(noParent, Options{})
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("goroutine %d panicked: %v", g, r)
				}
			}()
			// A copy of A under a key of its own, so records come and go beside t1.
			copyKey := fmt.Sprintf("a%02d", g)
			read := 0
			for i := range 200 {
				read += touch(s.Put("t1", recordA(&struct{ n int }{i}, hearsB)))
				read += touch(s.Put(copyKey, recordA(&struct{ n int }{i}, hearsB)))
				read += touch(s.Put("t2", recordB(&struct{ n int }{i}, hearsA)))
				read += touch(s.Match("t1"))
				s.Remove([...]string{"t1", "t2", copyKey}[i%3])
				read += touch(s.Match(copyKey))
			}
			s.Remove(copyKey)
			assert.Positive(t, read)
		})
	}
	wg.Wait()

	s.Put("t1", recordA(nil, hearsB))
	assert.Equal(t, []ends{abBothEnds}, linksOf(s.Put("t2", recordB(nil, hearsA))))
}
