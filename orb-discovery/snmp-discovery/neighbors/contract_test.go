package neighbors_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/mapping"
	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/neighbors"
)

// The contract file is shared with other backends, so it is decoded strictly:
// a misspelt key fails here instead of being read as absent.

type contractFile struct {
	Version int            `json:"version"`
	Cases   []contractCase `json:"cases"`
}

type contractCase struct {
	Name            string           `json:"name"`
	Needs           []string         `json:"needs"`
	RequireBothEnds bool             `json:"require_both_ends"`
	Records         []contractRecord `json:"records"`
	Expect          *contractExpect  `json:"expect"`
}

type contractRecord struct {
	Key           string              `json:"key"`
	Names         []string            `json:"names"`
	ChassisID     *contractID         `json:"chassis_id"`
	LLDPRead      bool                `json:"lldp_read"`
	Interfaces    []contractInterface `json:"interfaces"`
	UnsentMACs    []string            `json:"unsent_macs"`     // of interfaces that are not among interfaces
	SharedPortIDs []*contractID       `json:"shared_port_ids"` // of its own LLDP ports, those that find no port
	Neighbors     []contractNeighbor  `json:"neighbors"`
	Unplaced      []contractNeighbor  `json:"unplaced"`
}

type contractInterface struct {
	Device    string      `json:"device"`
	Name      string      `json:"name"`
	AltNames  []string    `json:"alt_names"`
	IfName    string      `json:"if_name"` // one of the names above, "" when the backend does not know which
	Type      string      `json:"type"`
	MAC       string      `json:"mac"`
	Parent    string      `json:"parent"`
	PortID    *contractID `json:"port_id"`
	HearsOnly bool        `json:"hears_only"`
	Unsent    bool        `json:"unsent"` // with hears_only
}

type contractNeighbor struct {
	LocalPort   string      `json:"local_port"`
	LocalDevice string      `json:"local_device"`
	ChassisID   *contractID `json:"chassis_id"`
	SystemName  string      `json:"system_name"`
	PortID      *contractID `json:"port_id"`
	PortDesc    string      `json:"port_description"`
}

type contractID struct {
	Subtype int     `json:"subtype"`
	Hex     *string `json:"hex"`
	Text    *string `json:"text"`
}

type contractExpect struct {
	Links   []contractLink    `json:"links"`
	NoCable []contractNoCable `json:"no_cable"`
}

type contractLink struct {
	A         [2]string `json:"a"`
	B         [2]string `json:"b"`
	Confirmed string    `json:"confirmed"`
	Why       string    `json:"why"`
	SentBy    []string  `json:"sent_by"` // the records whose own read sends the link
}

type contractNoCable struct {
	Record    string `json:"record"`
	LocalPort string `json:"local_port"`
	Reason    string `json:"reason"`
}

func loadContract(t *testing.T) contractFile {
	t.Helper()
	data, err := os.ReadFile("testdata/contract.json")
	require.NoError(t, err)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f contractFile
	require.NoError(t, dec.Decode(&f))
	return f
}

// value returns the ID's value: the text, or the decoded bytes.
func (id *contractID) value() (string, error) {
	switch {
	case id.Hex != nil && id.Text != nil:
		return "", fmt.Errorf("both hex and text")
	case id.Hex != nil:
		b, err := hex.DecodeString(*id.Hex)
		if err != nil {
			return "", err
		}
		return string(b), nil
	case id.Text != nil:
		return *id.Text, nil
	}
	return "", fmt.Errorf("neither hex nor text")
}

func (id *contractID) toID(t *testing.T) *neighbors.ID {
	t.Helper()
	if id == nil {
		return nil
	}
	v, err := id.value()
	require.NoError(t, err)
	return &neighbors.ID{Subtype: id.Subtype, Value: v}
}

func (r contractRecord) toRecord(t *testing.T) neighbors.Record {
	t.Helper()
	rec := neighbors.Record{
		Names:      r.Names,
		ChassisID:  r.ChassisID.toID(t),
		LLDPRead:   r.LLDPRead,
		UnsentMACs: r.UnsentMACs,
	}
	for _, i := range r.Interfaces {
		rec.Interfaces = append(rec.Interfaces, neighbors.Interface{
			Device:    i.Device,
			Name:      i.Name,
			AltNames:  i.AltNames,
			IfName:    i.IfName,
			Type:      i.Type,
			MAC:       i.MAC,
			Parent:    i.Parent,
			PortID:    i.PortID.toID(t),
			HearsOnly: i.HearsOnly,
			Unsent:    i.Unsent,
			Payload:   r.Key + " " + i.Device + " " + i.Name,
		})
	}
	toRows := func(rows []contractNeighbor) []neighbors.Neighbor {
		var out []neighbors.Neighbor
		for _, n := range rows {
			out = append(out, neighbors.Neighbor{
				LocalPort:   n.LocalPort,
				LocalDevice: n.LocalDevice,
				ChassisID:   n.ChassisID.toID(t),
				SystemName:  n.SystemName,
				PortID:      n.PortID.toID(t),
				PortDesc:    n.PortDesc,
			})
		}
		return out
	}
	for _, id := range r.SharedPortIDs {
		rec.SharedPortIDs = append(rec.SharedPortIDs, *id.toID(t))
	}
	rec.Neighbors = toRows(r.Neighbors)
	rec.Unplaced = toRows(r.Unplaced)
	return rec
}

func (r contractRecord) hasInterface(end [2]string) bool {
	return slices.ContainsFunc(r.Interfaces, func(i contractInterface) bool {
		return i.Device == end[0] && i.Name == end[1]
	})
}

// linkTuple is a link as the contract compares it.
type linkTuple struct {
	A, B      [2]string
	Confirmed string
	Why       string
}

func expectedLinks(c contractCase, r contractRecord) []linkTuple {
	var out []linkTuple
	for _, l := range c.Expect.Links {
		if !slices.Contains(l.SentBy, r.Key) {
			continue
		}
		// The contract's own literals, not the package's constants: a changed
		// constant must fail here as it would for another backend.
		why := l.Why
		if l.Confirmed == "one_end" && why == "" {
			why = "far_port_silent"
		}
		out = append(out, linkTuple{A: l.A, B: l.B, Confirmed: l.Confirmed, Why: why})
	}
	slices.SortFunc(out, func(x, y linkTuple) int {
		return strings.Compare(strings.Join([]string{x.A[0], x.A[1], x.B[0], x.B[1]}, "\x00"),
			strings.Join([]string{y.A[0], y.A[1], y.B[0], y.B[1]}, "\x00"))
	})
	return out
}

// gotLinks keeps the order Match gave, so the sort order of Links is checked too.
func gotLinks(res neighbors.Result) []linkTuple {
	var out []linkTuple
	for _, l := range res.Links {
		out = append(out, linkTuple{
			A:         [2]string{l.A.Device, l.A.Port},
			B:         [2]string{l.B.Device, l.B.Port},
			Confirmed: l.Confirmed,
			Why:       l.Why,
		})
	}
	return out
}

func expectedNoCable(c contractCase, key string) []string {
	var out []string
	for _, n := range c.Expect.NoCable {
		if n.Record == key {
			out = append(out, n.LocalPort+" "+n.Reason)
		}
	}
	slices.Sort(out)
	return out
}

func gotNoCable(res neighbors.Result) []string {
	var out []string
	for _, n := range res.NoCable {
		out = append(out, n.LocalPort+" "+n.Reason)
	}
	slices.Sort(out)
	return out
}

func TestContract(t *testing.T) {
	for _, c := range loadContract(t).Cases {
		t.Run(c.Name, func(t *testing.T) {
			require.NotNil(t, c.Expect)
			s := neighbors.NewStore(mapping.ExtractParentInterfaceName,
				neighbors.Options{RequireBothEnds: c.RequireBothEnds})
			for _, r := range c.Records {
				got := s.Put(r.Key, r.toRecord(t))
				assert.Equal(t, s.Match(r.Key), got, "Put(%q) and Match(%q) differ", r.Key, r.Key)
			}
			for _, r := range c.Records {
				res := s.Match(r.Key)
				assert.Equal(t, expectedLinks(c, r), gotLinks(res), "links of %s", r.Key)
				assert.Equal(t, expectedNoCable(c, r.Key), gotNoCable(res), "no_cable of %s", r.Key)
			}
		})
	}
}

// caseNeeds applies the rule for "needs": typed or byte IDs, or IDs a record
// gives of itself, need a backend that reads them.
func caseNeeds(c contractCase) []string {
	var ids []*contractID
	for _, r := range c.Records {
		if r.ChassisID != nil || len(r.SharedPortIDs) > 0 {
			return []string{"lldp_ids"}
		}
		for _, i := range r.Interfaces {
			if i.PortID != nil {
				return []string{"lldp_ids"}
			}
		}
		for _, n := range slices.Concat(r.Neighbors, r.Unplaced) {
			ids = append(ids, n.ChassisID, n.PortID)
		}
	}
	for _, id := range ids {
		if id != nil && (id.Subtype != 0 || id.Hex != nil) {
			return []string{"lldp_ids"}
		}
	}
	return []string{}
}

func TestContractCasesAreWellFormed(t *testing.T) {
	f := loadContract(t)
	assert.Equal(t, 1, f.Version)
	seen := map[string]bool{}
	for _, c := range f.Cases {
		assert.False(t, seen[c.Name], "duplicate case name %q", c.Name)
		seen[c.Name] = true
		if !assert.NotNil(t, c.Expect, "%s: no expect object", c.Name) {
			continue
		}
		checkID := func(where string, id *contractID) {
			if id == nil {
				return
			}
			v, err := id.value()
			assert.NoError(t, err, "%s: %s", c.Name, where)
			assert.NotEmpty(t, v, "%s: %s has an empty value", c.Name, where)
		}
		for _, r := range c.Records {
			checkID(r.Key+" chassis_id", r.ChassisID)
			for _, i := range r.Interfaces {
				checkID(r.Key+" "+i.Name+" port_id", i.PortID)
				assert.True(t, i.HearsOnly || !i.Unsent, "%s: %s %s is unsent but ends cables", c.Name, r.Key, i.Name)
			}
			for _, id := range r.SharedPortIDs {
				if assert.NotNil(t, id, "%s: %s has no ID among its shared_port_ids", c.Name, r.Key) {
					checkID(r.Key+" shared_port_ids", id)
				}
			}
			for _, n := range slices.Concat(r.Neighbors, r.Unplaced) {
				checkID(r.Key+" row chassis_id", n.ChassisID)
				checkID(r.Key+" row port_id", n.PortID)
			}
			if !r.LLDPRead {
				assert.Empty(t, r.Neighbors, "%s: %s is not read but has rows", c.Name, r.Key)
				assert.Empty(t, r.Unplaced, "%s: %s is not read but has rows", c.Name, r.Key)
				assert.Empty(t, r.SharedPortIDs, "%s: %s is not read but has IDs of LLDP ports", c.Name, r.Key)
			}
		}
		for _, l := range c.Expect.Links {
			assert.NotEmpty(t, l.SentBy, "%s: link %v-%v names no record that sends it", c.Name, l.A, l.B)
			assert.Len(t, slices.Compact(slices.Sorted(slices.Values(l.SentBy))), len(l.SentBy),
				"%s: link %v-%v names a sender twice", c.Name, l.A, l.B)
			for _, key := range l.SentBy {
				// A read sends only a link one of its own rows proves, so it has an end.
				assert.True(t, slices.ContainsFunc(c.Records, func(r contractRecord) bool {
					return r.Key == key && (r.hasInterface(l.A) || r.hasInterface(l.B))
				}), "%s: sender %q of link %v-%v has no end of it", c.Name, key, l.A, l.B)
			}
		}
		assert.Equal(t, caseNeeds(c), c.Needs, "%s: needs", c.Name)
	}
}
