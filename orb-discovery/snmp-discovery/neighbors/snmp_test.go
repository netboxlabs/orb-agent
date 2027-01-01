package neighbors

import (
	"fmt"
	"maps"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	lldpLoc    = ".1.0.8802.1.1.2.1.3."
	lldpRem    = ".1.0.8802.1.1.2.1.4.1.1."
	ifDescrOID = ".1.3.6.1.2.1.2.2.1.2."
	ifMACOID   = ".1.3.6.1.2.1.2.2.1.6."
	ifNameOID  = ".1.3.6.1.2.1.31.1.1.1.1."
	basePortOI = ".1.3.6.1.2.1.17.1.4.1.2."
	sysNameOID = ".1.3.6.1.2.1.1.5.0"
)

var (
	macRaw  = "\x00\x00\x5e\x00\x53\x01"
	macRaw2 = "\x00\x00\x5e\x00\x53\x02"
)

func stripDots(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k[1:]] = v
	}
	return out
}

func TestParseSNMPLocal(t *testing.T) {
	in := map[string]string{
		lldpLoc + "1.0":     "4",
		lldpLoc + "2.0":     macRaw,
		lldpLoc + "7.1.2.5": "5",
		lldpLoc + "7.1.3.5": "Ethernet1",
		lldpLoc + "7.1.2.6": "5",
		lldpLoc + "7.1.3.6": "",
		sysNameOID:          "sw-a \x00",
	}
	for name, vals := range map[string]map[string]string{"dots": in, "no dots": stripDots(in)} {
		t.Run(name, func(t *testing.T) {
			d := ParseSNMP(maps.All(vals))
			assert.Equal(t, &ID{4, macRaw}, d.LocChassis)
			assert.Equal(t, map[int]ID{5: {5, "Ethernet1"}}, d.LocPorts)
			assert.Equal(t, "sw-a", d.SysName)
		})
	}
}

func remCols(index string, chassis, port string) map[string]string {
	return map[string]string{
		lldpRem + "4." + index: "4",
		lldpRem + "5." + index: chassis,
		lldpRem + "6." + index: "5",
		lldpRem + "7." + index: port,
		lldpRem + "8." + index: "to sw-a\x00",
		lldpRem + "9." + index: " sw-b\r\n",
	}
}

func TestParseSNMPRemote(t *testing.T) {
	d := ParseSNMP(maps.All(remCols("0.5.1", macRaw, "Ethernet7 ")))
	require.Len(t, d.Rem, 1)
	assert.Equal(t, RemRow{
		Index: "0.5.1", PortNum: 5, HasPortNum: true,
		Chassis: &ID{4, macRaw}, Port: &ID{5, "Ethernet7 "},
		PortDesc: "to sw-a", SysName: "sw-b",
	}, d.Rem[0])
}

func TestParseSNMPTimeMarkIsPartOfTheRow(t *testing.T) {
	in := remCols("0.5.1", macRaw, "Ethernet7")
	maps.Copy(in, remCols("1200.5.1", macRaw2, "Ethernet8"))
	d := ParseSNMP(maps.All(in))
	require.Len(t, d.Rem, 2)
	for _, r := range d.Rem {
		assert.Equal(t, 5, r.PortNum)
		assert.True(t, r.HasPortNum)
	}
	assert.Equal(t, &ID{4, macRaw}, d.Rem[0].Chassis)
	assert.Equal(t, &ID{4, macRaw2}, d.Rem[1].Chassis)
}

func TestParseSNMPOddIndexes(t *testing.T) {
	in := remCols("7", macRaw, "p")
	maps.Copy(in, remCols("5.1", macRaw, "p"))
	maps.Copy(in, remCols("0.x.1", macRaw, "p"))
	in[lldpRem+"4.0.9.1"] = "four"
	in[lldpRem+"5.0.9.1"] = macRaw
	require.NotPanics(t, func() {
		d := ParseSNMP(maps.All(in))
		require.Len(t, d.Rem, 4)
		byIndex := map[string]RemRow{}
		for _, r := range d.Rem {
			byIndex[r.Index] = r
		}
		for _, idx := range []string{"7", "5.1", "0.x.1"} {
			assert.Contains(t, byIndex, idx)
			assert.False(t, byIndex[idx].HasPortNum, idx)
		}
		assert.Nil(t, byIndex["0.9.1"].Chassis)
		assert.True(t, byIndex["0.9.1"].HasPortNum)
	})
}

func TestParseSNMPRowOrder(t *testing.T) {
	in := remCols("0.10.1", macRaw, "a")
	maps.Copy(in, remCols("0.9.1", macRaw, "a"))
	maps.Copy(in, remCols("0.9", macRaw, "a"))
	maps.Copy(in, remCols("0.x.1", macRaw, "a"))
	d := ParseSNMP(maps.All(in))
	var got []string
	for _, r := range d.Rem {
		got = append(got, r.Index)
	}
	assert.Equal(t, []string{"0.9", "0.9.1", "0.10.1", "0.x.1"}, got)
}

func TestParseSNMPInterfaces(t *testing.T) {
	in := map[string]string{
		ifDescrOID + "12":  "GigabitEthernet1/0/12",
		ifNameOID + "12":   "Gi1/0/12",
		ifMACOID + "12":    "\x00\x00\x5e\x00\x53\x0c",
		ifMACOID + "13":    "\x00\x00\x00\x00\x00\x00",
		ifMACOID + "14":    "",
		ifMACOID + "15":    "\x00\x00\x5e\x00\x53",
		ifDescrOID + "13":  "x",
		ifDescrOID + "14":  "x",
		ifDescrOID + "15":  "x",
		ifDescrOID + "abc": "bad",
		basePortOI + "3":   "12",
		basePortOI + "4":   "0", // no interface has it
		basePortOI + "5":   "1",
	}
	d := ParseSNMP(maps.All(in))
	assert.Equal(t, WalkedInterface{"GigabitEthernet1/0/12", "Gi1/0/12", "00005e00530c"}, d.Interfaces[12])
	for _, i := range []int{13, 14, 15} {
		assert.Equal(t, "", d.Interfaces[i].MAC, i)
	}
	assert.Len(t, d.Interfaces, 4)
	assert.Equal(t, map[int]int{3: 12, 5: 1}, d.BasePorts)
}

func TestParseSNMPTrimMatchesMapper(t *testing.T) {
	// Same rule as mapping.TrimSNMPString: NULs removed, then " \t\r\n" trimmed.
	for in, want := range map[string]string{
		"":               "",
		"a\x00b":         "ab",
		" \t\r\nx y\n\t": "x y",
		"\x00 a \x00":    "a",
		" \x00 ":         "",
		"\vx\f":          "\vx\f",
	} {
		assert.Equal(t, want, trimText(in), "%q", in)
	}
}

// Some agents send an ID with the NUL that ends its text as a C string. It is
// no part of the ID, so the ID reads as one sent without it. Bytes that are not
// text, or that may be a number or a MAC, stay as they came.
func TestParseSNMPDropsTheNULThatEndsAnID(t *testing.T) {
	const noSubtype = 0
	kinds := []struct {
		name           string
		subtype, value string // the columns
		macSubtype     int
		heard          bool // a neighbor's, which counts only with its subtype
		parsed         func(d SNMPData) *ID
	}{
		{"own chassis ID", lldpLoc + "1.0", lldpLoc + "2.0", ChassisSubtypeMAC, false, func(d SNMPData) *ID { return d.LocChassis }},
		{"own port ID", lldpLoc + "7.1.2.5", lldpLoc + "7.1.3.5", PortSubtypeMAC, false, func(d SNMPData) *ID {
			id := d.LocPorts[5]
			return &id
		}},
		{"heard chassis ID", lldpRem + "4.0.5.1", lldpRem + "5.0.5.1", ChassisSubtypeMAC, true, func(d SNMPData) *ID { return d.Rem[0].Chassis }},
		{"heard port ID", lldpRem + "6.0.5.1", lldpRem + "7.0.5.1", PortSubtypeMAC, true, func(d SNMPData) *ID { return d.Rem[0].Port }},
	}
	for _, k := range kinds {
		for _, tc := range []struct {
			name     string
			subtype  int
			in, want string
		}{
			{"a locally assigned text", 7, "1/25\x00", "1/25"},
			{"a text of six bytes", 7, "Eth12\x00", "Eth12"},
			{"an interface name of one character", 5, "5\x00", "5"},
			{"a text of two characters", 7, "p1\x00", "p1"},
			{"a text of two characters without a subtype", noSubtype, "p1\x00", "p1"},
			{"a text with spaces", 7, " port 1 \x00", " port 1 "},
			{"a text without a subtype", noSubtype, "Ethernet1\x00", "Ethernet1"},
			{"a short text without a subtype", noSubtype, "Te1\x00", "Te1"},
			{"the text of a MAC", k.macSubtype, "00:00:5e:00:53:01\x00", "00:00:5e:00:53:01"},
			{"a text without a NUL", 7, "1/25", "1/25"},

			{"a MAC of text and a NUL", k.macSubtype, "ABCDE\x00", "ABCDE\x00"},
			{"six bytes without a subtype", noSubtype, "ABCDE\x00", "ABCDE\x00"},
			{"seven bytes that are no MAC", k.macSubtype, "Eth1/1\x00", "Eth1/1\x00"},
			{"a number in two bytes", 7, "5\x00", "5\x00"},
			{"a number in two bytes without a subtype", noSubtype, "5\x00", "5\x00"},
			{"a number in four bytes", 7, "1\x00\x00\x00", "1\x00\x00\x00"},
			{"a number in four bytes that reads as two characters", 7, "12\x00\x00", "12\x00\x00"},
			{"a NUL inside", 7, "1\x0025\x00", "1\x0025\x00"},
			{"a byte that is no text", 7, "1/25\x01\x00", "1/25\x01\x00"},
			{"bytes that are not UTF-8", 7, "1/25\xff\x00", "1/25\xff\x00"},
			{"a NUL alone", 7, "\x00", "\x00"},
		} {
			if k.heard && tc.subtype == noSubtype {
				continue
			}
			t.Run(k.name+"/"+tc.name, func(t *testing.T) {
				in := map[string]string{k.value: tc.in}
				if tc.subtype != noSubtype {
					in[k.subtype] = strconv.Itoa(tc.subtype)
				}
				assert.Equal(t, &ID{tc.subtype, tc.want}, k.parsed(ParseSNMP(maps.All(in))))
			})
		}
	}
}

// A neighbor always sends the subtype of an ID, so an ID the walk has without
// one was read in part. It is left out: its text may be a description someone
// typed on the far port, and not the port's name. The rest of the row is kept.
func TestParseSNMPLeavesOutAHeardIDWithoutItsSubtype(t *testing.T) {
	full := ParseSNMP(maps.All(remCols("0.5.1", macRaw, "Ethernet7")))
	require.Len(t, full.Rem, 1)
	require.NotNil(t, full.Rem[0].Chassis)
	require.NotNil(t, full.Rem[0].Port)
	for column, leave := range map[string]func(r *RemRow){
		"4": func(r *RemRow) { r.Chassis = nil },
		"6": func(r *RemRow) { r.Port = nil },
	} {
		in := remCols("0.5.1", macRaw, "Ethernet7")
		delete(in, lldpRem+column+".0.5.1")
		want := full.Rem[0]
		leave(&want)
		assert.Equal(t, []RemRow{want}, ParseSNMP(maps.All(in)).Rem, "without column %s", column)
	}
}

// LLDP caps each of these values at 255 octets, and SNMP caps sysName: a
// longer one is left out as if it had not been sent, and the rest is kept.
func TestParseSNMPLeavesOutOverlongValues(t *testing.T) {
	full := func() map[string]string {
		in := remCols("0.5.1", macRaw, "Ethernet7")
		in[lldpLoc+"1.0"] = "4"
		in[lldpLoc+"2.0"] = macRaw2
		in[lldpLoc+"7.1.2.5"] = "5"
		in[lldpLoc+"7.1.3.5"] = "Ethernet1"
		in[sysNameOID] = "sw-a"
		return in
	}
	idOf := func(subtype int, v string) *ID {
		if v == "" {
			return nil
		}
		return &ID{subtype, v}
	}
	values := []struct {
		name string
		oid  string
		set  func(d *SNMPData, v string) // v as parsed; "" for left out
	}{
		{"remote chassis ID", lldpRem + "5.0.5.1", func(d *SNMPData, v string) { d.Rem[0].Chassis = idOf(4, v) }},
		{"remote port ID", lldpRem + "7.0.5.1", func(d *SNMPData, v string) { d.Rem[0].Port = idOf(5, v) }},
		{"remote port description", lldpRem + "8.0.5.1", func(d *SNMPData, v string) { d.Rem[0].PortDesc = v }},
		{"remote system name", lldpRem + "9.0.5.1", func(d *SNMPData, v string) { d.Rem[0].SysName = v }},
		{"own chassis ID", lldpLoc + "2.0", func(d *SNMPData, v string) { d.LocChassis = idOf(4, v) }},
		{"own port ID", lldpLoc + "7.1.3.5", func(d *SNMPData, v string) {
			delete(d.LocPorts, 5)
			if v != "" {
				d.LocPorts[5] = ID{5, v}
			}
		}},
		{"sysName", sysNameOID, func(d *SNMPData, v string) { d.SysName = v }},
	}
	for _, c := range values {
		for _, n := range []int{255, 256} {
			t.Run(fmt.Sprintf("%s of %d octets", c.name, n), func(t *testing.T) {
				v := strings.Repeat("x", n)
				in := full()
				in[c.oid] = v
				want := ParseSNMP(maps.All(full()))
				if n > 255 {
					v = ""
				}
				c.set(&want, v)
				assert.Equal(t, want, ParseSNMP(maps.All(in)))
			})
		}
	}
}

func TestLLDPAnswered(t *testing.T) {
	assert.False(t, SNMPData{}.LLDPAnswered())
	assert.False(t, ParseSNMP(maps.All(map[string]string{ifDescrOID + "1": "x"})).LLDPAnswered())
	assert.True(t, ParseSNMP(maps.All(map[string]string{lldpLoc + "1.0": "4", lldpLoc + "2.0": macRaw})).LLDPAnswered())
	assert.True(t, ParseSNMP(maps.All(map[string]string{lldpRem + "9.0.1.1": "sw-b"})).LLDPAnswered())
}

func TestLLDPObjectIDs(t *testing.T) {
	want := map[string]int{
		".1.0.8802.1.1.2.1.3.1":     1,
		".1.0.8802.1.1.2.1.3.2":     1,
		".1.0.8802.1.1.2.1.3.7.1.2": 1,
		".1.0.8802.1.1.2.1.3.7.1.3": 1,
		".1.3.6.1.2.1.1.5.0":        1,
	}
	for c := 4; c <= 9; c++ {
		want[".1.0.8802.1.1.2.1.4.1.1."+string(rune('0'+c))] = 3
	}
	assert.Equal(t, want, LLDPObjectIDs())
}
