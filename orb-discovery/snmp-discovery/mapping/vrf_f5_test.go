package mapping

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v4"

	"github.com/netboxlabs/orb-agent/orb-discovery/snmp-discovery/config"
)

// The self IP columns are walked on F5 devices only, and only when VRF
// discovery is on: route domain addresses are useless without their VRF.
func TestF5SelfIPColumns_WalkedOnlyForF5WithVrfDiscovery(t *testing.T) {
	data, err := os.ReadFile("../policy/mapping.yaml")
	require.NoError(t, err)
	var mc config.Mapping
	require.NoError(t, yaml.Unmarshal(data, &mc))
	build := func(opts config.Options) *Config {
		cfg, err := NewConfig(mc.Entries, slog.Default(), stubManufacturers{}, stubDeviceLookup{}, &config.Defaults{}, opts)
		require.NoError(t, err)
		return cfg
	}
	on := true
	enabled := build(config.Options{DiscoverVrfs: &on})
	disabled := build(config.Options{})

	for _, col := range []string{
		".1.3.6.1.4.1.3375.2.1.2.8.1.2.1.1",
		".1.3.6.1.4.1.3375.2.1.2.8.1.2.1.2",
		".1.3.6.1.4.1.3375.2.1.2.8.1.2.1.4",
		".1.3.6.1.4.1.3375.2.1.2.8.1.2.1.6",
		".1.3.6.1.4.1.3375.2.1.2.8.1.2.1.7",
	} {
		_, inOn := enabled.VendorObjectIDs("f5")[col]
		assert.True(t, inOn, "%s must be walked on F5 with discover_vrfs", col)
		_, inOff := disabled.VendorObjectIDs("f5")[col]
		assert.False(t, inOff, "%s must not be walked without discover_vrfs", col)
		_, inGeneric := enabled.GenericObjectIDs()[col]
		assert.False(t, inGeneric, "%s must not be walked on every device", col)
		_, inCisco := enabled.VendorObjectIDs("cisco")[col]
		assert.False(t, inCisco, "%s must not be walked on Cisco devices", col)
	}
}

const (
	f5TypeIPv4  = 1
	f5TypeIPv4z = 3
	f5TypeIPv6z = 4
)

// zoned appends a route domain id to an address, as ipv4z / ipv6z carry it.
func zoned(addr string, rd uint32) []byte {
	ip := net.ParseIP(addr)
	b := []byte(ip.To4())
	if b == nil {
		b = []byte(ip.To16())
	}
	return append(b, byte(rd>>24), byte(rd>>16), byte(rd>>8), byte(rd))
}

func plain(addr string) []byte {
	ip := net.ParseIP(addr)
	if v4 := ip.To4(); v4 != nil {
		return []byte(v4)
	}
	return []byte(ip.To16())
}

func v4mask(ones int) []byte { return []byte(net.CIDRMask(ones, 32)) }
func v6mask(ones int) []byte { return []byte(net.CIDRMask(ones, 128)) }
func f5Int(v int) Value      { return Value{Value: strconv.Itoa(v), Type: Integer} }
func f5Bool(v bool) Value    { return f5Int(map[bool]int{false: 0, true: 1}[v]) }
func f5Bytes(b []byte) Value { return octets(string(b)) }
func f5Text(s string) Value  { return octets(s) }
func joinOids(maps ...ObjectIDValueMap) ObjectIDValueMap {
	out := ObjectIDValueMap{}
	for _, m := range maps {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

// f5Row writes one sysSelfIpTable row, indexed by the self IP's full path.
func f5Row(name string, addrType int, addr, mask []byte, floating bool, vlan string) ObjectIDValueMap {
	idx := "." + oidIdx(name)
	return ObjectIDValueMap{
		"1.3.6.1.4.1.3375.2.1.2.8.1.2.1.1" + idx: f5Int(addrType),
		"1.3.6.1.4.1.3375.2.1.2.8.1.2.1.2" + idx: f5Bytes(addr),
		"1.3.6.1.4.1.3375.2.1.2.8.1.2.1.4" + idx: f5Bytes(mask),
		"1.3.6.1.4.1.3375.2.1.2.8.1.2.1.6" + idx: f5Bool(floating),
		"1.3.6.1.4.1.3375.2.1.2.8.1.2.1.7" + idx: f5Text(vlan),
	}
}

// ifRows names interfaces through the given column (ifName or ifDescr).
func ifRows(column string, names map[int]string) ObjectIDValueMap {
	out := ObjectIDValueMap{}
	for idx, name := range names {
		out[column+"."+strconv.Itoa(idx)] = f5Text(name)
	}
	return out
}

const (
	testIfName  = "1.3.6.1.2.1.31.1.1.1.1"
	testIfDescr = "1.3.6.1.2.1.2.2.1.2"
)

func f5Interfaces(idx ...int) (map[*diode.Interface]int, map[int]*diode.Interface) {
	byIface := map[*diode.Interface]int{}
	byIdx := map[int]*diode.Interface{}
	for _, i := range idx {
		name := "if" + strconv.Itoa(i)
		iface := &diode.Interface{Name: &name}
		byIface[iface] = i
		byIdx[i] = iface
	}
	return byIface, byIdx
}

func f5MainFixture() ObjectIDValueMap {
	return joinOids(
		ifRows(testIfName, map[int]string{10: "/Common/vlan_a", 11: "/Common/vlan_b"}),
		f5Row("/PartA/self_a", f5TypeIPv4z, zoned("192.0.2.10", 10), v4mask(24), false, "/Common/vlan_a"),
		f5Row("/PartA/float_a", f5TypeIPv4z, zoned("192.0.2.11", 10), v4mask(24), true, "/Common/vlan_a"),
		f5Row("/Common/self_c", f5TypeIPv4, plain("198.51.100.5"), v4mask(24), false, "/Common/vlan_a"),
		f5Row("/PartB/self_b", f5TypeIPv4z, zoned("192.0.2.10", 20), v4mask(24), false, "/Common/vlan_b"),
		f5Row("/PartB/self_v6", f5TypeIPv6z, zoned("2001:db8::5", 20), v6mask(64), false, "/Common/vlan_b"),
		f5Row("/PartB/nomatch", f5TypeIPv4z, zoned("198.51.100.9", 20), v4mask(24), false, "/Common/missing"),
		f5Row("/PartB/zone0", f5TypeIPv4z, zoned("198.51.100.7", 0), v4mask(24), false, "/Common/vlan_b"),
		f5Row("/PartB/short", f5TypeIPv4z, []byte{198, 51, 100, 8, 0, 20}, v4mask(24), false, "/Common/vlan_b"),
	)
}

// sendAll reports every interface as sent by the run.
func sendAll(*diode.Interface) (sent, excluded bool) { return true, false }

type f5IPView struct {
	address, vrf, iface string
}

func f5View(t *testing.T, entities []diode.Entity, vrfByIP map[*diode.IPAddress]*diode.VRF) ([]f5IPView, []*diode.VRF) {
	t.Helper()
	var ips []f5IPView
	var vrfs []*diode.VRF
	for _, e := range entities {
		switch v := e.(type) {
		case *diode.IPAddress:
			view := f5IPView{address: *v.Address}
			require.NotNil(t, v.Vrf, "every route domain address carries its VRF")
			view.vrf = *v.Vrf.Name
			assert.Same(t, v.Vrf, vrfByIP[v], "the returned map holds the IP's own VRF")
			if iface, ok := v.AssignedObject.(*diode.Interface); ok && iface != nil {
				view.iface = *iface.Name
			}
			ips = append(ips, view)
		case *diode.VRF:
			vrfs = append(vrfs, v)
		default:
			t.Fatalf("unexpected entity %T", e)
		}
	}
	return ips, vrfs
}

func TestTranslateF5RouteDomains_EmitsNonDefaultRouteDomainSelfIPs(t *testing.T) {
	byIface, _ := f5Interfaces(10, 11)
	entities, vrfByIP := TranslateF5RouteDomains(f5MainFixture(), byIface, sendAll, nil, slog.Default())
	ips, vrfs := f5View(t, entities, vrfByIP)

	assert.ElementsMatch(t, []f5IPView{
		{"192.0.2.10/24", "rd10", "if10"},
		{"192.0.2.10/24", "rd20", "if11"},
		{"2001:db8::5/64", "rd20", "if11"},
		{"198.51.100.9/24", "rd20", ""},
	}, ips)
	require.Len(t, vrfs, 2)
	assert.Equal(t, "rd10", *vrfs[0].Name)
	assert.Equal(t, "rd20", *vrfs[1].Name)
	assert.Nil(t, vrfs[0].Rd)
	assert.Nil(t, vrfs[1].Rd)
	assert.Len(t, vrfByIP, 4)
	for ip, vrf := range vrfByIP {
		want := vrfs[0]
		if *vrf.Name == "rd20" {
			want = vrfs[1]
		}
		assert.Same(t, want, ip.Vrf, "IPs share their route domain's VRF entity")
	}
	// IPs come before the VRFs.
	_, firstIsIP := entities[0].(*diode.IPAddress)
	_, lastIsVrf := entities[len(entities)-1].(*diode.VRF)
	assert.True(t, firstIsIP && lastIsVrf)
}

func TestTranslateF5RouteDomains_LeadingDotKeys(t *testing.T) {
	dotted := ObjectIDValueMap{}
	for k, v := range f5MainFixture() {
		dotted["."+k] = v
	}
	byIface, _ := f5Interfaces(10, 11)
	entities, vrfByIP := TranslateF5RouteDomains(dotted, byIface, sendAll, nil, slog.Default())
	ips, _ := f5View(t, entities, vrfByIP)
	var addrs []string
	for _, ip := range ips {
		addrs = append(addrs, ip.address+" "+ip.vrf+" "+ip.iface)
	}
	assert.ElementsMatch(t, []string{
		"192.0.2.10/24 rd10 if10",
		"192.0.2.10/24 rd20 if11",
		"2001:db8::5/64 rd20 if11",
		"198.51.100.9/24 rd20 ",
	}, addrs)
}

func TestTranslateF5RouteDomains_FallsBackToIfDescr(t *testing.T) {
	oids := joinOids(
		ifRows(testIfDescr, map[int]string{10: "/Common/vlan_a"}),
		f5Row("/PartA/self_a", f5TypeIPv4z, zoned("192.0.2.10", 10), v4mask(24), false, "/Common/vlan_a"),
	)
	byIface, byIdx := f5Interfaces(10)
	entities, _ := TranslateF5RouteDomains(oids, byIface, sendAll, nil, slog.Default())
	require.Len(t, entities, 2)
	ip := entities[0].(*diode.IPAddress)
	assert.Same(t, byIdx[10], ip.AssignedObject)
}

func TestTranslateF5RouteDomains_AmbiguousVlanNameLeavesUnassigned(t *testing.T) {
	oids := joinOids(
		ifRows(testIfName, map[int]string{10: "/Common/vlan_a", 12: "/Common/vlan_a"}),
		f5Row("/PartA/self_a", f5TypeIPv4z, zoned("192.0.2.10", 10), v4mask(24), false, "/Common/vlan_a"),
	)
	byIface, _ := f5Interfaces(10, 12)
	entities, _ := TranslateF5RouteDomains(oids, byIface, sendAll, nil, slog.Default())
	require.Len(t, entities, 2)
	ip := entities[0].(*diode.IPAddress)
	assert.Equal(t, "192.0.2.10/24", *ip.Address)
	assert.Nil(t, ip.AssignedObject, "two interfaces share the name: neither is guessed")
}

func TestTranslateF5RouteDomains_BadMaskFallsBackToHostLength(t *testing.T) {
	oids := joinOids(
		f5Row("/PartA/noncontig", f5TypeIPv4z, zoned("192.0.2.20", 10), []byte{255, 0, 255, 0}, false, "/Common/vlan_a"),
		f5Row("/PartA/zeromask", f5TypeIPv4z, zoned("192.0.2.21", 10), []byte{0, 0, 0, 0}, false, "/Common/vlan_a"),
		f5Row("/PartA/v6short", f5TypeIPv6z, zoned("2001:db8::20", 10), v4mask(24), false, "/Common/vlan_a"),
	)
	entities, vrfByIP := TranslateF5RouteDomains(oids, nil, sendAll, nil, slog.Default())
	ips, _ := f5View(t, entities, vrfByIP)
	var addrs []string
	for _, ip := range ips {
		addrs = append(addrs, ip.address)
	}
	assert.ElementsMatch(t, []string{"192.0.2.20/32", "192.0.2.21/32", "2001:db8::20/128"}, addrs)
}

func TestTranslateF5RouteDomains_DiscoveredVrfWinsOverDefaults(t *testing.T) {
	defaults := &config.Defaults{
		Tags: []string{"orb"},
		IPAddress: config.IPAddressDefaults{
			Vrf:  config.VrfParameters{Name: "corp"},
			Role: "anycast",
			Tags: []string{"f5"},
		},
	}
	oids := f5Row("/PartA/self_a", f5TypeIPv4z, zoned("192.0.2.10", 10), v4mask(24), false, "/Common/vlan_a")
	entities, _ := TranslateF5RouteDomains(oids, nil, sendAll, defaults, slog.Default())
	require.Len(t, entities, 2)
	ip := entities[0].(*diode.IPAddress)
	assert.Equal(t, "rd10", *ip.Vrf.Name)
	require.NotNil(t, ip.Role)
	assert.Equal(t, "anycast", *ip.Role)
	var tags []string
	for _, tag := range ip.Tags {
		tags = append(tags, *tag.Name)
	}
	assert.ElementsMatch(t, []string{"f5", "orb"}, tags)
	vrf := entities[1].(*diode.VRF)
	require.Len(t, vrf.Tags, 1)
	assert.Equal(t, "orb", *vrf.Tags[0].Name)
}

func TestTranslateF5RouteDomains_SkipsIPv6LinkLocal(t *testing.T) {
	oids := f5Row("/PartA/ll", f5TypeIPv6z, zoned("fe80::1", 10), v6mask(64), false, "/Common/vlan_a")
	entities, vrfByIP := TranslateF5RouteDomains(oids, nil, sendAll, nil, slog.Default())
	assert.Nil(t, entities)
	assert.Nil(t, vrfByIP)
}

func TestTranslateF5RouteDomains_NoRows(t *testing.T) {
	entities, vrfByIP := TranslateF5RouteDomains(ObjectIDValueMap{}, nil, sendAll, nil, slog.Default())
	assert.Nil(t, entities)
	assert.Nil(t, vrfByIP)
}

func TestTranslateF5RouteDomains_ExcludedInterfaceDropsItsSelfIPs(t *testing.T) {
	oids := joinOids(
		ifRows(testIfName, map[int]string{10: "/Common/vlan_a", 11: "/Common/vlan_b"}),
		f5Row("/PartA/self_a", f5TypeIPv4z, zoned("192.0.2.10", 10), v4mask(24), false, "/Common/vlan_a"),
		f5Row("/PartB/self_b", f5TypeIPv4z, zoned("192.0.2.10", 20), v4mask(24), false, "/Common/vlan_b"),
	)
	byIface, byIdx := f5Interfaces(10, 11)
	inRun := func(iface *diode.Interface) (bool, bool) { return iface != byIdx[11], iface == byIdx[11] }
	entities, vrfByIP := TranslateF5RouteDomains(oids, byIface, inRun, nil, slog.Default())
	ips, vrfs := f5View(t, entities, vrfByIP)

	assert.Equal(t, []f5IPView{{"192.0.2.10/24", "rd10", "if10"}}, ips)
	require.Len(t, vrfs, 1, "a route domain only the excluded interface carried sends no VRF")
	assert.Equal(t, "rd10", *vrfs[0].Name)
}

// A row left out with its excluded interface does not count as sent, so another
// row with the same address still is, whichever of the two is read first.
func TestTranslateF5RouteDomains_ExcludedRowDoesNotHideItsDuplicate(t *testing.T) {
	oids := joinOids(
		ifRows(testIfName, map[int]string{10: "/Common/vlan_a", 11: "/Common/vlan_b"}),
		f5Row("/PartA/self_a", f5TypeIPv4z, zoned("192.0.2.10", 10), v4mask(24), false, "/Common/vlan_a"),
		f5Row("/PartA/self_b", f5TypeIPv4z, zoned("192.0.2.10", 10), v4mask(24), false, "/Common/vlan_b"),
	)
	for excludedIdx, sentName := range map[int]string{10: "if11", 11: "if10"} {
		t.Run("sent on "+sentName, func(t *testing.T) {
			byIface, byIdx := f5Interfaces(10, 11)
			inRun := func(iface *diode.Interface) (bool, bool) {
				excluded := iface == byIdx[excludedIdx]
				return !excluded, excluded
			}
			entities, vrfByIP := TranslateF5RouteDomains(oids, byIface, inRun, nil, slog.Default())
			ips, _ := f5View(t, entities, vrfByIP)

			assert.Equal(t, []f5IPView{{"192.0.2.10/24", "rd10", sentName}}, ips)
		})
	}
}

func TestTranslateF5RouteDomains_InterfaceLeftOutLeavesSelfIPUnassigned(t *testing.T) {
	oids := joinOids(
		ifRows(testIfName, map[int]string{10: "/Common/vlan_a"}),
		f5Row("/PartA/self_a", f5TypeIPv4z, zoned("192.0.2.10", 10), v4mask(24), false, "/Common/vlan_a"),
	)
	byIface, _ := f5Interfaces(10)
	notSent := func(*diode.Interface) (bool, bool) { return false, false }
	entities, vrfByIP := TranslateF5RouteDomains(oids, byIface, notSent, nil, slog.Default())
	ips, _ := f5View(t, entities, vrfByIP)

	assert.Equal(t, []f5IPView{{"192.0.2.10/24", "rd10", ""}}, ips)
}

// An ipv6z row holding an IPv4-mapped address would print as IPv4 beside an
// IPv6 length, and the unspecified address is no self IP: neither is sent.
func TestTranslateF5RouteDomains_SkipsMappedAndUnspecifiedIPv6(t *testing.T) {
	mapped := append([]byte(net.ParseIP("::ffff:192.0.2.30").To16()), 0, 0, 0, 10)
	oids := joinOids(
		f5Row("/PartA/mapped", f5TypeIPv6z, mapped, v6mask(120), false, "/Common/vlan_a"),
		f5Row("/PartA/unspecified", f5TypeIPv6z, zoned("::", 10), v6mask(64), false, "/Common/vlan_a"),
	)
	entities, vrfByIP := TranslateF5RouteDomains(oids, nil, sendAll, nil, slog.Default())
	assert.Nil(t, entities)
	assert.Nil(t, vrfByIP)
}

// Two interfaces carrying the VLAN's name leave the self IP unassigned, but
// when an exclude pattern removed both, the self IP goes with them.
func TestTranslateF5RouteDomains_SharedNameAllExcludedDropsSelfIP(t *testing.T) {
	oids := joinOids(
		ifRows(testIfName, map[int]string{10: "/Common/vlan_a", 11: "/Common/vlan_b", 12: "/Common/vlan_b"}),
		f5Row("/PartA/self_a", f5TypeIPv4z, zoned("192.0.2.10", 10), v4mask(24), false, "/Common/vlan_a"),
		f5Row("/PartB/self_b", f5TypeIPv4z, zoned("198.51.100.10", 20), v4mask(24), false, "/Common/vlan_b"),
	)
	byIface, byIdx := f5Interfaces(10, 11, 12)
	inRun := func(iface *diode.Interface) (bool, bool) {
		excluded := iface == byIdx[11] || iface == byIdx[12]
		return !excluded, excluded
	}
	entities, vrfByIP := TranslateF5RouteDomains(oids, byIface, inRun, nil, slog.Default())
	ips, vrfs := f5View(t, entities, vrfByIP)

	assert.Equal(t, []f5IPView{{"192.0.2.10/24", "rd10", "if10"}}, ips)
	require.Len(t, vrfs, 1)
	assert.Equal(t, "rd10", *vrfs[0].Name)
}

// A row whose floating flag never came back may be a floating self IP that
// both units of an HA pair report, so it is not sent.
func TestTranslateF5RouteDomains_MissingFloatingFlagSkipsRow(t *testing.T) {
	oids := f5Row("/PartA/self_a", f5TypeIPv4z, zoned("192.0.2.10", 10), v4mask(24), false, "/Common/vlan_a")
	for oid := range oids {
		if strings.HasPrefix(oid, oidF5SelfIPIsFloating+".") {
			delete(oids, oid)
		}
	}
	entities, vrfByIP := TranslateF5RouteDomains(oids, nil, sendAll, nil, slog.Default())
	assert.Nil(t, entities)
	assert.Nil(t, vrfByIP)
}

// Route domain 0 rows are routine and malformed rows are not: the debug log
// tells them apart.
func TestTranslateF5RouteDomains_LogsMalformedRowsApartFromRouteDomainZero(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	oids := joinOids(
		f5Row("/Common/plain", f5TypeIPv4, plain("198.51.100.5"), v4mask(24), false, "/Common/vlan_a"),
		f5Row("/PartB/zone0", f5TypeIPv4z, zoned("198.51.100.7", 0), v4mask(24), false, "/Common/vlan_a"),
		f5Row("/PartB/short", f5TypeIPv4z, []byte{198, 51, 100, 8, 0, 20}, v4mask(24), false, "/Common/vlan_a"),
	)
	TranslateF5RouteDomains(oids, nil, sendAll, nil, logger)

	messages := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var rec struct{ Msg string }
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		messages[rec.Msg]++
	}
	assert.Equal(t, 1, messages["f5: skipping malformed self IP"])
	assert.Equal(t, 2, messages["f5: route domain 0 self IP left to IP-MIB"])
}
