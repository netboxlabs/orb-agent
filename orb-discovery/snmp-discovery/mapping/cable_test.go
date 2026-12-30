package mapping

import (
	"testing"

	"github.com/netboxlabs/diode-sdk-go/diode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func cableTestDevice(name string) *diode.Device {
	return &diode.Device{
		Name: diode.String(name),
		Site: &diode.Site{Name: diode.String("site-1")},
	}
}

func TestCableEnd(t *testing.T) {
	iface := &diode.Interface{
		Name:              diode.String("Ethernet1"),
		Type:              diode.String("1000base-t"),
		Description:       diode.String("uplink"),
		Speed:             diode.Int64(1000000),
		Mtu:               diode.Int64(1500),
		Enabled:           diode.Bool(true),
		PrimaryMacAddress: &diode.MACAddress{MacAddress: diode.String("00:00:5E:00:53:01"), Description: diode.String("burned in")},
		Tags:              []*diode.Tag{{Name: diode.String("discovered")}},
		Parent:            &diode.Interface{Name: diode.String("Ethernet0")},
		Lag:               &diode.Interface{Name: diode.String("Port-Channel1")},
		Metadata:          diode.Metadata{"run_id": "r1"},
		Device: &diode.Device{
			Name:       diode.String("sw-a"),
			Site:       &diode.Site{Name: diode.String("site-1")},
			Role:       &diode.DeviceRole{Name: diode.String("switch")},
			DeviceType: &diode.DeviceType{Model: diode.String("model-1")},
			PrimaryIp4: &diode.IPAddress{Address: diode.String("192.0.2.1/24")},
			Metadata:   diode.Metadata{"source_match": diode.Metadata{"netbox_id": 7}, "run_id": "r1"},
		},
	}
	before := proto.Clone(iface.ConvertToProtoMessage())

	end := CableEnd(iface)

	assert.Equal(t, &diode.Interface{
		Device:            newDeviceStub(iface.Device),
		Name:              diode.String("Ethernet1"),
		Type:              diode.String("1000base-t"),
		PrimaryMacAddress: &diode.MACAddress{MacAddress: diode.String("00:00:5E:00:53:01")},
	}, end)
	require.NotNil(t, end.Device)
	assert.Nil(t, end.Device.PrimaryIp4)
	assert.Equal(t, diode.Metadata{"source_match": diode.Metadata{"netbox_id": 7}}, end.Device.Metadata)
	assert.True(t, proto.Equal(before, iface.ConvertToProtoMessage()), "input must stay unchanged")
}

func TestDeviceKey(t *testing.T) {
	named := func(name, site, tenant string) *diode.Device {
		d := &diode.Device{Name: diode.String(name)}
		if site != "" {
			d.Site = &diode.Site{Name: diode.String(site)}
		}
		if tenant != "" {
			d.Tenant = &diode.Tenant{Name: diode.String(tenant)}
		}
		return d
	}
	match := func(id int) diode.Metadata {
		return diode.Metadata{"source_match": diode.Metadata{"netbox_id": id}}
	}

	base := named("sw-a", "site-1", "tenant-1")
	require.NotEmpty(t, DeviceKey(base))

	t.Run("same name, site and tenant", func(t *testing.T) {
		other := named("sw-a", "site-1", "tenant-1")
		assert.Equal(t, DeviceKey(base), DeviceKey(other))

		other.AssetTag = diode.String("tag-1")
		assert.Equal(t, DeviceKey(base), DeviceKey(other))

		other = named("sw-a", "site-1", "tenant-1")
		other.Role = &diode.DeviceRole{Name: diode.String("router")}
		assert.Equal(t, DeviceKey(base), DeviceKey(other))

		other = named("sw-a", "site-1", "tenant-1")
		other.DeviceType = &diode.DeviceType{Model: diode.String("model-2")}
		assert.Equal(t, DeviceKey(base), DeviceKey(other))
	})

	t.Run("different name, site or tenant", func(t *testing.T) {
		assert.NotEqual(t, DeviceKey(base), DeviceKey(named("sw-b", "site-1", "tenant-1")))
		assert.NotEqual(t, DeviceKey(base), DeviceKey(named("sw-a", "site-2", "tenant-1")))
		assert.NotEqual(t, DeviceKey(base), DeviceKey(named("sw-a", "site-1", "tenant-2")))
		assert.NotEqual(t, DeviceKey(base), DeviceKey(named("sw-a", "site-1", "")))
	})

	// NetBox holds tenants of one name in different groups, and an ungrouped
	// one beside them, and a device name is unique only per site and tenant.
	t.Run("tenants of one name in different groups", func(t *testing.T) {
		grouped := func(group string) *diode.Device {
			d := named("sw-a", "site-1", "tenant-1")
			d.Tenant.Group = &diode.TenantGroup{Name: diode.String(group)}
			return d
		}
		assert.NotEqual(t, DeviceKey(grouped("group-1")), DeviceKey(grouped("group-2")))
		assert.NotEqual(t, DeviceKey(base), DeviceKey(grouped("group-1")), "ungrouped against grouped")
		assert.Equal(t, DeviceKey(grouped("group-1")), DeviceKey(grouped("group-1")))
		assert.Equal(t, DeviceKey(base), DeviceKey(grouped(" ")), "a blank group is no group")
		assert.NotEqual(t, DeviceKey(grouped("group-1")), DeviceKey(named("sw-a", "site-1", "tenant-1group-1")), "a tenant name that runs on into the group")

		blank := named("sw-a", "site-1", "")
		blank.Tenant = &diode.Tenant{Name: diode.String(" "), Group: &diode.TenantGroup{Name: diode.String("group-1")}}
		assert.Equal(t, DeviceKey(named("sw-a", "site-1", "")), DeviceKey(blank), "the group of a blank tenant is no tenant")
	})

	// Diode trims what it reads as Python's str.strip does, so text that
	// differs only by such characters at its ends names one device.
	t.Run("text Diode trims", func(t *testing.T) {
		assert.Equal(t, DeviceKey(base), DeviceKey(named(" sw-a\t", "site-1\x1c", "\u00a0tenant-1\x1f")))
		assert.NotEqual(t, DeviceKey(base), DeviceKey(named("sw-a", "site-1", "tenant- 1")), "a space inside is kept")
		grouped := func(group string) *diode.Device {
			d := named("sw-a", "site-1", "tenant-1")
			d.Tenant.Group = &diode.TenantGroup{Name: diode.String(group)}
			return d
		}
		assert.Equal(t, DeviceKey(grouped("group-1")), DeviceKey(grouped(" group-1\n")))
		assert.Equal(t, DeviceKey(base), DeviceKey(grouped("\x1d")), "a group of what Diode trims is no group")
		assert.Equal(t, DeviceKey(&diode.Device{AssetTag: diode.String("tag-1")}), DeviceKey(&diode.Device{AssetTag: diode.String(" tag-1\x1e")}))
		assert.Empty(t, DeviceKey(&diode.Device{Name: diode.String("\x1f")}))
	})

	// NetBox takes device names that differ only in case as one device in a
	// site and tenant. Every version of it lowers A to Z alike; which other
	// letters it lowers depends on its Unicode version, so they keep their
	// case. NetBox tells asset tags apart by case.
	t.Run("names that differ only in case", func(t *testing.T) {
		assert.Equal(t, DeviceKey(base), DeviceKey(named("SW-A", "site-1", "tenant-1")))
		assert.Equal(t, DeviceKey(named("az", "site-1", "")), DeviceKey(named("AZ", "site-1", "")), "the first and the last letter")
		assert.Equal(t, DeviceKey(named("Zürich-SW1", "site-1", "")), DeviceKey(named("ZüRICH-sw1", "site-1", "")), "A to Z beside another letter")
		for _, pair := range [][2]string{
			{"İSTANBUL", "ISTANBUL"},           // Python lowers İ to i and a combining dot
			{"core-\u1c89", "core-\u1c8a"},     // a pair since Unicode 16
			{"ΟΔΟΣ", "οδοσ"},                   // Python lowers Σ by its place in the word
			{"ÄRGER", "ärger"},                 // a pair in every version, kept like the rest
			{"\u212aiosk", "kiosk"},            // the Kelvin sign, which lowers to k
			{"\u017fw-a", "sw-a"},              // the long s, whose capital is S
			{"sw-@", "sw-`"}, {"sw-[", "sw-{"}, // the characters next to A and Z
		} {
			assert.NotEqual(t, DeviceKey(named(pair[0], "site-1", "")), DeviceKey(named(pair[1], "site-1", "")), "%+q and %+q", pair[0], pair[1])
		}
		assert.NotEqual(t, DeviceKey(base), DeviceKey(named("sw-a2", "site-1", "tenant-1")))
		assert.NotEqual(t, DeviceKey(&diode.Device{AssetTag: diode.String("tag-1")}), DeviceKey(&diode.Device{AssetTag: diode.String("TAG-1")}))
	})

	// NetBox can hold two sites, two tenants or two tenant groups whose names
	// differ only in case, when one slug was set by hand.
	t.Run("sites, tenants and groups keep their case", func(t *testing.T) {
		grouped := func(name, site, tenant, group string) *diode.Device {
			d := named(name, site, tenant)
			d.Tenant.Group = &diode.TenantGroup{Name: diode.String(group)}
			return d
		}
		assert.NotEqual(t, DeviceKey(base), DeviceKey(named("sw-a", "Site-1", "tenant-1")))
		assert.NotEqual(t, DeviceKey(base), DeviceKey(named("sw-a", "site-1", "TENANT-1")))
		assert.NotEqual(t, DeviceKey(grouped("sw-a", "site-1", "tenant-1", "group-1")), DeviceKey(grouped("sw-a", "site-1", "tenant-1", "GROUP-1")))
	})

	t.Run("a name, site and tenant that run into one another", func(t *testing.T) {
		for _, pair := range [][2][3]string{
			{{"sw-1", "1a", ""}, {"sw-11", "a", ""}},
			{{"sw-1", "ab", "c"}, {"sw-1", "a", "bc"}},
			{{"sw-1", "lab a", "b"}, {"sw-1", "lab", "a b"}},
			{{"sw-1/a", "b", "t"}, {"sw-1", "a/b", "t"}},
		} {
			a, b := pair[0], pair[1]
			assert.NotEqual(t, DeviceKey(named(a[0], a[1], a[2])), DeviceKey(named(b[0], b[1], b[2])), "%q and %q", a, b)
		}
	})

	t.Run("same asset tag, different names", func(t *testing.T) {
		a := named("sw-a", "site-1", "")
		a.AssetTag = diode.String("tag-1")
		b := named("sw-b", "site-1", "")
		b.AssetTag = diode.String("tag-1")
		assert.NotEqual(t, DeviceKey(a), DeviceKey(b))
	})

	t.Run("source_match alone", func(t *testing.T) {
		a := named("sw-a", "site-1", "")
		a.Metadata = match(1)
		b := named("sw-b", "site-2", "")
		b.AssetTag = diode.String("tag-1")
		b.Metadata = match(1)
		assert.Equal(t, DeviceKey(a), DeviceKey(b))

		b.Metadata = match(2)
		assert.NotEqual(t, DeviceKey(a), DeviceKey(b))
	})

	t.Run("source_match and name only", func(t *testing.T) {
		a := named("sw-a", "site-1", "")
		a.Metadata = match(1)
		assert.NotEqual(t, DeviceKey(a), DeviceKey(named("sw-a", "site-1", "")))
	})

	t.Run("blank source_match is absent", func(t *testing.T) {
		a := named("sw-a", "site-1", "")
		for _, v := range []any{nil, "", "  ", diode.Metadata{}, map[string]any{}} {
			a.Metadata = diode.Metadata{"source_match": v}
			assert.Equal(t, DeviceKey(named("sw-a", "site-1", "")), DeviceKey(a), "%#v", v)
		}
	})

	t.Run("asset tag only", func(t *testing.T) {
		a := &diode.Device{AssetTag: diode.String("tag-1")}
		b := &diode.Device{AssetTag: diode.String("tag-2")}
		assert.NotEmpty(t, DeviceKey(a))
		assert.NotEqual(t, DeviceKey(a), DeviceKey(b))
		assert.Equal(t, DeviceKey(a), DeviceKey(&diode.Device{AssetTag: diode.String("tag-1")}))
	})

	t.Run("nothing to match on", func(t *testing.T) {
		assert.Empty(t, DeviceKey(&diode.Device{}))
		assert.Empty(t, DeviceKey(&diode.Device{Name: diode.String(" "), AssetTag: diode.String("")}))
		assert.Empty(t, DeviceKey(nil))
	})

	t.Run("run_id and primary IP change nothing", func(t *testing.T) {
		a := named("sw-a", "site-1", "tenant-1")
		a.Metadata = diode.Metadata{"run_id": "r1"}
		a.PrimaryIp4 = &diode.IPAddress{Address: diode.String("192.0.2.1/24")}
		assert.Equal(t, DeviceKey(base), DeviceKey(a))
	})
}

func TestNewCable(t *testing.T) {
	a := &diode.Interface{Name: diode.String("Ethernet1"), Device: cableTestDevice("sw-a")}
	b := &diode.Interface{Name: diode.String("Ethernet2"), Device: cableTestDevice("sw-b")}

	cable := NewCable(a, b, []string{"discovered"}, "r1")

	assert.Equal(t, &diode.Cable{
		ATerminations: []*diode.GenericObject{{Object: a}},
		BTerminations: []*diode.GenericObject{{Object: b}},
		Tags:          []*diode.Tag{{Name: diode.String("discovered")}},
		Metadata:      diode.Metadata{"run_id": "r1"},
	}, cable)

	assert.Nil(t, NewCable(a, b, nil, "r1").Tags)

	got := cable.ConvertToProtoEntity().GetCable()
	require.Len(t, got.ATerminations, 1)
	require.Len(t, got.BTerminations, 1)
	assert.Equal(t, "Ethernet1", got.ATerminations[0].GetObjectInterface().GetName())
	assert.Equal(t, "Ethernet2", got.BTerminations[0].GetObjectInterface().GetName())
}
