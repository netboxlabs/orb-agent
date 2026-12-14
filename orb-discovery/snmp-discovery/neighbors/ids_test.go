package neighbors

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

const (
	rawMAC  = "\x00\x00\x5e\x00\x53\x01"
	zeroMAC = "\x00\x00\x00\x00\x00\x00"
)

func TestMACFromText(t *testing.T) {
	for _, s := range []string{"00:00:5E:00:53:01", "00-00-5e-00-53-01", "0000.5e00.5301", "00005e005301"} {
		mac, ok := MACFromText(s)
		assert.True(t, ok, s)
		assert.Equal(t, "00005e005301", mac, s)
	}
	for _, s := range []string{"Ethernet1", "", "00:00:5e:00:53", "Gi0/16", rawMAC} {
		_, ok := MACFromText(s)
		assert.False(t, ok, s)
	}
}

func TestIDMAC(t *testing.T) {
	tests := []struct {
		name string
		id   ID
		ok   bool
	}{
		{"raw under mac subtype", ID{4, rawMAC}, true},
		{"text under mac subtype", ID{4, "00:00:5e:00:53:01"}, true},
		{"text without subtype", ID{0, "00:00:5E:00:53:01"}, true},
		{"six characters without subtype", ID{0, "Gi0/16"}, false},
		{"text under another subtype", ID{7, "00:00:5e:00:53:01"}, false},
		{"name under mac subtype", ID{4, "sw-a"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ok := tt.id.MAC(4)
			assert.Equal(t, tt.ok, ok)
		})
	}
}

func TestSameID(t *testing.T) {
	tests := []struct {
		name string
		a, b ID
		want bool
	}{
		{"mac text forms", ID{4, "00:00:5e:00:53:01"}, ID{4, "00-00-5E-00-53-01"}, true},
		{"mac raw and text", ID{4, rawMAC}, ID{4, "0000.5e00.5301"}, true},
		{"mac subtype 0 against 4", ID{0, "00:00:5e:00:53:01"}, ID{4, rawMAC}, true},
		{"same local", ID{7, "513"}, ID{7, "513"}, true},
		{"different subtypes", ID{5, "513"}, ID{7, "513"}, false},
		{"one side without subtype", ID{0, "513"}, ID{7, "513"}, true},
		{"different values", ID{7, "a"}, ID{7, "b"}, false},
		{"empty values", ID{5, ""}, ID{5, ""}, false},
		{"zero raw MACs", ID{4, zeroMAC}, ID{4, zeroMAC}, false},
		{"zero text and raw", ID{0, "00:00:00:00:00:00"}, ID{4, zeroMAC}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, SameID(tt.a, tt.b, 4))
			assert.Equal(t, tt.want, SameID(tt.b, tt.a, 4))
		})
	}
}

func TestIDNone(t *testing.T) {
	assert.True(t, ID{4, ""}.None(4))
	assert.True(t, ID{4, zeroMAC}.None(4))
	assert.True(t, ID{0, "00:00:00:00:00:00"}.None(4))
	assert.True(t, ID{4, "0000.0000.0000"}.None(4))
	assert.True(t, ID{3, zeroMAC}.None(3))
	assert.False(t, ID{7, "00:00:00:00:00:00"}.None(4))
	assert.False(t, ID{4, rawMAC}.None(4))
	assert.False(t, ID{5, "Ethernet1"}.None(3))
}

func TestIDText(t *testing.T) {
	assert.Equal(t, "Ethernet1", ID{5, "Ethernet1"}.Text(3))
	assert.Equal(t, "00005e005301", ID{4, rawMAC}.Text(4))
	assert.Equal(t, "00005e005301", ID{4, "00:00:5E:00:53:01"}.Text(4))
	assert.Equal(t, "00005e005301", ID{0, "00-00-5e-00-53-01"}.Text(4))
	assert.Equal(t, "00:00:5e:00:53:01", ID{7, "00:00:5e:00:53:01"}.Text(4))
	assert.Equal(t, "657468ff", ID{5, "eth\xff"}.Text(3))
	assert.Equal(t, "610a62", ID{5, "a\nb"}.Text(3))
}

func TestCanCable(t *testing.T) {
	for _, s := range []string{"virtual", "lag", "bridge", "ieee802.11n", "ieee802.11ax", "ieee802.15.4", "other-wireless"} {
		assert.False(t, CanCable(s), s)
	}
	for _, s := range []string{"1000base-t", "other", ""} {
		assert.True(t, CanCable(s), s)
	}
}
