package policy

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSplitTargetsByFamily(t *testing.T) {
	ipv4, ipv6 := splitTargetsByFamily([]string{"192.0.2.0/24", "2001:db8::/126", "example.com", "::ffff:192.0.2.1", "192.0.2.1-20"})
	assert.Equal(t, []string{"192.0.2.0/24", "example.com", "192.0.2.1-20"}, ipv4)
	assert.Equal(t, []string{"2001:db8::/126", "::ffff:192.0.2.1"}, ipv6)

	ipv4, ipv6 = splitTargetsByFamily([]string{"2001:db8::1"})
	assert.Empty(t, ipv4)
	assert.Equal(t, []string{"2001:db8::1"}, ipv6)
}

func TestIsIPv6LinkLocal(t *testing.T) {
	for _, addr := range []string{"fe80::1", "fe80::1%eth0", "febf::1"} {
		assert.True(t, isIPv6LinkLocal(addr), addr)
	}
	for _, addr := range []string{"fec0::1", "2001:db8::1", "169.254.1.1", "::ffff:169.254.1.1", "not an address"} {
		assert.False(t, isIPv6LinkLocal(addr), addr)
	}
}
