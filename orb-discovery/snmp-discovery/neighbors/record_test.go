package neighbors

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRecordZeroValue(t *testing.T) {
	var r Record
	assert.False(t, r.LLDPRead)
	assert.Nil(t, r.ChassisID)
	assert.Empty(t, r.Neighbors)
	assert.Empty(t, r.Unplaced)
}

func TestCanCable(t *testing.T) {
	for _, s := range []string{"virtual", "lag", "bridge", "ieee802.11n", "ieee802.11ax", "ieee802.15.4", "other-wireless"} {
		assert.False(t, CanCable(s), s)
	}
	for _, s := range []string{"1000base-t", "other", ""} {
		assert.True(t, CanCable(s), s)
	}
}
