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
