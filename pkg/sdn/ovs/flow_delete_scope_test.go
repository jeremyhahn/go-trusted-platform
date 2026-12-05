package ovs

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/openflow"
)

// TestDeleteFlowMod_TableAndCookie proves a delete match honours table= and
// cookie=: they scope the FlowMod instead of being refused as unknown match
// fields or, worse, dropped so the delete reaches every table (#2590 Codex
// item 1).
func TestDeleteFlowMod_TableAndCookie(t *testing.T) {
	fm, err := deleteFlowMod("table=0,cookie=0xF1BE000900000000/0xFFFF000000000000,in_port=7")
	require.NoError(t, err)
	assert.Equal(t, uint8(0), fm.TableID)
	assert.Equal(t, uint64(0xF1BE000900000000), fm.Cookie)
	assert.Equal(t, uint64(0xFFFF000000000000), fm.CookieMask)
	assert.Equal(t, uint8(openflow.OFPFCDelete), fm.Command)

	fm, err = deleteFlowMod("cookie=0x5,in_port=7")
	require.NoError(t, err)
	assert.Equal(t, uint8(openflow.OFPTTAll), fm.TableID, "no table= deletes in every table")
	assert.Equal(t, uint64(0x5), fm.Cookie)
	assert.Equal(t, ^uint64(0), fm.CookieMask, "a bare cookie matches exactly")

	fm, err = deleteFlowMod("in_port=7")
	require.NoError(t, err)
	assert.Equal(t, uint8(openflow.OFPTTAll), fm.TableID)
	assert.Equal(t, uint64(0), fm.CookieMask)

	_, err = deleteFlowMod("table=300,in_port=7")
	assert.Error(t, err)
	_, err = deleteFlowMod("cookie=zz,in_port=7")
	assert.Error(t, err)
}
