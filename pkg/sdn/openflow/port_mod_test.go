package openflow

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPortModMarshalRoundTrip(t *testing.T) {
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x07}
	data, err := NewPortMod(9, 7, mac, true).MarshalBinary()
	require.NoError(t, err)
	require.Len(t, data, 40, "OpenFlow 1.3 ofp_port_mod is 40 bytes")

	var got PortMod
	require.NoError(t, got.UnmarshalBinary(data))
	assert.Equal(t, uint8(OFPTPortMod), got.Header.Type)
	assert.Equal(t, uint32(7), got.PortNo)
	assert.Equal(t, mac, got.HWAddr)
	assert.Equal(t, OFPPCPortDown, got.Config)
	assert.Equal(t, OFPPCPortDown, got.Mask, "only the port-down bit changes")
}

func TestPortModRejectsShortHWAddr(t *testing.T) {
	_, err := NewPortMod(1, 7, net.HardwareAddr{1, 2}, true).MarshalBinary()
	assert.ErrorIs(t, err, ErrInvalidMessage)
}

func TestClient_SetPortDownSendsConfirmedPortMod(t *testing.T) {
	server, client := connectMock(t)
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x07}

	require.NoError(t, client.SetPortDown(context.Background(), 7, mac, true))
	require.NoError(t, client.SetPortDown(context.Background(), 7, mac, false))

	server.mu.Lock()
	mods := append([][]byte(nil), server.portMods...)
	server.mu.Unlock()
	require.Len(t, mods, 2)
	assert.Equal(t, uint32(7), ByteOrder.Uint32(mods[0][0:4]))
	assert.Equal(t, []byte(mac), mods[0][8:14])
	assert.Equal(t, OFPPCPortDown, ByteOrder.Uint32(mods[0][16:20]), "down sets OFPPC_PORT_DOWN")
	assert.Zero(t, ByteOrder.Uint32(mods[1][16:20]), "up clears it")
	assert.Equal(t, OFPPCPortDown, ByteOrder.Uint32(mods[1][20:24]))
	assert.Equal(t, 2, server.getReceivedBarriers(), "each port mod is confirmed by a barrier")
}

func TestClient_SetPortDownReportsSwitchRefusal(t *testing.T) {
	server, client := connectMock(t)
	server.mu.Lock()
	server.portModErrCode = 1 // OFPPMFC_BAD_PORT
	server.mu.Unlock()

	err := client.SetPortDown(context.Background(), 99, net.HardwareAddr{2, 0, 0, 0, 0, 9}, true)

	var ofErr *OFError
	require.True(t, errors.As(err, &ofErr), "got %v", err)
	assert.Equal(t, uint16(OFPETPortModFailed), ofErr.Type)
}
