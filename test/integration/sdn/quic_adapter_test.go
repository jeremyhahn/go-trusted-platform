//go:build integration

package sdn

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestQUICPortAddRequest checks that the QUIC PortAdd request carries the
// same port configuration the gRPC adapter sends: without the internal
// type ovs-vswitchd creates a system port with no device and assigns it no
// OpenFlow port (#2680, TestSDNMultiProtocol/QUIC/Port/SetPortState).
func TestQUICPortAddRequest(t *testing.T) {
	opts := DefaultPortOptions("br-test", "p1")
	opts.Tag = 10
	opts.Trunks = []int32{20, 30}
	opts.MAC = "02:00:00:00:00:01"
	opts.Options = map[string]string{"k": "v"}

	req := quicPortAddRequest(opts)
	require.NotNil(t, req.GetConfig())
	cfg := req.GetConfig()

	assert.Equal(t, "br-test", req.GetBridgeId())
	assert.Equal(t, "p1", cfg.GetName())
	assert.Equal(t, platformv1.PortType_PORT_TYPE_INTERNAL, cfg.GetType())
	assert.Equal(t, uint32(1500), cfg.GetMtu())
	assert.Equal(t, uint32(10), cfg.GetVlan())
	assert.Equal(t, []uint32{20, 30}, cfg.GetTrunkVlans())
	assert.Equal(t, "02:00:00:00:00:01", cfg.GetMacAddress())
	assert.Equal(t, map[string]string{"k": "v"}, cfg.GetOptions())

	// The gRPC adapter builds the same configuration.
	assert.Equal(t, portConfigFromOptions(opts).String(), cfg.String())
}
