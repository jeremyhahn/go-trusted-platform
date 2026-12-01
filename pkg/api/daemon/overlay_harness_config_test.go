// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package daemon

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/config"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestRealServerHarness_OverlayBlockStartsALoopbackController reads the
// `sdn:` block of the Playwright real-server config and starts the overlay
// the way the daemon does: a loopback VTEP with no OVS, no plan and no
// IPsec, whose OverlayService answers the VTEP detail route with the local
// node and the tunnel stats route with its own "tunnel not found".
func TestRealServerHarness_OverlayBlockStartsALoopbackController(t *testing.T) {
	raw, err := os.ReadFile("../../../web/e2e/real-server/platformd.test.yaml")
	require.NoError(t, err)
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(string(raw))))
	require.True(t, v.IsSet("sdn"), "the real-server harness configures an sdn block")
	var cfg sdn.Config
	require.NoError(t, v.UnmarshalKey("sdn", &cfg, config.DecodeHook()))
	require.False(t, cfg.Enabled, "sdn stays disabled: no plan, OVS or zones")
	require.NotNil(t, cfg.Overlay)
	require.True(t, cfg.Overlay.Enabled)
	require.Nil(t, cfg.Overlay.IPsec)

	ctx := context.Background()
	logger := logging.NewLoggerWithFormat(slog.LevelError, logging.FormatJSON, io.Discard)
	a := &app.App{Hostname: "harness", SDNConfig: &cfg}
	sec, ctrl, err := startOverlay(ctx, cfg.Overlay, newOverlayStarters(&Config{App: a}, logger), logger)
	require.NoError(t, err)
	require.Nil(t, sec)
	require.NotNil(t, ctrl, "the overlay controller starts")
	t.Cleanup(func() { _ = ctrl.Stop(context.Background()) })

	svc := NewOverlayService(WithOverlayController(ctrl))
	require.True(t, svc.Configured())

	list, err := svc.ListVTEPs(ctx, &platformv1.ListVTEPsRequest{})
	require.NoError(t, err)
	require.Len(t, list.GetVteps(), 1)
	local := list.GetVteps()[0]
	require.Equal(t, "harness", local.GetNodeId())

	got, err := svc.GetVTEP(ctx, &platformv1.GetVTEPRequest{NodeId: local.GetNodeId()})
	require.NoError(t, err)
	require.Equal(t, local.GetNodeId(), got.GetVtep().GetNodeId())

	_, err = svc.GetTunnelStats(ctx, &platformv1.GetTunnelStatsRequest{RemoteVtep: local.GetIp(), Vni: 1})
	require.Equal(t, codes.NotFound, status.Code(err), "no tunnel exists: %v", err)
}
