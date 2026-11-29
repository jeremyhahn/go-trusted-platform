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
	"time"

	"google.golang.org/grpc/stats"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/channelbind"
)

// bootConnStats records each gRPC TLS connection for boot delivery (owner
// ruling 369 d). grpc-go calls TagConn after the TLS handshake, and every
// stream context on that connection derives from the context it returns, so
// BootDelivery can claim the connection once.
type bootConnStats struct{}

var _ stats.Handler = bootConnStats{}

func (bootConnStats) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return channelbind.WithBootConn(ctx, channelbind.NewBootConn(time.Now()))
}

func (bootConnStats) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}

func (bootConnStats) HandleRPC(context.Context, stats.RPCStats) {}

func (bootConnStats) HandleConn(context.Context, stats.ConnStats) {}
