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
	"net"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/stats"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/channelbind"
)

// bootAcceptStampTTL bounds how long an accept stamp waits for its TagConn.
// grpc-go closes a connection whose handshake has not finished within its
// ConnectionTimeout (120 s by default), so a stamp older than this belongs
// to a connection that never reached TagConn. It is longer than that
// timeout and than twice DefaultBootDeliverWindow, so a live connection
// never loses its stamp to the pruning.
const bootAcceptStampTTL = 5 * time.Minute

// bootAcceptPruneEvery is the least time between two prunes of the stamps:
// the map is swept on Accept, at most this often, so a burst of accepts
// costs one sweep, not one per connection.
const bootAcceptPruneEvery = 10 * time.Second

// bootConnStats records each gRPC TLS connection for boot delivery (owner
// ruling 369 d). Every stream context on a connection derives from the
// context TagConn returns, so BootDelivery can claim the connection once.
//
// grpc-go calls TagConn only after the HTTP/2 transport is built (client
// preface and SETTINGS read), so a client that finished TLS, took the
// exporter and then held back its preface would get a fresh window if
// TagConn started it. The window therefore starts at TCP accept: the
// listener returned by wrap stamps each accepted connection, and TagConn
// starts the window from that stamp (Codex round 4 P1).
type bootConnStats struct {
	accepted  sync.Map // local and remote address -> time.Time of accept
	lastPrune atomic.Int64
	now       func() time.Time
}

var _ stats.Handler = (*bootConnStats)(nil)

func newBootConnStats() *bootConnStats {
	return &bootConnStats{now: time.Now}
}

// wrap returns l with every accepted connection stamped for TagConn. A nil
// handler leaves l as it is.
func (b *bootConnStats) wrap(l net.Listener) net.Listener {
	if b == nil || l == nil {
		return l
	}
	return &bootAcceptListener{Listener: l, stats: b}
}

// stamp records conn's accept time, pruning stamps older than
// bootAcceptStampTTL at most every bootAcceptPruneEvery.
func (b *bootConnStats) stamp(conn net.Conn) {
	now := b.now()
	if key, ok := bootAcceptKey(conn.LocalAddr(), conn.RemoteAddr()); ok {
		b.accepted.Store(key, now)
	}
	last := b.lastPrune.Load()
	if now.UnixNano()-last < int64(bootAcceptPruneEvery) || !b.lastPrune.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	b.accepted.Range(func(key, value any) bool {
		if at, ok := value.(time.Time); !ok || now.Sub(at) > bootAcceptStampTTL {
			b.accepted.Delete(key)
		}
		return true
	})
}

// bootAcceptKey is the stamp key of a connection: its local and remote
// address together, since a wildcard listener reachable through two local
// addresses can accept two connections from the same client endpoint
// (Codex round 7 P1). It reports false when either address is nil.
func bootAcceptKey(local, remote net.Addr) (string, bool) {
	if local == nil || remote == nil {
		return "", false
	}
	return local.String() + "|" + remote.String(), true
}

// acceptedAt takes the accept stamp of the connection between the local and
// remote address, falling back to now when there is none (a listener that
// was not wrapped, such as a Unix socket or a test listener, or a missing
// address).
func (b *bootConnStats) acceptedAt(local, remote net.Addr) time.Time {
	if key, ok := bootAcceptKey(local, remote); ok {
		if v, ok := b.accepted.LoadAndDelete(key); ok {
			if at, ok := v.(time.Time); ok {
				return at
			}
		}
	}
	return b.now()
}

func (b *bootConnStats) TagConn(ctx context.Context, info *stats.ConnTagInfo) context.Context {
	var local, remote net.Addr
	if info != nil {
		local, remote = info.LocalAddr, info.RemoteAddr
	}
	return channelbind.WithBootConn(ctx, channelbind.NewBootConn(b.acceptedAt(local, remote)))
}

func (*bootConnStats) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context {
	return ctx
}

func (*bootConnStats) HandleRPC(context.Context, stats.RPCStats) {}

func (*bootConnStats) HandleConn(context.Context, stats.ConnStats) {}

// bootAcceptListener stamps each accepted connection for bootConnStats.
type bootAcceptListener struct {
	net.Listener
	stats *bootConnStats
}

func (l *bootAcceptListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return conn, err
	}
	l.stats.stamp(conn)
	return conn, nil
}
