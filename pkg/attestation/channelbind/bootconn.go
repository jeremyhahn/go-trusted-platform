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

package channelbind

// This half of the package is the server's per-connection record for boot
// delivery (owner ruling 369 d): on the boot path the TLS 1.3 exporter of the
// carrying connection is the verifier-supplied fresh nonce, which holds only
// while the connection carries at most one delivery and the quote is verified
// within a time limit of the handshake. Every transport that serves boot
// delivery attaches a BootConn to its connection context; a delivery claims
// it before its first check, and a request with no record is refused.

import (
	"context"
	"net"
	"sync/atomic"
	"time"
)

// DefaultBootDeliverWindow is the time allowed from the TLS handshake to
// quote verification for one boot delivery when none is configured.
const DefaultBootDeliverWindow = 60 * time.Second

// BootConn is the record of one TLS connection that may carry a boot
// delivery.
type BootConn struct {
	handshakeAt time.Time
	claimed     atomic.Bool
}

type bootConnKey struct{}

// NewBootConn records a connection whose handshake completed at handshakeAt.
func NewBootConn(handshakeAt time.Time) *BootConn {
	return &BootConn{handshakeAt: handshakeAt}
}

// WithBootConn returns ctx carrying the connection record.
func WithBootConn(ctx context.Context, conn *BootConn) context.Context {
	return context.WithValue(ctx, bootConnKey{}, conn)
}

// BootConnFromContext returns the connection record ctx carries.
func BootConnFromContext(ctx context.Context) (*BootConn, bool) {
	conn, ok := ctx.Value(bootConnKey{}).(*BootConn)
	return conn, ok && conn != nil
}

// TrackBootConn is an http.Server ConnContext that records each accepted
// connection. net/http calls it at accept, before the TLS handshake ends, so
// the window it starts is never shorter than the one from the handshake.
func TrackBootConn(ctx context.Context, _ net.Conn) context.Context {
	return WithBootConn(ctx, NewBootConn(time.Now()))
}

// Claim marks the connection's one boot delivery as taken. A second claim is
// refused with ErrBootDeliverRepeated.
func (c *BootConn) Claim() error {
	if !c.claimed.CompareAndSwap(false, true) {
		return ErrBootDeliverRepeated
	}
	return nil
}

// Within refuses with ErrBootDeliverStale when more than window has passed
// from the handshake to now. A window of zero or less is the default.
func (c *BootConn) Within(now time.Time, window time.Duration) error {
	if window <= 0 {
		window = DefaultBootDeliverWindow
	}
	if now.Sub(c.handshakeAt) > window {
		return ErrBootDeliverStale
	}
	return nil
}

// Deadline is when the delivery window of window (DefaultBootDeliverWindow
// when window <= 0) closes: the handshake time plus the window. A delivery
// runs its quote verification under it, so verification cannot finish past
// the window and still leave a baseline or a verdict behind.
func (c *BootConn) Deadline(window time.Duration) time.Time {
	if window <= 0 {
		window = DefaultBootDeliverWindow
	}
	return c.handshakeAt.Add(window)
}

// ClaimDeliver claims the boot delivery of the connection ctx carries. A
// context with no record is refused with ErrBootConnUntracked.
func ClaimDeliver(ctx context.Context) (*BootConn, error) {
	conn, ok := BootConnFromContext(ctx)
	if !ok {
		return nil, ErrBootConnUntracked
	}
	if err := conn.Claim(); err != nil {
		return nil, err
	}
	return conn, nil
}
