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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/stats"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/channelbind"
)

// bootStatsClock is a settable clock for bootConnStats.
type bootStatsClock struct{ t time.Time }

func (c *bootStatsClock) now() time.Time { return c.t }

// acceptOne dials l and returns the server side of the accepted connection.
func acceptOne(t *testing.T, l net.Listener) net.Conn {
	t.Helper()
	client, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	server, err := l.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	return server
}

func tagBootConn(t *testing.T, b *bootConnStats, local, remote net.Addr) *channelbind.BootConn {
	t.Helper()
	ctx := b.TagConn(context.Background(), &stats.ConnTagInfo{LocalAddr: local, RemoteAddr: remote})
	conn, ok := channelbind.BootConnFromContext(ctx)
	require.True(t, ok, "TagConn must attach a boot connection record")
	return conn
}

// acceptKeyOf is the stamp key of conn.
func acceptKeyOf(t *testing.T, conn net.Conn) string {
	t.Helper()
	key, ok := bootAcceptKey(conn.LocalAddr(), conn.RemoteAddr())
	require.True(t, ok)
	return key
}

// The window starts at TCP accept, not when grpc-go tags the connection
// after the HTTP/2 preface: a client that holds its preface back past the
// window is refused (Codex round 4 P1).
func TestBootConnStats_WindowStartsAtTCPAccept(t *testing.T) {
	const window = 200 * time.Millisecond
	clock := &bootStatsClock{t: time.Unix(1_700_000_000, 0)}
	b := newBootConnStats()
	b.now = clock.now

	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	l := b.wrap(raw)
	t.Cleanup(func() { _ = l.Close() })
	acceptedAt := clock.t
	server := acceptOne(t, l)

	// The client completes TLS and delays its preface beyond the window.
	clock.t = acceptedAt.Add(2 * window)
	conn := tagBootConn(t, b, server.LocalAddr(), server.RemoteAddr())

	assert.Equal(t, acceptedAt.Add(window), conn.Deadline(window), "the window is measured from the accept stamp")
	assert.ErrorIs(t, conn.Within(clock.t, window), channelbind.ErrBootDeliverStale,
		"a preface held past the window must not open a fresh one")
}

// A stamp is taken once: a later connection from the same address that the
// wrapped listener did not stamp, or a listener that was never wrapped,
// starts its window when it is tagged.
func TestBootConnStats_UnstampedConnectionStartsAtTag(t *testing.T) {
	clock := &bootStatsClock{t: time.Unix(1_700_000_000, 0)}
	b := newBootConnStats()
	b.now = clock.now

	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	l := b.wrap(raw)
	t.Cleanup(func() { _ = l.Close() })
	server := acceptOne(t, l)
	stamped := clock.t
	clock.t = clock.t.Add(time.Second)
	assert.Equal(t, stamped.Add(time.Minute), tagBootConn(t, b, server.LocalAddr(), server.RemoteAddr()).Deadline(time.Minute))

	clock.t = clock.t.Add(time.Second)
	assert.Equal(t, clock.t.Add(time.Minute), tagBootConn(t, b, server.LocalAddr(), server.RemoteAddr()).Deadline(time.Minute),
		"the stamp was consumed by the first tag")
	assert.Equal(t, clock.t.Add(time.Minute), tagBootConn(t, b, nil, nil).Deadline(time.Minute), "no address: tag time")
	conn, ok := channelbind.BootConnFromContext(b.TagConn(context.Background(), nil))
	require.True(t, ok, "nil info is tolerated")
	assert.Equal(t, clock.t.Add(time.Minute), conn.Deadline(time.Minute))
}

// Stamps whose connection never reached TagConn are pruned on a later
// Accept, so the map stays bounded.
func TestBootConnStats_PrunesStaleStamps(t *testing.T) {
	clock := &bootStatsClock{t: time.Unix(1_700_000_000, 0)}
	b := newBootConnStats()
	b.now = clock.now

	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	l := b.wrap(raw)
	t.Cleanup(func() { _ = l.Close() })
	abandoned := acceptOne(t, l)
	_, ok := b.accepted.Load(acceptKeyOf(t, abandoned))
	require.True(t, ok)

	clock.t = clock.t.Add(bootAcceptStampTTL + time.Second)
	fresh := acceptOne(t, l)

	_, ok = b.accepted.Load(acceptKeyOf(t, abandoned))
	assert.False(t, ok, "a stamp older than bootAcceptStampTTL is pruned")
	_, ok = b.accepted.Load(acceptKeyOf(t, fresh))
	assert.True(t, ok, "the new connection keeps its stamp")
}

// addrConn is a net.Conn that reports fixed local and remote addresses; only
// LocalAddr and RemoteAddr are called on it.
type addrConn struct {
	net.Conn
	local, remote net.Addr
}

func (c addrConn) LocalAddr() net.Addr  { return c.local }
func (c addrConn) RemoteAddr() net.Addr { return c.remote }

// Two connections from the same client endpoint to two local addresses of a
// wildcard listener keep their own stamps: a later accept on the other local
// address must not give the first connection a fresh window (Codex round 7
// P1).
func TestBootConnStats_SameRemoteOtherLocalKeepsFirstStamp(t *testing.T) {
	const window = time.Minute
	clock := &bootStatsClock{t: time.Unix(1_700_000_000, 0)}
	b := newBootConnStats()
	b.now = clock.now

	remote := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
	localA := &net.TCPAddr{IP: net.IPv6loopback, Port: 8443}
	localB := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443}

	t0 := clock.t
	b.stamp(addrConn{local: localA, remote: remote})
	clock.t = t0.Add(2 * window)
	b.stamp(addrConn{local: localB, remote: remote})

	connA, ok := channelbind.BootConnFromContext(b.TagConn(context.Background(),
		&stats.ConnTagInfo{LocalAddr: localA, RemoteAddr: remote}))
	require.True(t, ok)
	assert.Equal(t, t0.Add(window), connA.Deadline(window), "A keeps its own accept stamp")
	assert.ErrorIs(t, connA.Within(clock.t, window), channelbind.ErrBootDeliverStale,
		"A's expired window must not be refreshed by B's accept")

	connB, ok := channelbind.BootConnFromContext(b.TagConn(context.Background(),
		&stats.ConnTagInfo{LocalAddr: localB, RemoteAddr: remote}))
	require.True(t, ok)
	assert.Equal(t, clock.t.Add(window), connB.Deadline(window), "B keeps its own accept stamp")
}

func TestBootConnStats_WrapNil(t *testing.T) {
	var b *bootConnStats
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	assert.Same(t, raw, b.wrap(raw))
	assert.Nil(t, newBootConnStats().wrap(nil))
}
