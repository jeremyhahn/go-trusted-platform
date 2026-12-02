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

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Owner ruling 369 d: at most one boot delivery per TLS connection.
func TestBootConn_SecondDeliverIsRefused(t *testing.T) {
	conn := NewBootConn(time.Now())
	if err := conn.Claim(); err != nil {
		t.Fatalf("first claim: %v", err)
	}
	if err := conn.Claim(); !errors.Is(err, ErrBootDeliverRepeated) {
		t.Fatalf("second claim = %v, want ErrBootDeliverRepeated", err)
	}

	ctx := WithBootConn(context.Background(), NewBootConn(time.Now()))
	if _, err := ClaimDeliver(ctx); err != nil {
		t.Fatalf("first ClaimDeliver: %v", err)
	}
	if _, err := ClaimDeliver(ctx); !errors.Is(err, ErrBootDeliverRepeated) {
		t.Fatalf("second ClaimDeliver = %v, want ErrBootDeliverRepeated", err)
	}
}

// Owner ruling 369 d: a time limit from handshake completion to quote
// verification.
func TestBootConn_DeliverAfterTheWindowIsRefused(t *testing.T) {
	handshakeAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	conn := NewBootConn(handshakeAt)

	if err := conn.Within(handshakeAt.Add(30*time.Second), time.Minute); err != nil {
		t.Fatalf("inside the window: %v", err)
	}
	if err := conn.Within(handshakeAt.Add(61*time.Second), time.Minute); !errors.Is(err, ErrBootDeliverStale) {
		t.Fatalf("past the window = %v, want ErrBootDeliverStale", err)
	}
	// A window of zero or less is the default.
	if err := conn.Within(handshakeAt.Add(DefaultBootDeliverWindow-time.Second), 0); err != nil {
		t.Fatalf("inside the default window: %v", err)
	}
	if err := conn.Within(handshakeAt.Add(DefaultBootDeliverWindow+time.Second), -1); !errors.Is(err, ErrBootDeliverStale) {
		t.Fatalf("past the default window = %v, want ErrBootDeliverStale", err)
	}
}

// A request on a connection that recorded nothing is refused (fail closed).
func TestBootConn_UntrackedContextIsRefused(t *testing.T) {
	if _, ok := BootConnFromContext(context.Background()); ok {
		t.Fatal("BootConnFromContext on a plain context reported a record")
	}
	if _, err := ClaimDeliver(context.Background()); !errors.Is(err, ErrBootConnUntracked) {
		t.Fatalf("ClaimDeliver on a plain context = %v, want ErrBootConnUntracked", err)
	}

	ctx := TrackBootConn(context.Background(), nil)
	if _, ok := BootConnFromContext(ctx); !ok {
		t.Fatal("TrackBootConn recorded nothing")
	}
}
