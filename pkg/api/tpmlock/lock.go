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

// Package tpmlock serializes commands to one TPM device across every caller
// in the process. A TPM has one command transport, and interleaved commands
// from concurrent callers (gRPC, MCP, QUIC) corrupt it.
package tpmlock

import (
	"context"
	"sync"
)

// Lock is a one-slot semaphore guarding one TPM device's command
// transport. Unlike a sync.Mutex, a waiter can stop waiting when its
// context ends.
type Lock struct {
	slot chan struct{}
}

// locks maps a TPM value to its Lock for the life of the process.
var locks sync.Map

// For returns the process-wide Lock of tpm. Every caller holding the same
// TPM value gets the same Lock. The key must be a comparable value that
// identifies the device, in practice the pointer the daemon hands to every
// transport; a non-comparable key panics.
func For(tpm any) *Lock {
	if l, ok := locks.Load(tpm); ok {
		return l.(*Lock)
	}
	l, _ := locks.LoadOrStore(tpm, &Lock{slot: make(chan struct{}, 1)})
	return l.(*Lock)
}

// Acquire waits for the device's command slot. It returns ctx.Err() when
// ctx is done before or while waiting, and never holds the slot for a
// caller whose ctx ended. The returned release frees the slot and must be
// called exactly once.
func (l *Lock) Acquire(ctx context.Context) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case l.slot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	release = func() { <-l.slot }
	if err := ctx.Err(); err != nil {
		release()
		return nil, err
	}
	return release, nil
}
