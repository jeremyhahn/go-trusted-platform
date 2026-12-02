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

package tpmlock

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type device struct{ name string }

func TestFor(t *testing.T) {
	a, b := &device{"a"}, &device{"b"}
	tests := []struct {
		name string
		x, y any
		same bool
	}{
		{"same key gives the same Lock", a, a, true},
		{"different keys give different Locks", a, b, false},
		{"equal-content distinct pointers differ", &device{"c"}, &device{"c"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lx, ly := For(tt.x), For(tt.y)
			require.NotNil(t, lx)
			if tt.same {
				require.Same(t, lx, ly)
			} else {
				require.NotSame(t, lx, ly)
			}
		})
	}
}

func TestAcquire(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T, l *Lock)
	}{
		{"serializes holders", func(t *testing.T, l *Lock) {
			var inflight, maxInflight atomic.Int32
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					release, err := l.Acquire(context.Background())
					if err != nil {
						t.Error(err)
						return
					}
					n := inflight.Add(1)
					for {
						m := maxInflight.Load()
						if n <= m || maxInflight.CompareAndSwap(m, n) {
							break
						}
					}
					time.Sleep(2 * time.Millisecond)
					inflight.Add(-1)
					release()
				}()
			}
			wg.Wait()
			require.Equal(t, int32(1), maxInflight.Load())
		}},
		{"already-canceled ctx", func(t *testing.T, l *Lock) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			release, err := l.Acquire(ctx)
			require.ErrorIs(t, err, context.Canceled)
			require.Nil(t, release)
			// The slot stays free.
			release, err = l.Acquire(context.Background())
			require.NoError(t, err)
			release()
		}},
		{"deadline while queued", func(t *testing.T, l *Lock) {
			hold, err := l.Acquire(context.Background())
			require.NoError(t, err)
			defer hold()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			release, err := l.Acquire(ctx)
			require.True(t, errors.Is(err, context.DeadlineExceeded))
			require.Nil(t, release)
		}},
		{"release frees the slot", func(t *testing.T, l *Lock) {
			release, err := l.Acquire(context.Background())
			require.NoError(t, err)
			release()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			release, err = l.Acquire(ctx)
			require.NoError(t, err)
			release()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.run(t, For(&device{tt.name}))
		})
	}
}
