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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// overlapTPM is a TPM whose RandomBytes holds the command transport until
// release is closed, and records how many commands were in flight at once.
type overlapTPM struct {
	xkmssdk.TrustedPlatformModule

	inflight    atomic.Int32
	maxInflight atomic.Int32
	entered     chan struct{}
	release     chan struct{}
}

func newOverlapTPM() *overlapTPM {
	return &overlapTPM{
		entered: make(chan struct{}, 8),
		release: make(chan struct{}),
	}
}

func (t *overlapTPM) RandomBytes(n int) ([]byte, error) {
	cur := t.inflight.Add(1)
	for {
		prev := t.maxInflight.Load()
		if cur <= prev || t.maxInflight.CompareAndSwap(prev, cur) {
			break
		}
	}
	t.entered <- struct{}{}
	<-t.release
	t.inflight.Add(-1)
	return make([]byte, n), nil
}

// TestTPMCommandLock_TransportsNeverOverlap drives TPM commands at one
// device from two gRPC services, the MCP provider and the QUIC handler at
// once: only one command may be on the TPM transport at a time.
func TestTPMCommandLock_TransportsNeverOverlap(t *testing.T) {
	tpm := newOverlapTPM()

	grpcA := newTPMGRPCServiceWith(tpm)
	grpcB := newTPMGRPCServiceWith(tpm)
	mcp := newMCPProviderWithTPM(tpm)
	quicHandler := quic.NewTPM2Handler(logging.NewLogger(0, nil))
	quicHandler.SetTPM2Service(tpm)

	ctx := context.Background()
	errs := make(chan error, 4)
	var wg sync.WaitGroup
	run := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- fn()
		}()
	}

	run(func() error {
		_, err := grpcA.GetRandom(ctx, &platformv1.GetRandomRequest{NumBytes: 8})
		return err
	})
	select {
	case <-tpm.entered:
	case <-time.After(5 * time.Second):
		close(tpm.release)
		t.Fatal("first gRPC command never reached the TPM")
	}

	run(func() error {
		_, err := grpcB.GetRandom(ctx, &platformv1.GetRandomRequest{NumBytes: 8})
		return err
	})
	run(func() error {
		_, err := mcp.TPMRandom(ctx, 8)
		return err
	})
	quicStatus := make(chan byte, 1)
	run(func() error {
		resp := quicHandler.HandleMessage(ctx, &quicwire.Request{
			Payload: []byte{quicwire.SubOpTPM2Random},
		})
		quicStatus <- resp.Status
		return nil
	})

	overlapped := false
	select {
	case <-tpm.entered:
		overlapped = true
	case <-time.After(200 * time.Millisecond):
	}
	close(tpm.release)
	wg.Wait()
	close(errs)

	require.False(t, overlapped, "a second TPM command entered while the first held the transport")
	for err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, quicwire.StatusOK, <-quicStatus)
	require.Equal(t, int32(1), tpm.maxInflight.Load(), "TPM commands overlapped")
}
