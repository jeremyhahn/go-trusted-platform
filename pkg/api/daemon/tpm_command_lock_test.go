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
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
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

// hold records the command as in flight, signals entered and holds the
// transport until release is closed.
func (t *overlapTPM) hold() {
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
}

func (t *overlapTPM) RandomBytes(n int) ([]byte, error) {
	t.hold()
	return make([]byte, n), nil
}

func (t *overlapTPM) FixedProperties() (*xkmssdk.PropertiesFixed, error) {
	t.hold()
	return &xkmssdk.PropertiesFixed{}, nil
}

func (t *overlapTPM) IAKAttributes() (*xkmssdk.KeyAttributes, error) {
	t.hold()
	return &xkmssdk.KeyAttributes{}, nil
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

// TestTPMCommandLock_IdentityCallersNeverOverlap drives the IDevID gRPC
// service, the legacy QUIC identity dispatcher and the MCP device attributes
// tool at the device while a TPM gRPC command holds it: none may reach the
// TPM until the first command ends.
func TestTPMCommandLock_IdentityCallersNeverOverlap(t *testing.T) {
	tpm := newOverlapTPM()
	logger := logging.NewLogger(0, nil)

	grpcTPM := newTPMGRPCServiceWith(tpm)
	idevid := NewIDevIDGRPCService(logger)
	idevid.SetTPM2Service(tpm)
	mcp := newMCPProviderWithTPM(tpm)
	quicHandler := newTestQUICServiceHandler(logger, WithQUICTPM2Service(tpm))

	ctx := context.Background()
	errs := make(chan error, 8)
	var wg sync.WaitGroup
	run := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- fn()
		}()
	}

	run(func() error {
		_, err := grpcTPM.GetRandom(ctx, &platformv1.GetRandomRequest{NumBytes: 8})
		return err
	})
	select {
	case <-tpm.entered:
	case <-time.After(5 * time.Second):
		close(tpm.release)
		t.Fatal("first gRPC command never reached the TPM")
	}

	run(func() error {
		_, err := idevid.GetDeviceAttributes(ctx, &platformv1.GetDeviceAttributesRequest{})
		return err
	})
	run(func() error {
		_, err := idevid.HasIAK(ctx, &platformv1.HasIAKRequest{})
		return err
	})
	run(func() error {
		_, err := mcp.DeviceAttributes(ctx)
		return err
	})
	quicStatus := make(chan byte, 2)
	for _, op := range []byte{quicwire.OpDeviceAttributes, quicwire.OpHasIAK} {
		run(func() error {
			resp := quicHandler.handleIDevIDOperation(ctx, &quicwire.Request{Opcode: op, Payload: []byte{}})
			quicStatus <- resp.Status
			return nil
		})
	}

	overlapped := false
	select {
	case <-tpm.entered:
		overlapped = true
	case <-time.After(200 * time.Millisecond):
	}
	close(tpm.release)
	wg.Wait()
	close(errs)
	close(quicStatus)

	require.False(t, overlapped, "an identity caller reached the TPM while another command held the transport")
	for err := range errs {
		require.NoError(t, err)
	}
	for st := range quicStatus {
		require.Equal(t, quicwire.StatusOK, st)
	}
	require.Equal(t, int32(1), tpm.maxInflight.Load(), "TPM commands overlapped")
}

// The legacy REST identity routes reach the same TPM as gRPC, so they must
// wait for the device lock while another transport holds it (#2563).
func TestTPMCommandLock_RESTIdentityNeverOverlaps(t *testing.T) {
	tpm := newOverlapTPM()
	logger := logging.NewLogger(0, nil)

	grpcTPM := newTPMGRPCServiceWith(tpm)
	config := DefaultConfig()
	config.RESTListenAddr = "127.0.0.1:0"
	service, err := NewService(config)
	require.NoError(t, err)
	server, err := NewRESTServer(config, service, slog.Default())
	require.NoError(t, err)
	server.SetTPM2Service(tpm)
	idevid := NewIDevIDGRPCService(logger)
	idevid.SetTPM2Service(tpm)
	server.SetIDevIDService(idevid)

	ctx := context.Background()
	errs := make(chan error, 4)
	codesOut := make(chan int, 4)
	var wg sync.WaitGroup
	run := func(fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- fn()
		}()
	}

	run(func() error {
		_, err := grpcTPM.GetRandom(ctx, &platformv1.GetRandomRequest{NumBytes: 8})
		return err
	})
	select {
	case <-tpm.entered:
	case <-time.After(5 * time.Second):
		close(tpm.release)
		t.Fatal("first gRPC command never reached the TPM")
	}

	for _, path := range []string{"/api/v1/tpm/device/attributes", "/api/v1/tpm/iak/exists"} {
		run(func() error {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rec := httptest.NewRecorder()
			server.router.ServeHTTP(rec, req)
			codesOut <- rec.Code
			return nil
		})
	}

	overlapped := false
	select {
	case <-tpm.entered:
		overlapped = true
	case <-time.After(200 * time.Millisecond):
	}
	close(tpm.release)
	wg.Wait()
	close(errs)
	close(codesOut)

	require.False(t, overlapped, "a REST identity route reached the TPM while another command held the transport")
	for err := range errs {
		require.NoError(t, err)
	}
	for code := range codesOut {
		require.Equal(t, http.StatusOK, code)
	}
	require.Equal(t, int32(1), tpm.maxInflight.Load(), "TPM commands overlapped")
}

// errLDevIDTestNoIDevID is the error the overlap TPM returns for the IDevID
// certificate, so CreateLDevID stops at its first TPM command.
type errLDevIDTestNoIDevID struct{}

func (errLDevIDTestNoIDevID) Error() string { return "test TPM holds no IDevID certificate" }

// IDevIDCertificate is the first TPM command CreateLDevID sends: it holds the
// transport like every other overlapTPM command.
func (t *overlapTPM) IDevIDCertificate() (*x509.Certificate, error) {
	t.hold()
	return nil, errLDevIDTestNoIDevID{}
}

// stubLDevIDCA is a configured CA for CreateLDevID; the test never reaches it.
type stubLDevIDCA struct {
	quicbaasca.CACertificateAuthority
}

// TestTPMCommandLock_LDevIDNeverOverlaps drives LDevID creation through the
// IDevID gRPC service, the MCP tool and the QUIC LDevID sub-opcode while a TPM
// gRPC command holds the device: none may reach the TPM until it ends.
func TestTPMCommandLock_LDevIDNeverOverlaps(t *testing.T) {
	tpm := newOverlapTPM()
	logger := logging.NewLogger(0, nil)

	grpcTPM := newTPMGRPCServiceWith(tpm)
	idevid := NewIDevIDGRPCService(logger)
	idevid.SetTPM2Service(tpm)
	idevid.SetCAService(stubLDevIDCA{})
	mcp := newMCPProviderWithTPM(tpm)
	mcp.SetIDevIDService(idevid)
	quicHandler := newTestQUICServiceHandler(logger, WithQUICTPM2Service(tpm))
	quicHandler.SetIDevIDService(idevid)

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
		_, err := grpcTPM.GetRandom(ctx, &platformv1.GetRandomRequest{NumBytes: 8})
		return err
	})
	select {
	case <-tpm.entered:
	case <-time.After(5 * time.Second):
		close(tpm.release)
		t.Fatal("first gRPC command never reached the TPM")
	}

	ldevidErrs := make(chan error, 2)
	run(func() error {
		_, err := idevid.CreateLDevID(ctx, &platformv1.CreateLDevIDRequest{})
		ldevidErrs <- err
		return nil
	})
	run(func() error {
		_, err := mcp.CreateLDevID(ctx, nil)
		ldevidErrs <- err
		return nil
	})
	quicStatus := make(chan byte, 1)
	run(func() error {
		resp := quicHandler.handleLDevIDCreate(ctx, []byte{})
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
	close(ldevidErrs)
	close(quicStatus)

	require.False(t, overlapped, "an LDevID caller reached the TPM while another command held the transport")
	for err := range errs {
		require.NoError(t, err)
	}
	for err := range ldevidErrs {
		require.Equal(t, codes.FailedPrecondition, status.Code(err), "LDevID creation stops at the missing IDevID: %v", err)
	}
	require.NotEqual(t, quicwire.StatusOK, <-quicStatus)
	require.Equal(t, int32(1), tpm.maxInflight.Load(), "TPM commands overlapped")
}

// newRESTLockServer builds the REST server and a gRPC TPM service over the
// same TPM, as TestTPMCommandLock_RESTIdentityNeverOverlaps does.
func newRESTLockServer(t *testing.T, tpm *overlapTPM) (*RESTServer, *TPMGRPCService) {
	t.Helper()
	logger := logging.NewLogger(0, nil)
	grpcTPM := newTPMGRPCServiceWith(tpm)
	config := DefaultConfig()
	config.RESTListenAddr = "127.0.0.1:0"
	service, err := NewService(config)
	require.NoError(t, err)
	server, err := NewRESTServer(config, service, slog.Default())
	require.NoError(t, err)
	server.SetTPM2Service(tpm)
	idevid := NewIDevIDGRPCService(logger)
	idevid.SetTPM2Service(tpm)
	server.SetIDevIDService(idevid)
	return server, grpcTPM
}

// A REST client that stalls mid-body must not hold the device's TPM lock:
// another transport's TPM command completes while the body is in flight.
func TestTPMCommandLock_RESTBodyStallDoesNotBlockTPM(t *testing.T) {
	tpm := newOverlapTPM()
	close(tpm.release)
	server, grpcTPM := newRESTLockServer(t, tpm)

	pr, pw := io.Pipe()
	defer pw.CloseWithError(io.ErrUnexpectedEOF)
	codeOut := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/tpm/idevid/generate", pr)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		codeOut <- rec.Code
	}()

	_, err := pw.Write([]byte(`{"algorithm":`))
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = grpcTPM.GetRandom(ctx, &platformv1.GetRandomRequest{NumBytes: 8})
	require.NoError(t, err, "a stalled REST body held the TPM lock")

	pw.CloseWithError(io.ErrUnexpectedEOF)
	select {
	case code := <-codeOut:
		require.Equal(t, http.StatusBadRequest, code)
	case <-time.After(5 * time.Second):
		t.Fatal("REST request never answered after the body closed")
	}
}

// stallWriter is an http.ResponseWriter whose first Write signals writing
// and then waits on unblock, standing in for a client that reads slowly.
type stallWriter struct {
	header  http.Header
	code    int
	writing chan struct{}
	unblock chan struct{}
	once    sync.Once
}

func (w *stallWriter) Header() http.Header { return w.header }

func (w *stallWriter) WriteHeader(code int) { w.code = code }

func (w *stallWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.writing) })
	<-w.unblock
	return len(p), nil
}

// A REST client that stalls reading the response must not hold the device's
// TPM lock: another transport's TPM command completes while the answer is
// being written.
func TestTPMCommandLock_RESTResponseStallDoesNotBlockTPM(t *testing.T) {
	tpm := newOverlapTPM()
	close(tpm.release)
	server, grpcTPM := newRESTLockServer(t, tpm)

	w := &stallWriter{
		header:  http.Header{},
		writing: make(chan struct{}),
		unblock: make(chan struct{}),
	}
	var unblockOnce sync.Once
	unblock := func() { unblockOnce.Do(func() { close(w.unblock) }) }
	defer unblock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/tpm/iak/exists", nil)
		server.router.ServeHTTP(w, req)
	}()

	select {
	case <-w.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("REST handler never wrote its response")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := grpcTPM.GetRandom(ctx, &platformv1.GetRandomRequest{NumBytes: 8})
	require.NoError(t, err, "a stalled REST response held the TPM lock")

	unblock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("REST handler never returned after the writer unblocked")
	}
}
