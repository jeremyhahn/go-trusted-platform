package v1

import (
	"context"
	"log/slog"
	"testing"

	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	deviceentities "github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

// countingProfiles counts the profile lookups a finalize makes.
type countingProfiles struct {
	ekProfiles
	n int
}

func (p *countingProfiles) FindConfigForDevice(ctx context.Context, serial, mac string) (*deviceentities.DeviceProfile, error) {
	p.n++
	return p.ekProfiles.FindConfigForDevice(ctx, serial, mac)
}

// TestPXEBindingHook_RefusesBeforeAnySideEffect proves the EK/profile
// binding check runs ahead of the hooks with side effects: an impostor EK
// for a PXE install in progress stops the finalize before a DNS, SDN or
// TLSA hook acts (#2590 Codex item 3).
func TestPXEBindingHook_RefusesBeforeAnySideEffect(t *testing.T) {
	victim := pxeIdentityEKCert(t, 1003)
	impostor := pxeIdentityEKCert(t, 1003)
	profiles := ekProfiles{"1003": {MACAddress: "52:54:00:12:34:57", EKCert: pxeIdentityEKCertPEM(victim)}}
	rec := &fakePXEIdentityRecorder{}

	sideEffects := 0
	hooks := trustedca.NewACMEOrderFinalizeHookRegistry()
	hooks.Register(NewPXEBindingHook(rec, profiles, slog.Default()))
	hooks.Register(func(*trustedca.ACMEOrderFinalizeHookContext) error {
		sideEffects++
		return nil
	})
	hooks.Register(NewPXEIdentityHookWithProfiles(rec, profiles, slog.Default()))

	err := hooks.Execute(pxeIdentityTCGContext(impostor))
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Zero(t, sideEffects, "no enrolment side effect runs for a refused binding")
	assert.Empty(t, rec.macs)
}

// TestPXEBindingHook_OneVerifiedMACForEveryHook proves the profile MAC is
// resolved once per finalize and handed to later hooks: the SDN hook and the
// PXE recorder see the same verified MAC (#2590 Codex item 4).
func TestPXEBindingHook_OneVerifiedMACForEveryHook(t *testing.T) {
	bound, ek := pxeIdentityBoundProfiles(t)
	profiles := &countingProfiles{ekProfiles: bound}
	rec := &fakePXEIdentityRecorder{}

	bound["1001"].ID = 41

	var seen string
	var seenOK bool
	var seenID uint64
	var seenIDOK bool
	hooks := trustedca.NewACMEOrderFinalizeHookRegistry()
	hooks.Register(NewPXEBindingHook(rec, profiles, slog.Default()))
	hooks.Register(func(ctx *trustedca.ACMEOrderFinalizeHookContext) error {
		seen, seenOK = VerifiedPXEMAC(ctx.Context)
		seenID, seenIDOK = VerifiedPXEProfileID(ctx.Context)
		return nil
	})
	hooks.Register(NewPXEIdentityHookWithProfiles(rec, profiles, slog.Default()))

	require.NoError(t, hooks.Execute(pxeIdentityTCGContext(ek)))
	require.True(t, seenOK, "the binding hook leaves its answer on the request")
	assert.Equal(t, pxeIdentityBoundMAC, seen)
	require.True(t, seenIDOK, "the binding hook leaves the verified profile ID on the request")
	assert.Equal(t, uint64(41), seenID, "the EK-bound profile's ID")
	assert.Equal(t, []string{pxeIdentityBoundMAC}, rec.macs)
	assert.Equal(t, 1, profiles.n, "the profile MAC is resolved once per finalize")
}
