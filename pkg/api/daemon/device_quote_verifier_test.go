// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package daemon

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	deviceentities "github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
)

func TestDeviceQuoteVerifier_FirstQuoteCapturesTOFUBaselineAndVerifies(t *testing.T) {
	f := newQuoteFixture(t)
	v := f.verifier(t)

	result, err := v.Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)

	assert.True(t, result.Verified)
	assert.True(t, result.AKCertificateVerified)
	assert.True(t, result.SignatureValid)
	assert.True(t, result.NonceValid)
	assert.True(t, result.PCRsValid)
	assert.True(t, result.PCRBaselineCaptured, "the first verified quote sets the profile baseline")
	assert.Equal(t, string(deviceentities.BaselineSourceTOFU), result.PCRBaselineSource)
	assert.Equal(t, f.now, result.PCRBaselineRecordedAt)
	assert.Equal(t, "verified", result.Status)

	stored := f.profiles.profiles[f.profile.ID].PCRBaseline
	require.NotNil(t, stored, "baseline must be persisted on the profile")
	assert.Equal(t, deviceentities.BaselineSourceTOFU, stored.Source)
	assert.Equal(t, f.device.ID, stored.RecordedFromDeviceID)
	assert.Equal(t, goldenPCRs(), stored.Values)

	dv := f.sink.last(t)
	assert.True(t, dv.Passed)
	assert.True(t, dv.BaselineCaptured)
	assert.Equal(t, f.profile.ID, dv.ProfileID)
	assert.Equal(t, f.device.Hostname, dv.HostID)
	assert.Equal(t, "tenant-a", dv.TenantID, "the verdict names the device's tenant, which decides who may stream it")
}

func TestDeviceQuoteVerifier_SecondQuoteMatchesTheCapturedBaseline(t *testing.T) {
	f := newQuoteFixture(t)
	v := f.verifier(t)

	_, err := v.Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)

	result, err := v.Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-2"), goldenPCRs()))
	require.NoError(t, err)

	assert.True(t, result.Verified)
	assert.False(t, result.PCRBaselineCaptured, "only the first quote captures")
	assert.Equal(t, string(deviceentities.BaselineSourceTOFU), result.PCRBaselineSource)
	assert.False(t, f.sink.last(t).BaselineCaptured)
}

func TestDeviceQuoteVerifier_BaselineMismatchIsACryptographicFailure(t *testing.T) {
	f := newQuoteFixture(t)
	f.profile.PCRBaseline = &deviceentities.PCRBaseline{
		Values:     goldenPCRs(),
		Source:     deviceentities.BaselineSourceSigned,
		RecordedAt: f.now,
	}
	v := f.verifier(t)

	drifted := goldenPCRs()
	drifted[7] = fillPCR(0xEE)
	result, err := v.Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), drifted))
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.True(t, result.SignatureValid, "the quote itself was genuine")
	assert.False(t, result.PCRsValid, "the values differ from the signed baseline")
	assert.Equal(t, string(deviceentities.BaselineSourceSigned), result.PCRBaselineSource)
	assert.Contains(t, result.Message, "PCR [7] diverges from the baseline")

	dv := f.sink.last(t)
	assert.False(t, dv.Passed)
	assert.True(t, dv.Cryptographic, "a PCR mismatch on a genuine quote is evidence of tampering: quarantine")
	assert.Equal(t, deviceentities.BaselineSourceSigned, deviceentities.BaselineSource(dv.BaselineSource))
	assert.Equal(t, deviceentities.BaselineSourceSigned, f.profiles.profiles[f.profile.ID].PCRBaseline.Source,
		"a mismatch never overwrites the baseline")
}

func TestDeviceQuoteVerifier_DifferentPCRSelectionIsDeniedNotQuarantined(t *testing.T) {
	f := newQuoteFixture(t)
	f.profile.PCRBaseline = &deviceentities.PCRBaseline{
		Values:     goldenPCRs(),
		Source:     deviceentities.BaselineSourceSigned,
		RecordedAt: f.now,
	}
	v := f.verifier(t)

	// A genuine quote over a wider selection: every value the baseline knows
	// is unchanged, the quote simply covers a register the baseline does not.
	wider := goldenPCRs()
	wider[10] = fillPCR(0xA0)
	result, err := v.Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), wider))
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.True(t, result.SignatureValid, "the quote itself was genuine")
	assert.False(t, result.PCRsValid)
	assert.False(t, result.CryptographicFailure)
	assert.Contains(t, result.Message, "does not equal the baseline set")

	dv := f.sink.last(t)
	assert.False(t, dv.Passed, "a selection the baseline does not cover is denied")
	assert.False(t, dv.Cryptographic, "nothing the TPM signed was wrong: denied, never quarantined")
	assert.Equal(t, goldenPCRs(), f.profiles.profiles[f.profile.ID].PCRBaseline.Values,
		"a selection mismatch never rewrites the baseline")
}

func TestDeviceQuoteVerifier_UnusableStoredBaselineIsAnAbsence(t *testing.T) {
	f := newQuoteFixture(t)
	f.profile.PCRBaseline = &deviceentities.PCRBaseline{
		Values: map[int][]byte{0: fillPCR(0x11), 7: {}},
		Source: deviceentities.BaselineSourceSigned,
	}

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.False(t, result.CryptographicFailure)
	assert.Contains(t, result.Message, "baseline is unusable")
	assert.False(t, f.sink.last(t).Cryptographic, "a baseline the verifier cannot use is a check that could not run")
}

// testChannelBinding stands in for the 32-byte TLS exporter value.
var testChannelBinding = bytes.Repeat([]byte{0xB1}, xkms.PeerChannelBindingLength)

func TestDeviceQuoteVerifier_RequiredBindingAcceptsABoundQuote(t *testing.T) {
	f := newQuoteFixture(t)
	v := f.verifier(t)
	v.requireChannelBinding = true
	nonce := []byte("nonce-bound")

	evidence := f.boundEvidence(t, nonce, xkms.PeerQualifyingData(nonce, testChannelBinding), testChannelBinding)
	result, err := v.Verify(context.Background(), itoa(f.device.ID), evidence)
	require.NoError(t, err)

	assert.True(t, result.Verified, result.Message)
	assert.True(t, result.NonceValid)
	assert.True(t, f.sink.last(t).Passed)
}

// A quote over the bare nonce was produced for some session other than the
// one the collector derived the binding from: the TPM signed it, so the
// refusal is cryptographic and drives quarantine.
func TestDeviceQuoteVerifier_RequiredBindingRefusesAnUnboundQuoteAsCryptographic(t *testing.T) {
	f := newQuoteFixture(t)
	v := f.verifier(t)
	v.requireChannelBinding = true
	nonce := []byte("nonce-bare")

	result, err := v.Verify(context.Background(), itoa(f.device.ID), f.boundEvidence(t, nonce, nonce, testChannelBinding))
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.False(t, result.NonceValid)
	assert.True(t, result.SignatureValid)
	assert.True(t, result.CryptographicFailure)
	assert.Contains(t, result.Message, "not bound to this TLS channel")
	assert.True(t, f.sink.last(t).Cryptographic)
	assert.Nil(t, f.profile.PCRBaseline, "an unbound quote must not seed the TOFU baseline")
}

func TestDeviceQuoteVerifier_RequiredBindingRefusesEvidenceWithoutOne(t *testing.T) {
	f := newQuoteFixture(t)
	v := f.verifier(t)
	v.requireChannelBinding = true

	result, err := v.Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	assert.Nil(t, result)
	var invalid ErrInvalidAttestationEvidence
	require.ErrorAs(t, err, &invalid)
	assert.Contains(t, invalid.Reason, "channel binding is required")
	assert.Empty(t, f.sink.verdicts, "evidence refused before verification records no verdict")
}

// The transports verify evidence a caller submits; a binding in it names no
// session the verifier saw, so it is ignored rather than honoured.
func TestDeviceQuoteVerifier_SubmittedBindingIsIgnoredWhenNotRequired(t *testing.T) {
	f := newQuoteFixture(t)
	nonce := []byte("nonce-api")

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), f.boundEvidence(t, nonce, nonce, testChannelBinding))
	require.NoError(t, err)
	assert.True(t, result.Verified, result.Message)
}

func TestDeviceQuoteVerifier_DoneContextReachesNoVerdict(t *testing.T) {
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Unix(0, 0))
	t.Cleanup(cancelExpired)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	for _, tc := range []struct {
		name  string
		ctx   context.Context
		cause error
	}{
		{"cancelled", cancelled, context.Canceled},
		{"deadline exceeded", expired, context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newQuoteFixture(t)
			_, err := f.verifier(t).Verify(tc.ctx, itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
			require.Error(t, err)
			assert.IsType(t, ErrAttestationFailed{}, err)
			assert.ErrorIs(t, err, tc.cause, "the context error must stay matchable through the wrap")
			assert.Empty(t, f.sink.verdicts, "an abandoned verification reaches no verdict")
			assert.Nil(t, f.profiles.profiles[f.profile.ID].PCRBaseline)
		})
	}
}

// A deadline that passes while the quote is being verified (owner ruling
// 369 d: the boot window ends inside verification) leaves no TOFU baseline
// and no verdict behind.
func TestDeviceQuoteVerifier_DeadlinePassingDuringVerificationRecordsNothing(t *testing.T) {
	f := newQuoteFixture(t)
	v := f.verifier(t)
	deadline := time.Now().Add(time.Minute)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	calls := 0
	v.now = func() time.Time {
		calls++
		if calls == 1 {
			return f.now
		}
		return deadline.Add(time.Second)
	}

	_, err := v.Verify(ctx, itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.Error(t, err)
	assert.IsType(t, ErrAttestationFailed{}, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Empty(t, f.sink.verdicts, "an expired verification reaches no verdict")
	assert.Nil(t, f.profiles.profiles[f.profile.ID].PCRBaseline, "an expired verification captures no baseline")
}

// A deadline that passes while the TOFU baseline is being committed still
// refuses the delivery, but the baseline the store now holds keeps its
// capture audit: the verdict is recorded (Codex round 4 P1).
func TestDeviceQuoteVerifier_DeadlinePassingDuringBaselineCaptureStillRecordsAudit(t *testing.T) {
	f := newQuoteFixture(t)
	v := f.verifier(t)
	deadline := time.Now().Add(time.Minute)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	calls := 0
	v.now = func() time.Time {
		calls++
		// 1: the attestation time; 2: the check before the capture. Every
		// later reading falls after the baseline was committed.
		if calls <= 2 {
			return f.now
		}
		return deadline.Add(time.Second)
	}

	_, err := v.Verify(ctx, itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.Error(t, err)
	assert.IsType(t, ErrAttestationFailed{}, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	require.NotNil(t, f.profiles.profiles[f.profile.ID].PCRBaseline, "the capture committed before the deadline passed")
	require.Len(t, f.sink.verdicts, 1, "a committed TOFU baseline is always audited")
	assert.True(t, f.sink.verdicts[0].BaselineCaptured)
}

// A TOFU capture that committed before the deadline but finished after it
// keeps its capture audit, yet the verdict it records is a failure: a
// passing verdict would reach the attestation observers for a delivery that
// Verify refuses.
func TestDeviceQuoteVerifier_LateBaselineCaptureRecordsFailedVerdict(t *testing.T) {
	f := newQuoteFixture(t)
	v := f.verifier(t)
	deadline := time.Now().Add(time.Minute)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	calls := 0
	v.now = func() time.Time {
		calls++
		if calls <= 2 {
			return f.now
		}
		return deadline.Add(time.Second)
	}

	_, err := v.Verify(ctx, itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.Error(t, err)
	assert.IsType(t, ErrAttestationFailed{}, err)
	require.Len(t, f.sink.verdicts, 1)
	dv := f.sink.verdicts[0]
	assert.True(t, dv.BaselineCaptured, "the committed baseline keeps its capture audit")
	assert.False(t, dv.Passed, "a verification that missed its deadline never publishes a pass")
	assert.False(t, dv.Cryptographic, "a missed deadline is not evidence of tampering")
	assert.Equal(t, "verification did not finish before its deadline", dv.Reason)
	require.NoError(t, dv.Validate())
}

// TestDeviceQuoteVerifier_OnTimeTOFUPassKeepsTheDeadline: a passing TOFU
// verdict is recorded on the caller's context, so a write that outlives the
// delivery window cannot dispatch a pass the delivery refuses (Codex round 6
// P1).
func TestDeviceQuoteVerifier_OnTimeTOFUPassKeepsTheDeadline(t *testing.T) {
	f := newQuoteFixture(t)
	v := f.verifier(t)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(time.Hour))
	defer cancel()

	result, err := v.Verify(ctx, itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)
	require.True(t, result.PCRBaselineCaptured)

	f.sink.mu.Lock()
	defer f.sink.mu.Unlock()
	require.Len(t, f.sink.ctxs, 1)
	assert.True(t, f.sink.verdicts[0].Passed)
	_, ok := f.sink.ctxs[0].Deadline()
	assert.True(t, ok, "a passing TOFU verdict must be recorded under the delivery deadline")
}

// A profile store that cannot answer decides nothing: the verification
// fails closed with the cause attached, and is never read as "no profile".
func TestDeviceQuoteVerifier_ProfileLookupFailureFailsClosed(t *testing.T) {
	f := newQuoteFixture(t)
	storeErr := errors.New("profile store unreachable")
	f.profiles.findForDeviceErr = storeErr

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.Error(t, err)
	assert.Nil(t, result)

	var lookup ErrDeviceProfileLookupFailed
	require.ErrorAs(t, err, &lookup)
	assert.Equal(t, itoa(f.device.ID), lookup.DeviceID)
	assert.ErrorIs(t, err, storeErr)
	assert.Empty(t, f.sink.verdicts, "a lookup failure reaches no verdict")
	assert.Nil(t, f.profiles.profiles[f.profile.ID].PCRBaseline, "nothing is captured without a profile answer")
}

func TestDeviceQuoteVerifier_SignedBaselineMatchReportsItsSource(t *testing.T) {
	f := newQuoteFixture(t)
	recorded := f.now.Add(-48 * 3600e9)
	f.profile.PCRBaseline = &deviceentities.PCRBaseline{
		Values:     goldenPCRs(),
		Source:     deviceentities.BaselineSourceSigned,
		RecordedAt: recorded,
	}
	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)

	assert.True(t, result.Verified)
	assert.False(t, result.PCRBaselineCaptured)
	assert.Equal(t, string(deviceentities.BaselineSourceSigned), result.PCRBaselineSource)
	assert.Equal(t, recorded, result.PCRBaselineRecordedAt, "operators need to see how old the expected state is")
}

func TestDeviceQuoteVerifier_NoAttestationCertificateIsAnAbsenceNotAFailure(t *testing.T) {
	f := newQuoteFixture(t)
	f.device.AttestCert = ""
	f.device.AttestPub = "-----BEGIN PUBLIC KEY-----\nignored\n-----END PUBLIC KEY-----\n"

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.False(t, result.AKCertificateVerified)
	assert.False(t, result.SignatureValid, "a bare public key is not a trust anchor: Restricted cannot be checked")
	assert.Contains(t, result.Message, "8.2")
	assert.Nil(t, f.profiles.profiles[f.profile.ID].PCRBaseline, "nothing is captured from an unverified quote")

	dv := f.sink.last(t)
	assert.False(t, dv.Passed)
	assert.False(t, dv.Cryptographic, "absence of evidence is denied service but never quarantined")
}

func TestDeviceQuoteVerifier_CertificateWithoutRestrictedIsRejected(t *testing.T) {
	f := newQuoteFixture(t)
	f.device.AttestCert = f.ca.issueAK(t, &f.key.PublicKey, false)

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.False(t, result.AKCertificateVerified)
	assert.Contains(t, strings.ToLower(result.Message), "restricted")
	assert.True(t, f.sink.last(t).Cryptographic, "a certificate that lacks the MUST attribute is a failed check, not a missing one")
}

func TestDeviceQuoteVerifier_CertificateFromAnotherCAIsRejected(t *testing.T) {
	f := newQuoteFixture(t)
	other := newAttestTestCA(t)
	f.device.AttestCert = other.issueAK(t, &f.key.PublicKey, true)

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.False(t, result.AKCertificateVerified)
	assert.Contains(t, result.Message, "does not chain to a trusted anchor")
	assert.True(t, f.sink.last(t).Cryptographic)
}

func TestDeviceQuoteVerifier_ChainsThroughTheIntermediate(t *testing.T) {
	f := newQuoteFixture(t)
	f.trust.intermediate = nil

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)

	assert.False(t, result.AKCertificateVerified,
		"the AK is issued by the intermediate; without it the chain to the root is incomplete")
}

func TestDeviceQuoteVerifier_MissingTrustAnchorIsAnAbsence(t *testing.T) {
	cases := map[string]func(f *quoteFixture){
		"nil anchor":      func(f *quoteFixture) { f.trust = nil },
		"root unreadable": func(f *quoteFixture) { f.trust.rootErr = errors.New("hsm offline") },
		"root nil":        func(f *quoteFixture) { f.trust.root = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newQuoteFixture(t)
			mutate(f)
			var v *DeviceQuoteVerifier
			if f.trust == nil {
				v = NewDeviceQuoteVerifier(f.devices, f.profiles, nil, f.sink, nil)
			} else {
				v = f.verifier(t)
			}
			result, err := v.Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
			require.NoError(t, err)
			assert.False(t, result.Verified)
			assert.Contains(t, result.Message, "trust anchor")
			assert.False(t, f.sink.last(t).Cryptographic)
		})
	}
}

func TestDeviceQuoteVerifier_BadSignatureIsCryptographicAndCapturesNothing(t *testing.T) {
	f := newQuoteFixture(t)
	otherKey, _ := newAttestTestKey(t)

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID),
		signedEvidence(t, otherKey, []byte("nonce-1"), goldenPCRs(), goldenPCRs()))
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.True(t, result.AKCertificateVerified)
	assert.False(t, result.SignatureValid)
	assert.False(t, result.PCRsValid)
	assert.Nil(t, f.profiles.profiles[f.profile.ID].PCRBaseline, "a forged quote must never seed the baseline")
	assert.True(t, f.sink.last(t).Cryptographic)
}

func TestDeviceQuoteVerifier_NonceMismatchIsCryptographic(t *testing.T) {
	f := newQuoteFixture(t)
	quote := buildAttestTestQuote(t, []byte("nonce-issued"), goldenPCRs())
	evidence := mustJSON(t, DeviceQuoteEvidence{
		Quote:     quote,
		Signature: signAttestQuote(t, f.key, quote),
		Nonce:     []byte("nonce-replayed"),
		PCRs:      goldenPCRs(),
	})

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), evidence)
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.True(t, result.SignatureValid)
	assert.False(t, result.NonceValid)
	assert.True(t, f.sink.last(t).Cryptographic)
	assert.Nil(t, f.profiles.profiles[f.profile.ID].PCRBaseline)
}

func TestDeviceQuoteVerifier_ReportedPCRsMustHashToTheSignedDigest(t *testing.T) {
	f := newQuoteFixture(t)
	claimed := goldenPCRs()
	claimed[0] = fillPCR(0xAA)

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID),
		signedEvidence(t, f.key, []byte("nonce-1"), goldenPCRs(), claimed))
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.True(t, result.SignatureValid)
	assert.True(t, result.NonceValid)
	assert.False(t, result.PCRsValid)
	assert.Contains(t, result.Message, "signed PCR digest")
	assert.Nil(t, f.profiles.profiles[f.profile.ID].PCRBaseline, "values the TPM did not sign never become the baseline")
	assert.True(t, f.sink.last(t).Cryptographic)
}

func TestDeviceQuoteVerifier_NoMatchingProfileIsAnAbsence(t *testing.T) {
	f := newQuoteFixture(t)
	f.profile.MatchRules = &deviceentities.ProfileMatchRules{Model: "some-other-model"}

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.True(t, result.SignatureValid)
	assert.False(t, result.PCRsValid)
	assert.Contains(t, result.Message, "profile")
	assert.False(t, f.sink.last(t).Cryptographic)
	assert.Zero(t, f.sink.last(t).ProfileID)
}

func TestDeviceQuoteVerifier_BaselineCaptureFailureFailsClosed(t *testing.T) {
	f := newQuoteFixture(t)
	f.profiles.updateErr = errors.New("datastore read-only")

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)

	assert.False(t, result.Verified)
	assert.False(t, result.PCRsValid)
	assert.False(t, result.PCRBaselineCaptured)
	assert.Contains(t, result.Message, "could not be recorded")
	assert.False(t, f.sink.last(t).Cryptographic)
}

func TestDeviceQuoteVerifier_CapturedBaselineDoesNotAliasTheRequest(t *testing.T) {
	f := newQuoteFixture(t)
	v := f.verifier(t)
	pcrs := goldenPCRs()

	_, err := v.Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), pcrs))
	require.NoError(t, err)

	stored := f.profiles.profiles[f.profile.ID].PCRBaseline.Values
	copied := copyPCRValues(stored)
	copied[0][0] ^= 0xFF
	assert.NotEqual(t, copied[0], stored[0], "copyPCRValues must deep-copy every digest")
}

func TestDeviceQuoteVerifier_RejectsUnusableRequests(t *testing.T) {
	f := newQuoteFixture(t)
	v := f.verifier(t)
	good := f.evidence(t, []byte("nonce-1"), goldenPCRs())

	strip := func(field string) []byte {
		var e DeviceQuoteEvidence
		require.NoError(t, jsonUnmarshal(good, &e))
		switch field {
		case "quote":
			e.Quote = nil
		case "signature":
			e.Signature = nil
		case "nonce":
			e.Nonce = nil
		case "pcrs":
			e.PCRs = nil
		}
		return mustJSON(t, e)
	}

	cases := []struct {
		name     string
		deviceID string
		evidence []byte
		want     error
	}{
		{"empty device id", "", good, ErrAttestationFailed{}},
		{"empty evidence", itoa(f.device.ID), nil, ErrAttestationFailed{}},
		{"malformed device id", "not-a-number", good, &MessageError{}},
		{"not json", itoa(f.device.ID), []byte("not json"), ErrInvalidAttestationEvidence{}},
		{"no quote", itoa(f.device.ID), strip("quote"), ErrInvalidAttestationEvidence{}},
		{"no signature", itoa(f.device.ID), strip("signature"), ErrInvalidAttestationEvidence{}},
		{"no nonce", itoa(f.device.ID), strip("nonce"), ErrInvalidAttestationEvidence{}},
		{"no pcrs", itoa(f.device.ID), strip("pcrs"), ErrInvalidAttestationEvidence{}},
		{"unknown device", "424242", good, ErrDeviceNotFound{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), tc.deviceID, tc.evidence)
			require.Error(t, err)
			assert.IsType(t, tc.want, err)
		})
	}
	assert.Empty(t, f.sink.verdicts, "an unusable request reaches no verdict")
}

func TestDeviceQuoteVerifier_MissingDependenciesFailClosed(t *testing.T) {
	f := newQuoteFixture(t)
	good := f.evidence(t, []byte("nonce-1"), goldenPCRs())

	var nilVerifier *DeviceQuoteVerifier
	_, err := nilVerifier.Verify(context.Background(), itoa(f.device.ID), good)
	assert.IsType(t, ErrServiceNotAvailable{}, err)

	_, err = NewDeviceQuoteVerifier(nil, f.profiles, f.trust, f.sink, nil).Verify(context.Background(), itoa(f.device.ID), good)
	assert.IsType(t, ErrServiceNotAvailable{}, err)

	_, err = NewDeviceQuoteVerifier(f.devices, nil, f.trust, f.sink, nil).Verify(context.Background(), itoa(f.device.ID), good)
	assert.IsType(t, ErrServiceNotAvailable{}, err)
}

func TestDeviceQuoteVerifier_SinkFailureDoesNotHideTheVerdict(t *testing.T) {
	f := newQuoteFixture(t)
	f.sink.err = errors.New("event store full")

	result, err := f.verifier(t).Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)
	assert.True(t, result.Verified)
	assert.Len(t, f.sink.verdicts, 1, "the sink was still handed the verdict")
}

func TestDeviceQuoteVerifier_NilSinkOnlyLogs(t *testing.T) {
	f := newQuoteFixture(t)
	v := NewDeviceQuoteVerifier(f.devices, f.profiles, f.trust, nil, nil)
	v.now = func() time.Time { return f.now }

	result, err := v.Verify(context.Background(), itoa(f.device.ID), f.evidence(t, []byte("nonce-1"), goldenPCRs()))
	require.NoError(t, err)
	assert.True(t, result.Verified)
}

func TestParseDeviceID(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    uint64
		wantErr bool
	}{
		{name: "valid ID", input: "123", want: 123},
		{name: "zero", input: "0", want: 0},
		{name: "max uint64 value", input: "18446744073709551615", want: 18446744073709551615},
		// Sscanf parses the leading digits and ignores trailing characters.
		{name: "mixed alphanumeric parses leading digits", input: "123abc", want: 123},
		{name: "float stops at the decimal point", input: "1.5", want: 1},
		{name: "leading whitespace is skipped", input: " 123", want: 123},
		{name: "invalid string", input: "abc", wantErr: true},
		{name: "empty string", input: "", wantErr: true},
		{name: "negative number", input: "-1", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseDeviceID(tt.input)
			if tt.wantErr {
				var msgErr *MessageError
				if !errors.As(err, &msgErr) {
					t.Errorf("parseDeviceID(%q) error = %v, want a MessageError", tt.input, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseDeviceID(%q): %v", tt.input, err)
			}
			if got != tt.want {
				t.Errorf("parseDeviceID(%q) = %d, want %d", tt.input, got, tt.want)
			}
		})
	}
}
