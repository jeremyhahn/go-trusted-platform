// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"strconv"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/store"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/verdict"
)

// Compile-time checks: the service is the platform's verdict sink, and hands
// every verdict it records to the verdict observers.
var (
	_ verdict.Sink             = (*Service)(nil)
	_ verdict.ObserverRegistry = (*Service)(nil)
)

// RecordDeviceVerdict writes the verdict to the attestation event log and
// hands it to the registered observers, which is how a failed device quote
// reaches the SDN quarantine manager and the overlay gateways.
//
// Every logged verdict reaches the verdict observers. Only a
// cryptographic failure is reported to AttestationObservers as a failure. An
// absence of evidence (no attestation certificate, no profile, no trust
// anchor) is logged and denied service by the verifier, but it is not
// evidence of compromise and never quarantines a device. A captured
// trust-on-first-use baseline is logged as its own security event so the
// moment a profile's expected PCR state was set is auditable.
func (s *Service) RecordDeviceVerdict(ctx context.Context, v verdict.DeviceVerdict) error {
	if err := v.Validate(); err != nil {
		return err
	}

	meta := map[string]string{
		"device_id":     strconv.FormatUint(v.DeviceID, 10),
		"cryptographic": strconv.FormatBool(!v.Passed && v.Cryptographic),
	}
	if v.Serial != "" {
		meta["serial"] = v.Serial
	}
	if v.ProfileID != 0 {
		meta["profile_id"] = strconv.FormatUint(v.ProfileID, 10)
	}
	if v.BaselineSource != "" {
		meta["baseline_source"] = v.BaselineSource
	}

	// The capture audit of a committed baseline is written on a context the
	// caller's deadline cannot cancel: the baseline is permanent whether or
	// not the verdict below is still wanted.
	if v.BaselineCaptured {
		if err := s.putEvent(context.WithoutCancel(ctx), &store.Event{
			Kind:     store.EventKindPCRBaselineCaptured,
			HostID:   v.HostID,
			CN:       v.HostID,
			Outcome:  "captured",
			Metadata: meta,
		}); err != nil {
			return err
		}
	}

	ev := &store.Event{
		Kind:     store.EventKindDeviceQuoteVerified,
		HostID:   v.HostID,
		CN:       v.HostID,
		Outcome:  "pass",
		Metadata: meta,
	}
	if !v.Passed {
		ev.Kind = store.EventKindDeviceQuoteRejected
		ev.Outcome = "fail"
		ev.Reason = v.Reason
	}
	if err := s.putEvent(ctx, ev); err != nil {
		return err
	}
	// The verdict event above is written on the caller's context, so a pass
	// is written and dispatched only while the caller's deadline holds.
	// The write may have outlived the caller's deadline (a store without
	// PutEventContext, or a slow rename). Only a passing verdict is withheld
	// then: a pass whose caller has given up reaches no observer, so a
	// refused boot delivery is never acted on. A failure that is already
	// recorded is dispatched on a context the ended request cannot cancel,
	// so a rejected device is still quarantined.
	if v.Passed {
		if err := ctx.Err(); err != nil {
			return err
		}
	} else {
		ctx = context.WithoutCancel(ctx)
	}
	s.dispatchRecordedVerdict(ctx, verdict.RecordedDeviceVerdict{
		Verdict:    v,
		EventID:    ev.ID,
		RecordedAt: ev.Timestamp,
	})

	switch {
	case v.Passed:
		s.dispatchVerdict(ctx, v.DeviceID, v.HostID, true, "")
	case v.Cryptographic:
		s.dispatchVerdict(ctx, v.DeviceID, v.HostID, false, v.Reason)
	}
	return nil
}

// eventPutterContext is a store that refuses a write once the caller's
// context is done (store.FileStore).
type eventPutterContext interface {
	PutEventContext(ctx context.Context, e *store.Event) error
}

// putEvent writes e only while ctx is live: through PutEventContext when the
// store has it, else after a ctx check.
func (s *Service) putEvent(ctx context.Context, e *store.Event) error {
	if p, ok := s.store.(eventPutterContext); ok {
		return p.PutEventContext(ctx, e)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.store.PutEvent(e)
}

// dispatchRecordedVerdict hands a logged verdict to every verdict observer.
func (s *Service) dispatchRecordedVerdict(ctx context.Context, recorded verdict.RecordedDeviceVerdict) {
	s.mu.RLock()
	obs := s.verdictObs
	s.mu.RUnlock()

	for _, o := range obs {
		o.OnDeviceVerdict(ctx, recorded)
	}
}

// dispatchVerdict fans one attestation outcome out to every registered
// observer. deviceID may be zero when the caller only knows the host.
func (s *Service) dispatchVerdict(ctx context.Context, deviceID uint64, hostID string, passed bool, detail string) {
	s.mu.RLock()
	obs := s.observers
	s.mu.RUnlock()

	for _, o := range obs {
		if passed {
			o.OnAttestationPassed(ctx, deviceID, hostID)
		} else {
			o.OnAttestationFailed(ctx, deviceID, hostID, detail)
		}
	}
}
