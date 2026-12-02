// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/store"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/verdict"
)

// verdictTestObserver records the observer calls a verdict produced.
type verdictTestObserver struct {
	passed []uint64
	failed []uint64
	detail []string
}

func (o *verdictTestObserver) OnAttestationFailed(_ context.Context, deviceID uint64, _ string, detail string) {
	o.failed = append(o.failed, deviceID)
	o.detail = append(o.detail, detail)
}

func (o *verdictTestObserver) OnAttestationPassed(_ context.Context, deviceID uint64, _ string) {
	o.passed = append(o.passed, deviceID)
}

func newVerdictService(t *testing.T) (*Service, *verdictTestObserver) {
	t.Helper()
	st, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	svc := NewService(st)
	obs := &verdictTestObserver{}
	svc.RegisterObserver(obs)
	return svc, obs
}

func eventKinds(t *testing.T, svc *Service, hostID string) []store.EventKind {
	t.Helper()
	events, err := svc.Store().ListEvents(store.EventFilter{HostID: hostID})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	kinds := make([]store.EventKind, 0, len(events))
	for _, e := range events {
		kinds = append(kinds, e.Kind)
	}
	return kinds
}

func TestRecordDeviceVerdict_PassNotifiesObserversAndLogs(t *testing.T) {
	svc, obs := newVerdictService(t)

	err := svc.RecordDeviceVerdict(context.Background(), verdict.DeviceVerdict{
		DeviceID: 7, HostID: "node-7", Serial: "SN7", Passed: true,
		BaselineSource: "signed", ProfileID: 3,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(obs.passed) != 1 || obs.passed[0] != 7 {
		t.Fatalf("expected OnAttestationPassed(7), got passed=%v failed=%v", obs.passed, obs.failed)
	}
	kinds := eventKinds(t, svc, "node-7")
	if len(kinds) != 1 || kinds[0] != store.EventKindDeviceQuoteVerified {
		t.Fatalf("expected one device_quote_verified event, got %v", kinds)
	}
	events, _ := svc.Store().ListEvents(store.EventFilter{HostID: "node-7"})
	if events[0].Metadata["baseline_source"] != "signed" || events[0].Metadata["profile_id"] != "3" || events[0].Metadata["cryptographic"] != "false" {
		t.Fatalf("event metadata incomplete: %v", events[0].Metadata)
	}
}

// recordedVerdicts collects every verdict a DeviceVerdictObserver is handed.
type recordedVerdicts struct {
	got []verdict.RecordedDeviceVerdict
}

func (r *recordedVerdicts) OnDeviceVerdict(_ context.Context, recorded verdict.RecordedDeviceVerdict) {
	r.got = append(r.got, recorded)
}

func TestRecordDeviceVerdict_EveryVerdictReachesVerdictObservers(t *testing.T) {
	svc, obs := newVerdictService(t)
	verdicts := &recordedVerdicts{}
	svc.RegisterDeviceVerdictObserver(verdicts)

	recorded := []verdict.DeviceVerdict{
		{DeviceID: 7, HostID: "node-7", Serial: "SN7", Passed: true},
		{DeviceID: 7, HostID: "node-7", Serial: "SN7", Reason: "no attestation certificate enrolled"},
		{DeviceID: 7, HostID: "node-7", Serial: "SN7", Cryptographic: true, Reason: "signature invalid"},
	}
	for _, v := range recorded {
		if err := svc.RecordDeviceVerdict(context.Background(), v); err != nil {
			t.Fatalf("RecordDeviceVerdict: %v", err)
		}
	}

	if len(verdicts.got) != len(recorded) {
		t.Fatalf("every recorded verdict must reach the verdict observers, got %d of %d", len(verdicts.got), len(recorded))
	}
	events, err := svc.Store().ListEvents(store.EventFilter{HostID: "node-7"})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	eventTimes := make(map[string]time.Time, len(events))
	for _, e := range events {
		eventTimes[e.ID] = e.Timestamp
	}
	for i, got := range verdicts.got {
		if got.Verdict != recorded[i] {
			t.Fatalf("verdict %d: got %+v, want %+v", i, got.Verdict, recorded[i])
		}
		at, ok := eventTimes[got.EventID]
		if !ok || !got.RecordedAt.Equal(at) {
			t.Fatalf("verdict %d must carry its event's ID and time, got id=%q at=%s", i, got.EventID, got.RecordedAt)
		}
	}
	if len(obs.failed) != 1 || obs.detail[0] != "signature invalid" {
		t.Fatalf("only the cryptographic failure may reach the quarantine observers, got %v", obs.detail)
	}
}

// deadlineStore is a store.Store without PutEventContext whose PutEvent
// blocks past the caller's deadline: it cancels the caller's context while
// "holding the lock", then writes.
type deadlineStore struct {
	store.Store
	cancel context.CancelFunc
}

func (d *deadlineStore) PutEvent(e *store.Event) error {
	if d.cancel != nil {
		d.cancel()
	}
	return d.Store.PutEvent(e)
}

// TestRecordDeviceVerdict_DeadlinePassedBlocksPersistAndDispatch pins Codex
// round 3 P1: a verdict whose context is done before the write persists
// nothing, and one whose deadline passes during the write reaches no
// observer, so a refused boot delivery leaves no verdict acted on.
func TestRecordDeviceVerdict_DeadlinePassedBlocksPersistAndDispatch(t *testing.T) {
	v := verdict.DeviceVerdict{DeviceID: 7, HostID: "node-7", Serial: "SN7", Cryptographic: true, Reason: "signature invalid"}

	t.Run("expired before the write", func(t *testing.T) {
		svc, obs := newVerdictService(t)
		verdicts := &recordedVerdicts{}
		svc.RegisterDeviceVerdictObserver(verdicts)
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()

		err := svc.RecordDeviceVerdict(ctx, v)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want context.DeadlineExceeded", err)
		}
		if kinds := eventKinds(t, svc, "node-7"); len(kinds) != 0 {
			t.Fatalf("an expired verdict must persist nothing, got %v", kinds)
		}
		if len(verdicts.got) != 0 || len(obs.failed) != 0 || len(obs.passed) != 0 {
			t.Fatalf("an expired verdict must reach no observer, got verdicts=%d failed=%v passed=%v", len(verdicts.got), obs.failed, obs.passed)
		}
	})

	t.Run("expired during the write", func(t *testing.T) {
		st, err := store.NewFileStore(t.TempDir())
		if err != nil {
			t.Fatalf("store: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		svc := NewService(&deadlineStore{Store: st, cancel: cancel})
		obs := &verdictTestObserver{}
		svc.RegisterObserver(obs)
		verdicts := &recordedVerdicts{}
		svc.RegisterDeviceVerdictObserver(verdicts)

		pass := verdict.DeviceVerdict{DeviceID: 7, HostID: "node-7", Serial: "SN7", Passed: true}
		err = svc.RecordDeviceVerdict(ctx, pass)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
		if len(verdicts.got) != 0 || len(obs.failed) != 0 || len(obs.passed) != 0 {
			t.Fatalf("a pass whose deadline passed during the write must reach no observer, got verdicts=%d failed=%v passed=%v", len(verdicts.got), obs.failed, obs.passed)
		}
	})
}

// TestRecordDeviceVerdict_BaselineAuditOutlivesTheDeadline: the audit of a
// committed TOFU baseline is written even when the caller's deadline has
// passed, while the passing verdict itself is neither written nor
// dispatched (Codex round 6 P1).
func TestRecordDeviceVerdict_BaselineAuditOutlivesTheDeadline(t *testing.T) {
	svc, obs := newVerdictService(t)
	verdicts := &recordedVerdicts{}
	svc.RegisterDeviceVerdictObserver(verdicts)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	pass := verdict.DeviceVerdict{DeviceID: 7, HostID: "node-7", Serial: "SN7", Passed: true, BaselineCaptured: true, BaselineSource: "tofu"}
	err := svc.RecordDeviceVerdict(ctx, pass)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	kinds := eventKinds(t, svc, "node-7")
	if len(kinds) != 1 || kinds[0] != store.EventKindPCRBaselineCaptured {
		t.Fatalf("only the baseline capture audit must be stored, got %v", kinds)
	}
	if len(verdicts.got) != 0 || len(obs.failed) != 0 || len(obs.passed) != 0 {
		t.Fatalf("a pass past its deadline must reach no observer, got verdicts=%d failed=%v passed=%v", len(verdicts.got), obs.failed, obs.passed)
	}
}

// A failure whose event was written before the caller's context ended still
// reaches every observer: withholding it would leave a rejected device
// unquarantined.
func TestRecordDeviceVerdict_FailureRecordedAfterCancelStillDispatches(t *testing.T) {
	st, err := store.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := NewService(&deadlineStore{Store: st, cancel: cancel})
	obs := &verdictTestObserver{}
	svc.RegisterObserver(obs)
	verdicts := &recordedVerdicts{}
	svc.RegisterDeviceVerdictObserver(verdicts)

	v := verdict.DeviceVerdict{DeviceID: 7, HostID: "node-7", Serial: "SN7", Cryptographic: true, Reason: "signature invalid"}
	if err := svc.RecordDeviceVerdict(ctx, v); err != nil {
		t.Fatalf("a recorded failure must not report the cancelled context, got %v", err)
	}
	kinds := eventKinds(t, svc, "node-7")
	if len(kinds) != 1 || kinds[0] != store.EventKindDeviceQuoteRejected {
		t.Fatalf("got events %v, want one rejected event", kinds)
	}
	if len(verdicts.got) != 1 {
		t.Fatalf("the verdict observer must see the recorded failure, got %d", len(verdicts.got))
	}
	if len(obs.failed) != 1 || obs.failed[0] != 7 || len(obs.passed) != 0 {
		t.Fatalf("the attestation observer must see the failure, got failed=%v passed=%v", obs.failed, obs.passed)
	}
}

func TestRecordDeviceVerdict_UnloggedVerdictReachesNoVerdictObserver(t *testing.T) {
	svc, _ := newVerdictService(t)
	verdicts := &recordedVerdicts{}
	svc.RegisterDeviceVerdictObserver(verdicts)

	err := svc.RecordDeviceVerdict(context.Background(), verdict.DeviceVerdict{DeviceID: 7})
	if !errors.As(err, new(verdict.ErrInvalidVerdict)) {
		t.Fatalf("expected ErrInvalidVerdict, got %v", err)
	}
	if len(verdicts.got) != 0 {
		t.Fatalf("a verdict that was never logged must reach no observer: %+v", verdicts.got)
	}
}

func TestRecordDeviceVerdict_CryptographicFailureQuarantines(t *testing.T) {
	svc, obs := newVerdictService(t)

	err := svc.RecordDeviceVerdict(context.Background(), verdict.DeviceVerdict{
		DeviceID: 8, HostID: "node-8", Passed: false, Cryptographic: true, Reason: "signature invalid",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(obs.failed) != 1 || obs.failed[0] != 8 || obs.detail[0] != "signature invalid" {
		t.Fatalf("expected OnAttestationFailed(8, signature invalid), got failed=%v detail=%v", obs.failed, obs.detail)
	}
	if len(obs.passed) != 0 {
		t.Fatal("a failed verdict must not be reported as passed")
	}
	kinds := eventKinds(t, svc, "node-8")
	if len(kinds) != 1 || kinds[0] != store.EventKindDeviceQuoteRejected {
		t.Fatalf("expected one device_quote_rejected event, got %v", kinds)
	}
	events, _ := svc.Store().ListEvents(store.EventFilter{HostID: "node-8"})
	if events[0].Metadata["cryptographic"] != "true" || events[0].Reason != "signature invalid" {
		t.Fatalf("event must carry the failure class and reason: %+v", events[0])
	}
}

func TestRecordDeviceVerdict_AbsenceOfEvidenceIsLoggedButNeverQuarantined(t *testing.T) {
	svc, obs := newVerdictService(t)

	err := svc.RecordDeviceVerdict(context.Background(), verdict.DeviceVerdict{
		DeviceID: 9, HostID: "node-9", Passed: false, Cryptographic: false, Reason: "no attestation certificate enrolled",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(obs.failed) != 0 || len(obs.passed) != 0 {
		t.Fatalf("absence of evidence must reach no observer, got passed=%v failed=%v", obs.passed, obs.failed)
	}
	kinds := eventKinds(t, svc, "node-9")
	if len(kinds) != 1 || kinds[0] != store.EventKindDeviceQuoteRejected {
		t.Fatalf("the denial is still logged: got %v", kinds)
	}
	events, _ := svc.Store().ListEvents(store.EventFilter{HostID: "node-9"})
	if events[0].Metadata["cryptographic"] != "false" {
		t.Fatalf("event must say the failure was not cryptographic: %v", events[0].Metadata)
	}
}

func TestRecordDeviceVerdict_BaselineCaptureIsItsOwnSecurityEvent(t *testing.T) {
	svc, _ := newVerdictService(t)

	err := svc.RecordDeviceVerdict(context.Background(), verdict.DeviceVerdict{
		DeviceID: 10, HostID: "node-10", Passed: true, BaselineCaptured: true, BaselineSource: "tofu", ProfileID: 4,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	captured, err := svc.Store().ListEvents(store.EventFilter{HostID: "node-10", Kind: store.EventKindPCRBaselineCaptured})
	if err != nil || len(captured) != 1 {
		t.Fatalf("expected one pcr_baseline_captured event, got %d (%v)", len(captured), err)
	}
	if captured[0].Metadata["profile_id"] != "4" || captured[0].Metadata["baseline_source"] != "tofu" {
		t.Fatalf("capture event must name the profile and source: %v", captured[0].Metadata)
	}
	verified, _ := svc.Store().ListEvents(store.EventFilter{HostID: "node-10", Kind: store.EventKindDeviceQuoteVerified})
	if len(verified) != 1 {
		t.Fatal("the verdict itself is still logged beside the capture")
	}
}

func TestRecordDeviceVerdict_RejectsInvalidVerdicts(t *testing.T) {
	svc, obs := newVerdictService(t)

	err := svc.RecordDeviceVerdict(context.Background(), verdict.DeviceVerdict{DeviceID: 0, Passed: true})
	if !errors.As(err, new(verdict.ErrInvalidVerdict)) {
		t.Fatalf("expected ErrInvalidVerdict, got %v", err)
	}
	err = svc.RecordDeviceVerdict(context.Background(), verdict.DeviceVerdict{DeviceID: 5, Passed: false})
	if !errors.As(err, new(verdict.ErrInvalidVerdict)) {
		t.Fatalf("a failed verdict without a reason must be rejected, got %v", err)
	}
	if len(obs.passed)+len(obs.failed) != 0 {
		t.Fatal("an invalid verdict reaches no observer")
	}
}

func TestNotifyObservers_ManifestPathStillResolvesDeviceByHost(t *testing.T) {
	svc, obs := newVerdictService(t)
	svc.SetDeviceResolver(hostResolver{"node-11": 11})

	svc.notifyObservers(context.Background(), "node-11", false, "manifest rejected")
	if len(obs.failed) != 1 || obs.failed[0] != 11 {
		t.Fatalf("the manifest path must keep resolving hosts to devices: %v", obs.failed)
	}
	svc.notifyObservers(context.Background(), "unknown-host", true, "")
	if len(obs.passed) != 1 || obs.passed[0] != 0 {
		t.Fatalf("an unresolvable host is delivered with device 0: %v", obs.passed)
	}
}

type hostResolver map[string]uint64

func (r hostResolver) DeviceForHost(hostID string) (uint64, bool) {
	id, ok := r[hostID]
	return id, ok
}
