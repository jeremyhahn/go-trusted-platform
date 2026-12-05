// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package store

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/manifest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

var daoTestBase = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

func daoTestHour(h int) time.Time { return daoTestBase.Add(time.Duration(h) * time.Hour) }

func newDAOTestMock(t *testing.T) *quicbaas.MockStorage {
	t.Helper()
	mock := quicbaas.NewMockStorage()
	if err := mock.Start(context.Background()); err != nil {
		t.Fatalf("mock Start: %v", err)
	}
	return mock
}

func newDAOTestStore(t *testing.T, mock *quicbaas.MockStorage) *DAOStore {
	t.Helper()
	s, err := NewDAOStore(mock, logging.DefaultLogger())
	if err != nil {
		t.Fatalf("NewDAOStore: %v", err)
	}
	return s
}

// daoTestEvents is the shared seed: 3 hosts, 2 manifests, 3 kinds, one
// distinct hour each. A fresh copy is returned so stores never share
// pointers.
func daoTestEvents() []*Event {
	type row struct {
		id, host, man string
		kind          EventKind
		hour          int
	}
	rows := []row{
		{"e1", "h1", "m1", EventKindEnrollSuccess, 1},
		{"e2", "h2", "m2", EventKindEnrollFailure, 2},
		{"e3", "h1", "m1", EventKindManifestCaptured, 3},
		{"e4", "h3", "m2", EventKindEnrollSuccess, 4},
		{"e5", "h2", "m1", EventKindEnrollFailure, 5},
		{"e6", "h1", "m2", EventKindManifestCaptured, 6},
		{"e7", "h3", "m1", EventKindEnrollSuccess, 7},
		{"e8", "h2", "m2", EventKindManifestCaptured, 8},
	}
	out := make([]*Event, 0, len(rows))
	for _, r := range rows {
		out = append(out, &Event{
			ID: r.id, Kind: r.kind, HostID: r.host, ManifestID: r.man,
			Timestamp: daoTestHour(r.hour), Metadata: map[string]string{"row": r.id},
		})
	}
	return out
}

func daoTestManifests() []*manifest.HostManifest {
	return []*manifest.HostManifest{
		testManifest("m1", "h1", daoTestHour(1)),
		testManifest("m2", "h2", daoTestHour(2)),
		testManifest("m3", "h1", daoTestHour(3)),
		testManifest("m4", "h3", daoTestHour(4)),
		testManifest("m5", "h2", daoTestHour(5)),
	}
}

// bothStores returns a FileStore and a DAOStore seeded with the same data.
func bothStores(t *testing.T) map[string]Store {
	t.Helper()
	fs := newTestStore(t)
	ds := newDAOTestStore(t, newDAOTestMock(t))
	stores := map[string]Store{"file": fs, "dao": ds}
	for name, s := range stores {
		for _, e := range daoTestEvents() {
			if err := s.PutEvent(e); err != nil {
				t.Fatalf("%s PutEvent %s: %v", name, e.ID, err)
			}
		}
		for _, m := range daoTestManifests() {
			if err := s.PutManifest(m); err != nil {
				t.Fatalf("%s PutManifest %s: %v", name, m.ID, err)
			}
		}
	}
	return stores
}

func TestStores_ListEventsTable(t *testing.T) {
	stores := bothStores(t)
	cases := []struct {
		name   string
		filter EventFilter
		want   []string
	}{
		{"no filter", EventFilter{}, []string{"e8", "e7", "e6", "e5", "e4", "e3", "e2", "e1"}},
		{"host", EventFilter{HostID: "h1"}, []string{"e6", "e3", "e1"}},
		{"kind", EventFilter{Kind: EventKindEnrollSuccess}, []string{"e7", "e4", "e1"}},
		{"manifest", EventFilter{ManifestID: "m1"}, []string{"e7", "e5", "e3", "e1"}},
		{"since", EventFilter{Since: daoTestHour(5)}, []string{"e8", "e7", "e6", "e5"}},
		{"until", EventFilter{Until: daoTestHour(3)}, []string{"e3", "e2", "e1"}},
		{"since until", EventFilter{Since: daoTestHour(3), Until: daoTestHour(6)}, []string{"e6", "e5", "e4", "e3"}},
		{"limit", EventFilter{Limit: 2}, []string{"e8", "e7"}},
		{"host limit", EventFilter{HostID: "h2", Limit: 1}, []string{"e8"}},
	}
	for _, tc := range cases {
		for name, s := range stores {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				got, err := s.ListEvents(tc.filter)
				if err != nil {
					t.Fatalf("ListEvents: %v", err)
				}
				ids := make([]string, 0, len(got))
				for _, e := range got {
					ids = append(ids, e.ID)
				}
				if !reflect.DeepEqual(ids, tc.want) {
					t.Fatalf("got %v, want %v", ids, tc.want)
				}
			})
		}
	}
}

func TestStores_ListManifestsTable(t *testing.T) {
	stores := bothStores(t)
	cases := []struct {
		name   string
		filter ListFilter
		want   []string
	}{
		{"no filter", ListFilter{}, []string{"m5", "m4", "m3", "m2", "m1"}},
		{"host", ListFilter{HostID: "h1"}, []string{"m3", "m1"}},
		{"since", ListFilter{Since: daoTestHour(3)}, []string{"m5", "m4", "m3"}},
		{"until", ListFilter{Until: daoTestHour(2)}, []string{"m2", "m1"}},
		{"since until", ListFilter{Since: daoTestHour(2), Until: daoTestHour(4)}, []string{"m4", "m3", "m2"}},
		{"limit", ListFilter{Limit: 2}, []string{"m5", "m4"}},
		{"host limit", ListFilter{HostID: "h2", Limit: 1}, []string{"m5"}},
	}
	for _, tc := range cases {
		for name, s := range stores {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				got, err := s.ListManifests(tc.filter)
				if err != nil {
					t.Fatalf("ListManifests: %v", err)
				}
				ids := make([]string, 0, len(got))
				for _, m := range got {
					ids = append(ids, m.ID)
				}
				if !reflect.DeepEqual(ids, tc.want) {
					t.Fatalf("got %v, want %v", ids, tc.want)
				}
			})
		}
	}
}

func TestDAOStore_SharedBackend(t *testing.T) {
	mock := newDAOTestMock(t)
	a := newDAOTestStore(t, mock)
	b := newDAOTestStore(t, mock)
	if err := a.PutManifest(testManifest("shared", "h1", daoTestHour(1))); err != nil {
		t.Fatalf("PutManifest: %v", err)
	}
	if err := a.PutEvent(&Event{ID: "ev", Kind: EventKindEnrollSuccess, HostID: "h1", Timestamp: daoTestHour(2)}); err != nil {
		t.Fatalf("PutEvent: %v", err)
	}
	m, err := b.GetManifest("shared")
	if err != nil || m.HostID != "h1" {
		t.Fatalf("GetManifest through the second store: %v %+v", err, m)
	}
	evs, err := b.ListEvents(EventFilter{HostID: "h1"})
	if err != nil || len(evs) != 1 || evs[0].ID != "ev" {
		t.Fatalf("ListEvents through the second store: %v %+v", err, evs)
	}
}

func TestImportFileStore_RoundTripAndIdempotent(t *testing.T) {
	fs := newTestStore(t)
	for _, e := range daoTestEvents() {
		if err := fs.PutEvent(e); err != nil {
			t.Fatalf("PutEvent: %v", err)
		}
	}
	for _, m := range daoTestManifests() {
		if err := fs.PutManifest(m); err != nil {
			t.Fatalf("PutManifest: %v", err)
		}
	}
	mock := newDAOTestMock(t)
	ds := newDAOTestStore(t, mock)

	res, err := ImportFileStore(context.Background(), fs, ds)
	if err != nil {
		t.Fatalf("ImportFileStore: %v", err)
	}
	if res.Manifests != 5 || res.Events != 8 {
		t.Fatalf("import counts = %+v", res)
	}

	wantManifests, _ := fs.ListManifests(ListFilter{})
	for _, want := range wantManifests {
		got, err := ds.GetManifest(want.ID)
		if err != nil {
			t.Fatalf("GetManifest %s: %v", want.ID, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("manifest %s differs:\n got %+v\nwant %+v", want.ID, got, want)
		}
	}
	wantEvents, _ := fs.ListEvents(EventFilter{})
	gotEvents, err := ds.ListEvents(EventFilter{})
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if !reflect.DeepEqual(gotEvents, wantEvents) {
		t.Fatalf("events differ:\n got %+v\nwant %+v", gotEvents, wantEvents)
	}

	manSnap := mock.GetAllData(entityTypeAttestationManifest)
	evSnap := mock.GetAllData(entityTypeAttestationEvent)
	res2, err := ImportFileStore(context.Background(), fs, ds)
	if err != nil {
		t.Fatalf("second ImportFileStore: %v", err)
	}
	if res2 != res {
		t.Fatalf("second import counts = %+v, want %+v", res2, res)
	}
	if got := mock.GetAllData(entityTypeAttestationManifest); !reflect.DeepEqual(got, manSnap) {
		t.Fatalf("second import changed the manifest records")
	}
	if got := mock.GetAllData(entityTypeAttestationEvent); !reflect.DeepEqual(got, evSnap) {
		t.Fatalf("second import changed the event records")
	}
}

func TestDAOStore_GetDeleteMissing(t *testing.T) {
	ds := newDAOTestStore(t, newDAOTestMock(t))
	var nf ErrManifestNotFound
	if _, err := ds.GetManifest("absent"); !errors.As(err, &nf) {
		t.Fatalf("GetManifest missing = %v, want ErrManifestNotFound", err)
	}
	if err := ds.DeleteManifest("absent"); !errors.As(err, &nf) {
		t.Fatalf("DeleteManifest missing = %v, want ErrManifestNotFound", err)
	}
	if err := ds.PutManifest(testManifest("gone", "h1", daoTestHour(1))); err != nil {
		t.Fatalf("PutManifest: %v", err)
	}
	if err := ds.DeleteManifest("gone"); err != nil {
		t.Fatalf("DeleteManifest: %v", err)
	}
	if _, err := ds.GetManifest("gone"); !errors.As(err, &nf) {
		t.Fatalf("GetManifest after delete = %v, want ErrManifestNotFound", err)
	}
}

func TestDAOStore_RejectsManifestIDTraversal(t *testing.T) {
	ds := newDAOTestStore(t, newDAOTestMock(t))
	for _, id := range []string{"../events/x", "a/b", "..", ".", `a\b`, "a\x00b"} {
		t.Run(id, func(t *testing.T) {
			if err := ds.PutManifest(testManifest(id, "h1", daoTestHour(1))); err == nil {
				t.Fatalf("PutManifest(%q) accepted", id)
			}
			if _, err := ds.GetManifest(id); err == nil {
				t.Fatalf("GetManifest(%q) accepted", id)
			}
			if err := ds.DeleteManifest(id); err == nil {
				t.Fatalf("DeleteManifest(%q) accepted", id)
			}
		})
	}
	if _, err := NewDAOStore(nil, logging.DefaultLogger()); err == nil {
		t.Fatalf("NewDAOStore(nil) accepted")
	}
}

func TestDAOStore_PutEventContext_CancelledWritesNothing(t *testing.T) {
	mock := newDAOTestMock(t)
	ds := newDAOTestStore(t, mock)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ds.PutEventContext(ctx, &Event{Kind: EventKindEnrollSuccess, HostID: "h1"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("PutEventContext = %v, want context.Canceled", err)
	}
	if n := len(mock.GetAllData(entityTypeAttestationEvent)); n != 0 {
		t.Fatalf("cancelled put wrote %d events", n)
	}
}
