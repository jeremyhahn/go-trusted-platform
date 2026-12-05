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
	"fmt"
	"hash/fnv"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/manifest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// Entity type names the attestation records are stored under. They are
// part of the persisted key layout; renaming one orphans every record.
const (
	entityTypeAttestationManifest = "AttestationManifest"
	entityTypeAttestationEvent    = "AttestationEvent"
)

// daoStorePageSize bounds one ForEachPage page; the whole set is walked.
const daoStorePageSize = 500

// AttestationManifestEntity is a persisted host manifest. The lookup
// fields are copied out of the manifest so an index can be declared on
// them later.
type AttestationManifestEntity struct {
	ID         uint64                 `json:"id"`
	ManifestID string                 `json:"manifest_id"`
	HostID     string                 `json:"host_id"`
	At         time.Time              `json:"at"`
	Manifest   *manifest.HostManifest `json:"manifest"`

	entities.KeyValueEntity `json:"-"`
}

// EntityID returns the entity's unique identifier.
func (e *AttestationManifestEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *AttestationManifestEntity) SetEntityID(id uint64) { e.ID = id }

// AttestationEventEntity is a persisted attestation event.
type AttestationEventEntity struct {
	ID         uint64    `json:"id"`
	EventID    string    `json:"event_id"`
	HostID     string    `json:"host_id"`
	ManifestID string    `json:"manifest_id"`
	Kind       EventKind `json:"kind"`
	At         time.Time `json:"at"`
	Event      *Event    `json:"event"`

	entities.KeyValueEntity `json:"-"`
}

// EntityID returns the entity's unique identifier.
func (e *AttestationEventEntity) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *AttestationEventEntity) SetEntityID(id uint64) { e.ID = id }

// attestationEntityID maps a manifest or event string ID onto the entity
// keyspace deterministically (FNV-1a 64), so Save is an upsert and a
// repeated import rewrites the same record. Zero is reserved by the DAO
// layer as "unassigned", so it is avoided.
func attestationEntityID(id string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(id))
	sum := h.Sum64()
	if sum == 0 {
		return 1
	}
	return sum
}

// DAOStore is the replicated Store: manifests and events live on the
// platform's quicbaas GenericDAO seam, so every HA node reads the same
// records. It is safe for concurrent use (the storage serialises).
type DAOStore struct {
	manifests *quicbaas.GenericDAO[*AttestationManifestEntity]
	events    *quicbaas.GenericDAO[*AttestationEventEntity]
	storage   quicbaas.Storage
	shardID   uint64
}

var _ Store = (*DAOStore)(nil)

// NewDAOStore builds a DAOStore over a quicbaas Storage.
func NewDAOStore(storage quicbaas.Storage, logger *logging.Logger, opts ...quicbaas.DAOOption) (*DAOStore, error) {
	if storage == nil {
		return nil, errInvalidStoreConfig{Field: "storage", Reason: "nil"}
	}
	manifests := quicbaas.NewGenericDAO[*AttestationManifestEntity](storage, entityTypeAttestationManifest,
		func() *AttestationManifestEntity { return &AttestationManifestEntity{} }, logger, opts...)
	events := quicbaas.NewGenericDAO[*AttestationEventEntity](storage, entityTypeAttestationEvent,
		func() *AttestationEventEntity { return &AttestationEventEntity{} }, logger, opts...)
	return &DAOStore{
		manifests: manifests,
		events:    events,
		storage:   storage,
		shardID:   manifests.ShardID(),
	}, nil
}

// PutManifest upserts the manifest's record.
func (s *DAOStore) PutManifest(m *manifest.HostManifest) error {
	if m == nil {
		return errInvalidStoreConfig{Field: "manifest", Reason: "nil"}
	}
	if m.ID == "" {
		return errInvalidStoreConfig{Field: "manifest.id", Reason: "empty"}
	}
	if err := validManifestID(m.ID); err != nil {
		return err
	}
	return s.manifests.Save(context.Background(), &AttestationManifestEntity{
		ID:         attestationEntityID(m.ID),
		ManifestID: m.ID,
		HostID:     m.HostID,
		At:         m.Timestamp,
		Manifest:   m,
	})
}

// GetManifest loads a manifest by ID.
func (s *DAOStore) GetManifest(id string) (*manifest.HostManifest, error) {
	if err := validManifestID(id); err != nil {
		return nil, err
	}
	e, err := s.manifests.Get(context.Background(), attestationEntityID(id))
	if err != nil {
		var nf quicbaas.ErrNotFound
		if errors.As(err, &nf) {
			return nil, ErrManifestNotFound{ID: id}
		}
		return nil, err
	}
	// A hash collision or an empty record is not this manifest.
	if e == nil || e.Manifest == nil || e.ManifestID != id {
		return nil, ErrManifestNotFound{ID: id}
	}
	return e.Manifest, nil
}

// DeleteManifest removes a manifest; a missing one is ErrManifestNotFound.
func (s *DAOStore) DeleteManifest(id string) error {
	if _, err := s.GetManifest(id); err != nil {
		return err
	}
	return s.manifests.Delete(context.Background(), &AttestationManifestEntity{ID: attestationEntityID(id)})
}

// PutEvent persists an event. If e.ID is empty a new ID is assigned.
func (s *DAOStore) PutEvent(e *Event) error {
	return s.PutEventContext(context.Background(), e)
}

// PutEventContext writes e like PutEvent, but writes nothing when ctx is
// already done.
func (s *DAOStore) PutEventContext(ctx context.Context, e *Event) error {
	if e == nil {
		return errInvalidStoreConfig{Field: "event", Reason: "nil"}
	}
	if e.ID == "" {
		id, err := newEventID()
		if err != nil {
			return err
		}
		e.ID = id
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.events.Save(ctx, &AttestationEventEntity{
		ID:         attestationEntityID(e.ID),
		EventID:    e.ID,
		HostID:     e.HostID,
		ManifestID: e.ManifestID,
		Kind:       e.Kind,
		At:         e.Timestamp,
		Event:      e,
	})
}

// ListManifests returns the matching manifests newest first.
//
// TODO(#2735, #2412): Since/Until/Limit through ScanByIndex(At) plus
// PageQuery, and declare the HostID, ManifestID, Kind and At indexes,
// once the go-quicbaas bump (#2735) and the qrdb-backed GenericDAO
// (row 1, #2412) land.
func (s *DAOStore) ListManifests(filter ListFilter) ([]*manifest.HostManifest, error) {
	ctx := context.Background()
	var out []*manifest.HostManifest
	add := func(e *AttestationManifestEntity) {
		if e == nil || e.Manifest == nil || !matchesManifest(filter, e.Manifest) {
			return
		}
		out = append(out, e.Manifest)
	}
	queried := false
	if filter.HostID != "" {
		results, err := s.storage.Query(ctx, entityTypeAttestationManifest, "HostID", []byte(filter.HostID), s.shardID)
		if err == nil {
			queried = true
			for _, r := range results {
				var e AttestationManifestEntity
				if err := datastore.DecodeEntity(r.Data, &e); err != nil {
					return nil, &WrappedError{Msg: fmt.Sprintf("attestation/store: decode manifest entity %d", r.ID), Err: err}
				}
				add(&e)
			}
		}
	}
	if !queried {
		err := s.manifests.ForEachPage(ctx, datastore.PageQuery{Page: 1, PageSize: daoStorePageSize},
			func(page datastore.PageResult[*AttestationManifestEntity]) error {
				for _, e := range page.Entities {
					add(e)
				}
				return nil
			})
		if err != nil {
			return nil, err
		}
	}
	return sortLimitManifests(out, filter.Limit), nil
}

// ListEvents returns the matching events newest first.
//
// TODO(#2735, #2412): Since/Until/Limit through ScanByIndex(At) plus
// PageQuery, and declare the HostID, ManifestID, Kind and At indexes,
// once the go-quicbaas bump (#2735) and the qrdb-backed GenericDAO
// (row 1, #2412) land.
func (s *DAOStore) ListEvents(filter EventFilter) ([]*Event, error) {
	ctx := context.Background()
	var out []*Event
	add := func(e *AttestationEventEntity) {
		if e == nil || e.Event == nil || !matchesEvent(filter, e.Event) {
			return
		}
		out = append(out, e.Event)
	}
	queried := false
	if filter.HostID != "" {
		results, err := s.storage.Query(ctx, entityTypeAttestationEvent, "HostID", []byte(filter.HostID), s.shardID)
		if err == nil {
			queried = true
			for _, r := range results {
				var e AttestationEventEntity
				if err := datastore.DecodeEntity(r.Data, &e); err != nil {
					return nil, &WrappedError{Msg: fmt.Sprintf("attestation/store: decode event entity %d", r.ID), Err: err}
				}
				add(&e)
			}
		}
	}
	if !queried {
		err := s.events.ForEachPage(ctx, datastore.PageQuery{Page: 1, PageSize: daoStorePageSize},
			func(page datastore.PageResult[*AttestationEventEntity]) error {
				for _, e := range page.Entities {
					add(e)
				}
				return nil
			})
		if err != nil {
			return nil, err
		}
	}
	return sortLimitEvents(out, filter.Limit), nil
}

// ImportResult counts the records ImportFileStore copied.
type ImportResult struct {
	Manifests int
	Events    int
}

// ImportFileStore copies every manifest and event of src into dst,
// keeping IDs and timestamps. Entity IDs derive from the string IDs, so a
// second run rewrites the same records: the import is idempotent.
func ImportFileStore(ctx context.Context, src *FileStore, dst *DAOStore) (ImportResult, error) {
	var res ImportResult
	if src == nil {
		return res, errInvalidStoreConfig{Field: "source", Reason: "nil"}
	}
	if dst == nil {
		return res, errInvalidStoreConfig{Field: "destination", Reason: "nil"}
	}
	manifests, err := src.ListManifests(ListFilter{})
	if err != nil {
		return res, err
	}
	for _, m := range manifests {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if err := dst.PutManifest(m); err != nil {
			return res, &WrappedError{Msg: fmt.Sprintf("attestation/store: import manifest %s", m.ID), Err: err}
		}
		res.Manifests++
	}
	events, err := src.ListEvents(EventFilter{})
	if err != nil {
		return res, err
	}
	for _, e := range events {
		if err := dst.PutEventContext(ctx, e); err != nil {
			return res, &WrappedError{Msg: fmt.Sprintf("attestation/store: import event %s", e.ID), Err: err}
		}
		res.Events++
	}
	return res, nil
}
