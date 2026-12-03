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

package quicbaas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/pkg/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	sdktransport "github.com/jeremyhahn/go-quicbaas/sdk/go/transport"
	"github.com/jeremyhahn/go-trusted-platform/pkg/compute/pxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/require"
)

func setupMockPXEDeviceStore(t *testing.T) (*PXEDeviceStore, *MockStorage) {
	t.Helper()
	mock := NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	t.Cleanup(func() { _ = mock.Stop(context.Background()) })
	return mustPXEDeviceStore(t, mock), mock
}

func testPXEDevice(t *testing.T, id, mac string) *pxe.DeviceInfo {
	t.Helper()
	hw, err := net.ParseMAC(mac)
	require.NoError(t, err)
	return &pxe.DeviceInfo{
		ID:                id,
		MACAddress:        hw,
		State:             pxe.StateInstalling,
		StateReason:       "installer started",
		IDevIDFingerprint: "0f" + id,
		RetryCount:        3,
		Events: []*pxe.ProvisioningEvent{
			{DeviceID: id, ToState: pxe.StateBooting, Details: map[string]string{"reason": "booted"}},
		},
	}
}

// TestPXEDeviceStore_RoundTrip_Mock stores two devices, deletes one, and a
// second store over the same storage lists the other in full (#2028).
func TestPXEDeviceStore_RoundTrip_Mock(t *testing.T) {
	ctx := context.Background()
	store, mock := setupMockPXEDeviceStore(t)

	a := testPXEDevice(t, "dev-a", "02:00:00:00:00:0a")
	b := testPXEDevice(t, "dev-b", "02:00:00:00:00:0b")
	require.NoError(t, store.Put(ctx, a))
	require.NoError(t, store.Put(ctx, b))

	// A second Put of the same ID replaces the record.
	a.State = pxe.StateInstallComplete
	require.NoError(t, store.Put(ctx, a))
	require.NoError(t, store.Delete(ctx, "dev-b"))

	restarted := mustPXEDeviceStore(t, mock)
	devices, err := restarted.List(ctx)
	require.NoError(t, err)
	require.Len(t, devices, 1)
	got := devices[0]
	require.Equal(t, "dev-a", got.ID)
	require.Equal(t, a.MACAddress, got.MACAddress)
	require.Equal(t, pxe.StateInstallComplete, got.State)
	require.Equal(t, 3, got.RetryCount)
	require.Equal(t, "0fdev-a", got.IDevIDFingerprint)
	require.Len(t, got.Events, 1)
	require.Equal(t, "booted", got.Events[0].Details["reason"])
}

func TestPXEDeviceStore_Errors_Mock(t *testing.T) {
	ctx := context.Background()
	store, mock := setupMockPXEDeviceStore(t)

	require.Error(t, store.Put(ctx, nil))
	require.Error(t, store.Put(ctx, &pxe.DeviceInfo{}))

	mock.PutError = errors.New("storage unavailable")
	require.Error(t, store.Put(ctx, testPXEDevice(t, "dev-c", "02:00:00:00:00:0c")))

	mock.DeleteError = errors.New("storage unavailable")
	require.Error(t, store.Delete(ctx, "dev-c"))

	mock.ListError = errors.New("storage unavailable")
	_, err := store.List(ctx)
	require.Error(t, err)
}

// TestPXEDeviceStore_List_UndecodableRecordFails covers #2081 Codex round 24:
// a record List cannot decode must fail the load, not be skipped. A skipped
// record builds no MAC index, so RegisterDevice for that MAC would write a
// fresh record over the same deterministic key and destroy its binding.
func TestPXEDeviceStore_List_UndecodableRecordFails(t *testing.T) {
	mock := NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	t.Cleanup(func() { _ = mock.Stop(context.Background()) })
	entities := pxeDeviceEntities(t, 0, 2)
	entities = append(entities, &service.Entity{
		EntityType: entityTypePXEDevice,
		ID:         pxeDeviceEntityID("dev-bad"),
		Data:       []byte("{not json"),
	})
	paging := &pagingStorage{
		MockStorage: mock,
		listFn: func(string) ([]*service.Entity, string) {
			return entities, ""
		},
		maxCalls: 2,
	}
	store := mustPXEDeviceStore(t, paging)

	devices, err := store.List(context.Background())
	require.Error(t, err)
	require.Contains(t, err.Error(), fmt.Sprint(pxeDeviceEntityID("dev-bad")))
	require.Nil(t, devices)
}

// A record that decodes but lacks its ID or MAC fails List with the
// datastore record's ID (#2081 Codex round 25).
func TestPXEDeviceStore_List_RecordMissingFieldsFails(t *testing.T) {
	mac, err := net.ParseMAC("02:00:00:00:99:01")
	require.NoError(t, err)
	cases := map[string]*pxe.DeviceInfo{
		"missing MAC": {ID: "dev-no-mac"},
		"missing ID":  {MACAddress: mac},
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			mock := NewMockStorage()
			require.NoError(t, mock.Start(context.Background()))
			t.Cleanup(func() { _ = mock.Stop(context.Background()) })
			data, err := json.Marshal(bad)
			require.NoError(t, err)
			const badID = uint64(424242)
			entities := append(pxeDeviceEntities(t, 0, 2), &service.Entity{
				EntityType: entityTypePXEDevice,
				ID:         badID,
				Data:       data,
			})
			paging := &pagingStorage{
				MockStorage: mock,
				listFn: func(string) ([]*service.Entity, string) {
					return entities, ""
				},
				maxCalls: 2,
			}
			store := mustPXEDeviceStore(t, paging)

			devices, err := store.List(context.Background())
			require.ErrorIs(t, err, pxe.ErrMalformedStoredDevice)
			require.Contains(t, err.Error(), fmt.Sprint(badID))
			require.Nil(t, devices)
		})
	}
}

// pagingStorage wraps MockStorage and serves List from listFn, failing
// after maxCalls so a List that loops ends the test instead of hanging.
type pagingStorage struct {
	*MockStorage
	listFn   func(pageToken string) ([]*service.Entity, string)
	calls    int
	maxCalls int
}

func (p *pagingStorage) List(_ context.Context, _ string, _ uint64, pageToken string, _ uint64) ([]*service.Entity, string, error) {
	p.calls++
	if p.calls > p.maxCalls {
		return nil, "", fmt.Errorf("pagingStorage: List called more than %d times", p.maxCalls)
	}
	page, next := p.listFn(pageToken)
	return page, next, nil
}

func pxeDeviceEntities(t *testing.T, from, to int) []*service.Entity {
	t.Helper()
	entities := make([]*service.Entity, 0, to-from)
	for i := from; i < to; i++ {
		id := fmt.Sprintf("dev-%04d", i)
		mac, err := net.ParseMAC(fmt.Sprintf("02:00:00:00:%02x:%02x", (i>>8)&0xff, i&0xff))
		require.NoError(t, err)
		data, err := json.Marshal(&pxe.DeviceInfo{ID: id, MACAddress: mac})
		require.NoError(t, err)
		entities = append(entities, &service.Entity{EntityType: entityTypePXEDevice, ID: pxeDeviceEntityID(id), Data: data})
	}
	return entities
}

func requireUniquePXEDevices(t *testing.T, devices []*pxe.DeviceInfo, want int) {
	t.Helper()
	require.Len(t, devices, want)
	seen := make(map[string]struct{}, len(devices))
	for _, d := range devices {
		_, dup := seen[d.ID]
		require.False(t, dup, "duplicate device %s", d.ID)
		seen[d.ID] = struct{}{}
	}
}

func TestPXEDeviceStore_List_Paging(t *testing.T) {
	mock := NewMockStorage()
	all := pxeDeviceEntities(t, 0, 1001)

	t.Run("aggregated response keeps the first batch's token", func(t *testing.T) {
		// The pinned go-quicbaas v0.12.0-alpha embedded transport ignores
		// the page token: every call returns every record and "1000".
		fake := &pagingStorage{MockStorage: mock, maxCalls: 5, listFn: func(string) ([]*service.Entity, string) {
			return all, "1000"
		}}
		devices, err := mustPXEDeviceStore(t, fake).List(context.Background())
		require.NoError(t, err)
		requireUniquePXEDevices(t, devices, 1001)
		require.LessOrEqual(t, fake.calls, 2)
	})

	t.Run("repeated token stops the walk", func(t *testing.T) {
		fake := &pagingStorage{MockStorage: mock, maxCalls: 5, listFn: func(token string) ([]*service.Entity, string) {
			if token == "" {
				return all[:500], "p1"
			}
			return all[400:900], "p1"
		}}
		devices, err := mustPXEDeviceStore(t, fake).List(context.Background())
		require.NoError(t, err)
		requireUniquePXEDevices(t, devices, 900)
		require.Equal(t, 2, fake.calls)
	})

	t.Run("true paging reads every page", func(t *testing.T) {
		fake := &pagingStorage{MockStorage: mock, maxCalls: 5, listFn: func(token string) ([]*service.Entity, string) {
			if token == "" {
				return all[:1000], "1000"
			}
			require.Equal(t, "1000", token)
			return all[1000:], ""
		}}
		devices, err := mustPXEDeviceStore(t, fake).List(context.Background())
		require.NoError(t, err)
		requireUniquePXEDevices(t, devices, 1001)
		require.Equal(t, 2, fake.calls)
	})

	t.Run("cancelled context stops the walk", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		fake := &pagingStorage{MockStorage: mock, maxCalls: 5, listFn: func(string) ([]*service.Entity, string) {
			return all[:1], ""
		}}
		_, err := mustPXEDeviceStore(t, fake).List(ctx)
		require.ErrorIs(t, err, context.Canceled)
		require.Zero(t, fake.calls)
	})
}

func mustPXEDeviceStore(t *testing.T, storage Storage) *PXEDeviceStore {
	t.Helper()
	store, err := NewPXEDeviceStore(storage, "system", logging.DefaultLogger())
	require.NoError(t, err)
	return store
}

// tenantStorage records the tenant each storage call carries in its ctx.
type tenantStorage struct {
	*MockStorage
	tenants map[string][]string
}

func (s *tenantStorage) record(ctx context.Context, op string) {
	s.tenants[op] = append(s.tenants[op], sdktransport.TenantFromContext(ctx))
	// The embedded keyspace (service/keyspace.go BuildKey) reads the
	// tenant from pkg/iam's context key, not the transport's (#2081).
	s.tenants[op+"/iam"] = append(s.tenants[op+"/iam"], iam.TenantFromContext(ctx))
}

func (s *tenantStorage) Put(ctx context.Context, entityType string, id uint64, data []byte, shardID uint64) error {
	s.record(ctx, "put")
	return s.MockStorage.Put(ctx, entityType, id, data, shardID)
}

func (s *tenantStorage) Delete(ctx context.Context, entityType string, id uint64, shardID uint64) error {
	s.record(ctx, "delete")
	return s.MockStorage.Delete(ctx, entityType, id, shardID)
}

func (s *tenantStorage) List(ctx context.Context, entityType string, pageSize uint64, pageToken string, shardID uint64) ([]*service.Entity, string, error) {
	s.record(ctx, "list")
	return s.MockStorage.List(ctx, entityType, pageSize, pageToken, shardID)
}

func TestPXEDeviceStore_SystemTenant(t *testing.T) {
	mock := NewMockStorage()
	require.NoError(t, mock.Start(context.Background()))
	t.Cleanup(func() { _ = mock.Stop(context.Background()) })

	_, err := NewPXEDeviceStore(mock, "", logging.DefaultLogger())
	require.Error(t, err, "an empty tenant must be refused")

	fake := &tenantStorage{MockStorage: mock, tenants: map[string][]string{}}
	store := mustPXEDeviceStore(t, fake)
	device := testPXEDevice(t, "dev-tenant", "aa:bb:cc:dd:ee:01")
	ctx := context.Background()
	require.NoError(t, store.Put(ctx, device))
	_, err = store.List(ctx)
	require.NoError(t, err)
	require.NoError(t, store.Delete(ctx, device.ID))

	for _, op := range []string{"put", "list", "delete", "put/iam", "list/iam", "delete/iam"} {
		require.NotEmpty(t, fake.tenants[op], op)
		for _, tenant := range fake.tenants[op] {
			require.Equal(t, "system", tenant, op)
		}
	}
}
