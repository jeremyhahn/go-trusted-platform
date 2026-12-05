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

//go:build codec_json

package adminclaim

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The go-quicbaas SDK DAO answers a missing record with the qrdb DAO
// not-found error. Only the quicbaassdk.IsDAONotFound branch of
// isNotFoundError recognises it, so these tests feed exactly that error,
// built through the go-quicbaas SDK alone (docs/SPEC.md layer boundary).

// emptySDKKVStore is a go-quicbaas SDK KV store holding no records: every
// Get answers "no such key". Only Get is implemented; the DAO Get path
// needs nothing else.
type emptySDKKVStore struct{ quicbaassdk.QRDBKVStore }

func (emptySDKKVStore) Get(context.Context, string) ([]byte, error) { return nil, nil }

// sdkNotFoundEntity is the smallest go-quicbaas SDK DAO entity.
type sdkNotFoundEntity struct{ ID uint64 }

func (e *sdkNotFoundEntity) EntityID() uint64      { return e.ID }
func (e *sdkNotFoundEntity) SetEntityID(id uint64) { e.ID = id }

// sdkDAONotFound returns the error a go-quicbaas SDK DAO Get of a missing
// ID answers.
func sdkDAONotFound(t *testing.T, entityType string, id uint64) error {
	t.Helper()
	dao, err := quicbaassdk.NewDAO(emptySDKKVStore{}, entityType,
		func() *sdkNotFoundEntity { return &sdkNotFoundEntity{} })
	require.NoError(t, err)
	_, err = dao.Get(context.Background(), id)
	require.Error(t, err)
	require.True(t, quicbaassdk.IsDAONotFound(err), "SDK DAO Get of a missing ID: %v", err)
	return err
}

// pointerTo returns a pointer to a copy of err, as an error.
func pointerTo(t *testing.T, err error) error {
	t.Helper()
	p := reflect.New(reflect.TypeOf(err))
	p.Elem().Set(reflect.ValueOf(err))
	ptr, ok := p.Interface().(error)
	require.True(t, ok, "pointer to %T is not an error", err)
	return ptr
}

func TestIsNotFoundError_SDKDAONotFound(t *testing.T) {
	daoNotFound := sdkDAONotFound(t, "user", 7)

	assert.True(t, isNotFoundError(daoNotFound), "bare SDK DAO not-found")
	assert.True(t, isNotFoundError(pointerTo(t, daoNotFound)), "pointer SDK DAO not-found")
	assert.True(t, isNotFoundError(fmt.Errorf("get user: %w", daoNotFound)), "wrapped SDK DAO not-found")
	assert.False(t, isNotFoundError(fmt.Errorf("lookup: %w", errors.New("kv backend unavailable"))), "wrapped backend error")
	assert.False(t, isNotFoundError(nil))
}

func TestFinishPasskey_SDKDAONotFoundTakesTheAbsentUserPath(t *testing.T) {
	daoNotFound := sdkDAONotFound(t, "user", 7)
	for name, getErr := range map[string]error{
		"bare":    daoNotFound,
		"wrapped": fmt.Errorf("get user: %w", daoNotFound),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			token := h.claimTo(t)
			h.users.getErr = getErr

			bearer, err := h.svc.FinishPasskey(context.Background(), token,
				&quicbaassdk.FIDO2FinishRegistrationRequest{SessionID: "sess-1"})
			require.NoError(t, err)
			assert.Equal(t, "console-jwt", bearer)

			// The absent admin was created, in the operating tenant, with
			// the admin role.
			h.users.getErr = nil
			stored, err := h.users.Get(context.Background(), util.NewID([]byte(common.AdminUsername)))
			require.NoError(t, err)
			assert.Equal(t, testTenantID, stored.TenantID)
			require.Len(t, stored.Roles, 1)
			assert.Equal(t, common.ROLE_ADMIN, stored.Roles[0].Name)
		})
	}
}

func TestFinishPasskey_WrappedBackendFailureIsNotNotFound(t *testing.T) {
	h := newHarness(t)
	token := h.claimTo(t)
	h.users.getErr = fmt.Errorf("lookup: %w", errors.New("kv backend unavailable"))

	_, err := h.svc.FinishPasskey(context.Background(), token,
		&quicbaassdk.FIDO2FinishRegistrationRequest{SessionID: "sess-1"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "kv backend unavailable")
	assert.Zero(t, h.ceremony.finishCalls.Load(),
		"enrolment must not commit when the admin record could not be read")

	// No admin record was created.
	h.users.getErr = nil
	_, err = h.users.Get(context.Background(), util.NewID([]byte(common.AdminUsername)))
	assert.True(t, isNotFoundError(err), "no user may be created on a backend failure, got %v", err)
}
