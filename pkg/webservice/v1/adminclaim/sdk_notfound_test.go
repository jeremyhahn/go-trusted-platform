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

package adminclaim

import (
	"context"
	"errors"
	"fmt"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The go-quicbaas SDK DAO answers a missing record with the qrdb DAO
// not-found error. Only the quicbaassdk.IsDAONotFound branch of
// isNotFoundError recognises it, so these tests feed exactly that error.

func TestIsNotFoundError_SDKDAONotFound(t *testing.T) {
	daoNotFound := qrdbsdk.DAONotFoundError{EntityType: "user", ID: 7}
	require.True(t, quicbaassdk.IsDAONotFound(daoNotFound))

	assert.True(t, isNotFoundError(daoNotFound), "bare SDK DAO not-found")
	assert.True(t, isNotFoundError(&daoNotFound), "pointer SDK DAO not-found")
	assert.True(t, isNotFoundError(fmt.Errorf("get user: %w", daoNotFound)), "wrapped SDK DAO not-found")
	assert.False(t, isNotFoundError(fmt.Errorf("lookup: %w", errors.New("kv backend unavailable"))), "wrapped backend error")
	assert.False(t, isNotFoundError(nil))
}

func TestFinishPasskey_SDKDAONotFoundTakesTheAbsentUserPath(t *testing.T) {
	daoNotFound := qrdbsdk.DAONotFoundError{EntityType: "user", ID: 7}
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
