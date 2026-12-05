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

package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	collisionVictimID = "victim-id"
	collisionOtherID  = "other-id"
)

func TestCheckNaturalKey(t *testing.T) {
	require.NoError(t, checkNaturalKey(entityTypeBridge, "br-1", "br-1"))

	err := checkNaturalKey(entityTypeBridge, "br-1", "br-2")
	var collision ErrNaturalKeyCollision
	require.True(t, errors.As(err, &collision))
	assert.Equal(t, entityTypeBridge, collision.EntityType)
	assert.Equal(t, "br-1", collision.RequestedID)
	assert.Equal(t, "br-2", collision.StoredID)
}

// seedCollision stores an entity whose ID is collisionOtherID under the hash
// of collisionVictimID, as a hash collision between the two IDs would.
func seedCollision(t *testing.T, mock *quicbaas.MockStorage, entityType string, entity any) []byte {
	t.Helper()
	data, err := json.Marshal(entity)
	require.NoError(t, err)
	mock.SetData(entityType, hashString(collisionVictimID), data)
	return data
}

func requireCollision(t *testing.T, err error, entityType string) {
	t.Helper()
	var collision ErrNaturalKeyCollision
	require.Truef(t, errors.As(err, &collision), "want ErrNaturalKeyCollision, got %v", err)
	assert.Equal(t, entityType, collision.EntityType)
	assert.Equal(t, collisionVictimID, collision.RequestedID)
	assert.Equal(t, collisionOtherID, collision.StoredID)
}

func requireStoredUnchanged(t *testing.T, mock *quicbaas.MockStorage, entityType string, want []byte) {
	t.Helper()
	all := mock.GetAllData(entityType)
	require.Len(t, all, 1)
	assert.Equal(t, want, all[hashString(collisionVictimID)])
}

func TestDAOs_NaturalKeyCollisionIsDetected(t *testing.T) {
	ctx := context.Background()

	t.Run("bridge", func(t *testing.T) {
		dao, mock := setupMockBridgeDAO(t)
		stored := seedCollision(t, mock, entityTypeBridge,
			&BridgeState{ID: collisionOtherID, Name: "other", Version: 1})

		_, err := dao.Get(ctx, collisionVictimID)
		requireCollision(t, err, entityTypeBridge)

		err = dao.Update(ctx, collisionVictimID, &BridgeState{Name: "changed"}, 1)
		requireCollision(t, err, entityTypeBridge)
		requireStoredUnchanged(t, mock, entityTypeBridge, stored)

		err = dao.Delete(ctx, collisionVictimID, 1)
		requireCollision(t, err, entityTypeBridge)
		requireStoredUnchanged(t, mock, entityTypeBridge, stored)

		exists, err := dao.Exists(ctx, collisionVictimID)
		requireCollision(t, err, entityTypeBridge)
		assert.False(t, exists)

		err = dao.Create(ctx, &BridgeState{ID: collisionVictimID, Name: "victim"})
		requireCollision(t, err, entityTypeBridge)
		requireStoredUnchanged(t, mock, entityTypeBridge, stored)
	})

	t.Run("port", func(t *testing.T) {
		dao, mock := setupMockPortDAO(t)
		stored := seedCollision(t, mock, entityTypePort,
			&PortState{ID: collisionOtherID, BridgeID: "br-1", Name: "other", Version: 1})

		_, err := dao.Get(ctx, collisionVictimID)
		requireCollision(t, err, entityTypePort)

		err = dao.Update(ctx, collisionVictimID, &PortState{BridgeID: "br-1", Name: "changed"}, 1)
		requireCollision(t, err, entityTypePort)
		requireStoredUnchanged(t, mock, entityTypePort, stored)

		err = dao.Delete(ctx, collisionVictimID, 1)
		requireCollision(t, err, entityTypePort)
		requireStoredUnchanged(t, mock, entityTypePort, stored)

		exists, err := dao.Exists(ctx, collisionVictimID)
		requireCollision(t, err, entityTypePort)
		assert.False(t, exists)

		err = dao.Create(ctx, &PortState{ID: collisionVictimID, BridgeID: "br-1", Name: "victim"})
		requireCollision(t, err, entityTypePort)
		requireStoredUnchanged(t, mock, entityTypePort, stored)
	})

	t.Run("flow", func(t *testing.T) {
		dao, mock := setupMockFlowDAO(t)
		stored := seedCollision(t, mock, entityTypeFlow,
			&FlowState{ID: collisionOtherID, BridgeID: "br-1", Version: 1})

		// The same bridge ID, so only the natural-key check can refuse.
		_, err := dao.Get(ctx, "br-1", collisionVictimID)
		requireCollision(t, err, entityTypeFlow)

		err = dao.Update(ctx, "br-1", collisionVictimID, &FlowState{BridgeID: "br-1"}, 1)
		requireCollision(t, err, entityTypeFlow)
		requireStoredUnchanged(t, mock, entityTypeFlow, stored)

		err = dao.Delete(ctx, "br-1", collisionVictimID, 1)
		requireCollision(t, err, entityTypeFlow)
		requireStoredUnchanged(t, mock, entityTypeFlow, stored)

		exists, err := dao.Exists(ctx, "br-1", collisionVictimID)
		requireCollision(t, err, entityTypeFlow)
		assert.False(t, exists)

		err = dao.Create(ctx, &FlowState{ID: collisionVictimID, BridgeID: "br-1"})
		requireCollision(t, err, entityTypeFlow)
		requireStoredUnchanged(t, mock, entityTypeFlow, stored)
	})
}
