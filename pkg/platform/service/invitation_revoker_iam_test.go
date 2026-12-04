package service

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// fakeRevokerVerifier stands in for IAM: it knows the users in known.
type fakeRevokerVerifier struct {
	known  map[uint64]bool
	err    error
	tenant string
	calls  int
}

func (f *fakeRevokerVerifier) KnownUser(_ context.Context, tenantID string, userID uint64) (bool, error) {
	f.calls++
	f.tenant = tenantID
	if f.err != nil {
		return false, f.err
	}
	return f.known[userID], nil
}

func pendingRevokeInvitation(id uint64) *entities.Invitation {
	return &entities.Invitation{
		ID:       id,
		Token:    "some-token",
		TenantID: "tenant-123",
		Email:    "user@example.com",
		Role:     "member",
		Status:   entities.InvitationStatusPending,
	}
}

// An IAM-only admin (the /init admin, an IAM system administrator) is not
// in the platform-local user store, yet revokes: IAM verifies the revoker.
func TestInvitationService_Revoke_IAMOnlyAdminRevokes(t *testing.T) {
	ctx := context.Background()
	mockInvDAO := new(MockInvitationDAO)
	mockUserDAO := new(MockUserDAO)
	inv := pendingRevokeInvitation(1)
	mockInvDAO.On("Get", ctx, uint64(1)).Return(inv, nil)
	mockInvDAO.On("Save", ctx, mock.Anything).Return(nil)

	service := NewInvitationService(logging.NewLogger(slog.LevelWarn, os.Stderr), mockInvDAO, mockUserDAO)
	verifier := &fakeRevokerVerifier{known: map[uint64]bool{7: true}}
	service.SetRevokerVerifier(verifier)

	require.NoError(t, service.Revoke(ctx, 1, 7))
	assert.Equal(t, entities.InvitationStatusRevoked, inv.Status)
	assert.Equal(t, "tenant-123", verifier.tenant)
	mockUserDAO.AssertNotCalled(t, "Get", mock.Anything, mock.Anything)
}

func TestInvitationService_Revoke_IAMUnknownRevokerRefused(t *testing.T) {
	ctx := context.Background()
	mockInvDAO := new(MockInvitationDAO)
	inv := pendingRevokeInvitation(1)
	mockInvDAO.On("Get", ctx, uint64(1)).Return(inv, nil)

	service := NewInvitationService(logging.NewLogger(slog.LevelWarn, os.Stderr), mockInvDAO, new(MockUserDAO))
	service.SetRevokerVerifier(&fakeRevokerVerifier{known: map[uint64]bool{}})

	err := service.Revoke(ctx, 1, 99)
	var invalid ErrInvalidInvitation
	require.True(t, errors.As(err, &invalid), "err %v", err)
	assert.Contains(t, invalid.Reason, "revoker")
	assert.Equal(t, entities.InvitationStatusPending, inv.Status)
	mockInvDAO.AssertNotCalled(t, "Save", mock.Anything, mock.Anything)
}

// An IAM outage is a retryable failure, not an unknown revoker.
func TestInvitationService_Revoke_IAMLookupFailureIsNotUnknown(t *testing.T) {
	ctx := context.Background()
	mockInvDAO := new(MockInvitationDAO)
	inv := pendingRevokeInvitation(1)
	mockInvDAO.On("Get", ctx, uint64(1)).Return(inv, nil)
	cause := errors.New("iam unavailable")

	service := NewInvitationService(logging.NewLogger(slog.LevelWarn, os.Stderr), mockInvDAO, new(MockUserDAO))
	service.SetRevokerVerifier(&fakeRevokerVerifier{err: cause})

	err := service.Revoke(ctx, 1, 7)
	require.ErrorIs(t, err, cause)
	var invalid ErrInvalidInvitation
	assert.False(t, errors.As(err, &invalid))
	mockInvDAO.AssertNotCalled(t, "Save", mock.Anything, mock.Anything)
}
