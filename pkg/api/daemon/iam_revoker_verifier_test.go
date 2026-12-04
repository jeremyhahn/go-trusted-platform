package daemon

import (
	"context"
	"errors"
	"testing"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
)

// fakeRevokerIAMClient holds IAM users by tenant and user id.
type fakeRevokerIAMClient struct {
	restiam.IAMClient
	users map[string]map[string]*iamsdk.User
	err   error
	asked []string
}

func (f *fakeRevokerIAMClient) GetUser(_ context.Context, tenantID, userID string) (*iamsdk.User, error) {
	f.asked = append(f.asked, tenantID)
	if f.err != nil {
		return nil, f.err
	}
	if user, ok := f.users[tenantID][userID]; ok {
		return user, nil
	}
	return nil, sdkerrors.NewNotFound("iam.GetUser", userID)
}

func TestIAMRevokerVerifier_KnowsIAMUserInInvitationTenant(t *testing.T) {
	client := &fakeRevokerIAMClient{users: map[string]map[string]*iamsdk.User{
		"tenant-1": {"7": {ID: "7"}},
	}}
	known, err := newIAMInviterResolver(client, "system").KnownUser(context.Background(), "tenant-1", 7)
	require.NoError(t, err)
	assert.True(t, known)
	assert.Equal(t, []string{"tenant-1"}, client.asked)
}

// The /init admin and IAM-only system administrators live in the platform
// tenant: a revoker found there is known.
func TestIAMRevokerVerifier_KnowsPlatformTenantAdmin(t *testing.T) {
	client := &fakeRevokerIAMClient{users: map[string]map[string]*iamsdk.User{
		"system": {"1": {ID: "1"}},
	}}
	known, err := newIAMInviterResolver(client, "system").KnownUser(context.Background(), "tenant-1", 1)
	require.NoError(t, err)
	assert.True(t, known)
	assert.Equal(t, []string{"tenant-1", "system"}, client.asked)
}

func TestIAMRevokerVerifier_UnknownUser(t *testing.T) {
	client := &fakeRevokerIAMClient{}
	known, err := newIAMInviterResolver(client, "system").KnownUser(context.Background(), "system", 99)
	require.NoError(t, err)
	assert.False(t, known)
	assert.Equal(t, []string{"system"}, client.asked, "the platform tenant is asked once")
}

func TestIAMRevokerVerifier_OtherErrorIsReturned(t *testing.T) {
	cause := errors.New("iam down")
	client := &fakeRevokerIAMClient{err: cause}
	known, err := newIAMInviterResolver(client, "system").KnownUser(context.Background(), "tenant-1", 7)
	require.ErrorIs(t, err, cause)
	assert.False(t, known)
}
