package daemon

import (
	"context"

	"github.com/jeremyhahn/go-trusted-platform/pkg/eab"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenant"
	iammw "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware/iam"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// eabCallerTenant returns the authenticated caller's tenant for an EAB RPC.
// It reads the gRPC, QUIC and MCP token contexts and the mTLS identity
// (callerTenant) and, failing those, the REST IAM session the web service
// puts on the request context. The second result is false for an unbound
// caller (the Unix-socket operator or a SkipIAMValidation context).
func eabCallerTenant(ctx context.Context) (string, bool) {
	if caller, bound := callerTenant(ctx); bound {
		return caller, true
	}
	if session, ok := iammw.GetSessionFromContext(ctx); ok && session != nil {
		return session.TenantID(), true
	}
	return "", false
}

// admitEABCaller applies the unbound-caller rule before any store read or
// write: a caller with no tenant binding is admitted only with kernel peer
// credentials, so a refused caller cannot tell an unknown credential from an
// existing one, nor cause Validate to save a status change.
func admitEABCaller(ctx context.Context) error {
	if _, bound := eabCallerTenant(ctx); bound {
		return nil
	}
	return admitUnboundCaller(ctx)
}

// eabTenantScope is the EAB tenant rule. An unbound caller and the system
// tenant keep the requested tenant (an empty request means every tenant);
// scopeTenant first admits an unbound caller only with kernel peer
// credentials (admitUnboundCaller), so this pure rule never sees one without.
// A bound caller with no tenant is refused. Any other bound caller is scoped
// to its own tenant: an empty request becomes the caller's tenant, and a
// request for another tenant is refused. An empty systemTenantID makes no
// caller the system tenant.
func eabTenantScope(systemTenantID, caller string, bound bool, requested string) (string, error) {
	if !bound {
		return requested, nil
	}
	if caller == "" {
		return "", ErrIAMTenantForbidden{Requested: requested}
	}
	if tenant.IsSystemTenant(systemTenantID, caller) {
		return requested, nil
	}
	if requested == "" {
		return caller, nil
	}
	if requested != caller {
		return "", ErrIAMTenantForbidden{Requested: requested}
	}
	return caller, nil
}

// scopeEABTenant applies eabTenantScope to the authenticated caller of ctx
// and returns the tenant the call may act on. An unbound caller needs kernel
// peer credentials. A refusal is codes.PermissionDenied. The gRPC, QUIC and
// MCP EAB surfaces all scope through it, so an omitted tenant and the system
// tenant mean the same on every transport.
func scopeEABTenant(ctx context.Context, systemTenantID, requested string) (string, error) {
	caller, bound := eabCallerTenant(ctx)
	if !bound {
		if err := admitUnboundCaller(ctx); err != nil {
			return "", err
		}
	}
	scoped, err := eabTenantScope(systemTenantID, caller, bound, requested)
	if err != nil {
		return "", status.Error(codes.PermissionDenied, err.Error())
	}
	return scoped, nil
}

// ownedEABCredential refuses, before any mutation, a credential-ID call on
// a credential another tenant owns. An unbound caller with kernel peer
// credentials and the system tenant may act on any credential, so for them
// get is not called and the mutation reports the store's own error. An
// unbound caller without peer credentials is refused. A get error is
// returned as is, for the caller to map.
func ownedEABCredential(ctx context.Context, systemTenantID string, get func() (*eab.Credential, error)) error {
	caller, bound := eabCallerTenant(ctx)
	if !bound {
		return admitUnboundCaller(ctx)
	}
	if caller != "" && tenant.IsSystemTenant(systemTenantID, caller) {
		return nil
	}
	cred, err := get()
	if err != nil {
		return err
	}
	if cred == nil {
		return nil
	}
	_, err = scopeEABTenant(ctx, systemTenantID, cred.TenantID)
	return err
}

// scopeTenant is scopeEABTenant with the service's system tenant.
func (s *EABGRPCService) scopeTenant(ctx context.Context, requested string) (string, error) {
	return scopeEABTenant(ctx, s.systemTenantID, requested)
}

// authorizeCredential refuses, with codes.PermissionDenied, a credential
// owned by a tenant other than the authenticated caller's.
func (s *EABGRPCService) authorizeCredential(ctx context.Context, cred *eab.Credential) error {
	if cred == nil {
		return nil
	}
	_, err := s.scopeTenant(ctx, cred.TenantID)
	return err
}

// ownedCredential applies ownedEABCredential to credential id of the
// service's store, mapping a store error to its gRPC status.
func (s *EABGRPCService) ownedCredential(ctx context.Context, id uint64) error {
	var getErr error
	err := ownedEABCredential(ctx, s.systemTenantID, func() (*eab.Credential, error) {
		cred, err := s.service.Get(ctx, id)
		getErr = err
		return cred, err
	})
	if err != nil && getErr != nil {
		return eabErrorToStatus(getErr)
	}
	return err
}
