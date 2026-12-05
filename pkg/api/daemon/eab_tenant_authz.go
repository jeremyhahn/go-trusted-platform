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

// ownedCredential applies eabCredentialOwned to credential id of the
// service's store, mapping a store error to its gRPC status.
func (s *EABGRPCService) ownedCredential(ctx context.Context, id uint64) error {
	return eabCredentialOwned(ctx, s.service, s.systemTenantID, id, eabErrorToStatus)
}

// eabCredentialOwned is the per-credential tenant rule the gRPC and MCP EAB
// surfaces share: an unbound caller is admitted only with peer credentials,
// the system tenant is admitted without a store read, and any other caller
// must own the credential (scopeEABTenant) or gets codes.PermissionDenied.
// A store failure is returned through storeErr so each surface keeps its own
// error shape.
func eabCredentialOwned(ctx context.Context, svc EABServicer, systemTenantID string, id uint64, storeErr func(error) error) error {
	caller, bound := eabCallerTenant(ctx)
	if !bound {
		return admitUnboundCaller(ctx)
	}
	if caller != "" && tenant.IsSystemTenant(systemTenantID, caller) {
		return nil
	}
	cred, err := svc.Get(ctx, id)
	if err != nil {
		return storeErr(err)
	}
	if cred == nil {
		return nil
	}
	_, err = scopeEABTenant(ctx, systemTenantID, cred.TenantID)
	return err
}
