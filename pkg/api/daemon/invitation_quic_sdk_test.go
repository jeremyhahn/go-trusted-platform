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

package daemon

import (
	"testing"

	"google.golang.org/grpc"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// connectInvitationQUIC serves server through the daemon's QUIC handler,
// which authorizes each invitation sub-opcode with the scope its gRPC method
// requires, and connects the SDK's QUIC adapter as a caller holding scopes.
func connectInvitationQUIC(t *testing.T, server platformv1.InvitationServiceServer, scopes ...string) grpc.ClientConnInterface {
	t.Helper()
	// The caller is bound to the tenant the parity requests name (#2009).
	// Its subject is the verified user the requests name as inviter/revoker.
	validator := &quicScopeValidator{scopes: scopes, tenant: "tenant-1", subject: "99"}
	handler, err := NewQUICServiceHandler(logging.DefaultLogger(),
		WithQUICAuthMiddleware(quic.NewAuthMiddleware(quic.WithQUICTokenValidator(validator))))
	if err != nil {
		t.Fatalf("NewQUICServiceHandler: %v", err)
	}
	handler.SetInvitationServer(server)
	bundle := testutil.GenerateTestTLSBundle(t)
	return newPhase35QUICClient(t, handler, bundle, platform.WithBearerToken("operator-token")).Connection()
}

// TestSDKQUIC_InvitationMethods drives every InvitationService method
// through the SDK's QUIC adapter and the daemon's OpIAMCategory handler.
func TestSDKQUIC_InvitationMethods(t *testing.T) {
	testSDKInvitationMethods(t, "QUIC", connectInvitationQUIC)
}

// TestSDKQUIC_InvitationMethodsRefuse checks the QUIC path refuses a missing
// scope and a missing invitation with the codes gRPC gives.
func TestSDKQUIC_InvitationMethodsRefuse(t *testing.T) {
	testSDKInvitationRefusesScope(t, "QUIC", connectInvitationQUIC)
	testSDKInvitationRefusesNotFound(t, "QUIC", connectInvitationQUIC)
}
