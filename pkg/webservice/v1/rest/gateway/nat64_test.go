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

package gateway

import (
	"context"
	"net/http"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func (f *fakeSharedGateway) GetNAT64Status(context.Context, *platformv1.GetNAT64StatusRequest) (*platformv1.GetNAT64StatusResponse, error) {
	if f.nat64Err != nil {
		return nil, f.nat64Err
	}
	return f.nat64, nil
}

func buildNAT64(l *logging.Logger, s platformv1.GatewayServiceServer, w response.HttpWriter) sharedTestRouter {
	return NewNAT64Router(l, s, w)
}

const nat64StatusPath = "/sdn/gateway/nat64/status"

func TestNAT64Router_StatusHasTheDaemonShape(t *testing.T) {
	reconciled := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	svc := newFakeSharedGateway()
	svc.nat64 = &platformv1.GetNAT64StatusResponse{Status: &platformv1.NAT64Status{
		Active: true, InstancePresent: true, Prefix: "64:ff9b::/96", Instance: "gtp-nat64",
		Sessions: 12, Pool4Used: 3, ModuleVersion: "4.1.13", FlowCount: 5,
		LastReconcile: timestamppb.New(reconciled), LastError: "",
	}}
	mr := newSharedTestMux(t, buildNAT64, svc, true)
	rec := serveJSON(mr, http.MethodGet, nat64StatusPath, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (body=%s)", rec.Code, rec.Body.String())
	}
	var got restapi.NAT64StatusResponse
	decodePayload(t, rec, &got)
	if !got.Active || !got.InstancePresent || got.Prefix != "64:ff9b::/96" || got.Instance != "gtp-nat64" ||
		got.Sessions != 12 || got.Pool4Used != 3 || got.ModuleVersion != "4.1.13" || got.FlowCount != 5 ||
		!got.LastReconcile.Equal(reconciled) || got.Timestamp.IsZero() {
		t.Fatalf("nat64 = %+v", got)
	}
}

func TestNAT64Router_ErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		name string
		svc  platformv1.GatewayServiceServer
		want int
	}{
		{"no gateway service", nil, http.StatusServiceUnavailable},
		{"no translator", &unavailableGateway{}, http.StatusServiceUnavailable},
		{"module missing", &fakeSharedGateway{nat64Err: status.Error(codes.FailedPrecondition, "jool missing")}, http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mr := newSharedTestMux(t, buildNAT64, tc.svc, true)
			rec := serveJSON(mr, http.MethodGet, nat64StatusPath, "")
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestNAT64Router_WithoutTheSystemTenantGuardAnswers403(t *testing.T) {
	mr := newSharedTestMux(t, buildNAT64, newFakeSharedGateway(), false)
	if rec := serveJSON(mr, http.MethodGet, nat64StatusPath, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}
