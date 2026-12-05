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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func (f *fakeSharedGateway) GetPerfFlows(_ context.Context, req *platformv1.GetPerfFlowsRequest) (*platformv1.GetPerfFlowsResponse, error) {
	f.flowsReq = req
	if f.perfErr != nil {
		return nil, f.perfErr
	}
	if req.GetCount() > 100000 {
		return nil, status.Error(codes.InvalidArgument, "count must be 1-100000")
	}
	return &platformv1.GetPerfFlowsResponse{
		Installed: req.GetCount(), DurationNs: 2_000_000, FlowsPerSecond: 500000,
		Batched: req.GetBatch(), Bridge: "br-int",
	}, nil
}

func (f *fakeSharedGateway) GetPerfDatapath(_ context.Context, req *platformv1.GetPerfDatapathRequest) (*platformv1.GetPerfDatapathResponse, error) {
	f.bridge = req.GetBridge()
	if f.perfErr != nil {
		return nil, f.perfErr
	}
	return &platformv1.GetPerfDatapathResponse{
		Hits: 10, Misses: 2, Lost: 1, OffloadedFlowCount: 4, HwOffloadEnabled: true,
		DatapathType: "system", Bridge: "br-int",
	}, nil
}

func (f *fakeSharedGateway) GetPerfConntrack(_ context.Context, req *platformv1.GetPerfConntrackRequest) (*platformv1.GetPerfConntrackResponse, error) {
	f.zone = req.Zone
	if f.perfErr != nil {
		return nil, f.perfErr
	}
	return &platformv1.GetPerfConntrackResponse{TotalEntries: 9, PerZone: map[uint32]uint64{0: 4, 7: 5}}, nil
}

func buildPerf(l *logging.Logger, s platformv1.GatewayServiceServer, w response.HttpWriter) sharedTestRouter {
	return NewPerfRouter(l, s, w)
}

func TestPerfRouter_FlowsPassesTheRequestAndAnswersTheDaemonShape(t *testing.T) {
	svc := newFakeSharedGateway()
	mr := newSharedTestMux(t, buildPerf, svc, true)
	rec := serveJSON(mr, http.MethodPost, "/sdn/gateway/perf/flows", `{"count":1000,"batch":true,"bridge":"br-int"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d (body=%s)", rec.Code, rec.Body.String())
	}
	if svc.flowsReq.GetCount() != 1000 || !svc.flowsReq.GetBatch() || svc.flowsReq.GetBridge() != "br-int" {
		t.Fatalf("service request = %+v", svc.flowsReq)
	}
	var got restapi.PerfFlowsResponse
	decodePayload(t, rec, &got)
	if got.Installed != 1000 || got.DurationNs != 2_000_000 || got.FlowsPerSecond != 500000 || !got.Batched || got.Bridge != "br-int" {
		t.Fatalf("flows = %+v", got)
	}
}

func TestPerfRouter_FlowsIsAPostOnly(t *testing.T) {
	svc := newFakeSharedGateway()
	mr := newSharedTestMux(t, buildPerf, svc, true)
	rec := serveJSON(mr, http.MethodGet, "/sdn/gateway/perf/flows", "")
	if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
		t.Fatalf("GET flows = %d, want 405 or 404", rec.Code)
	}
	if svc.flowsReq != nil {
		t.Fatal("a GET ran the flow measurement")
	}
}

func TestPerfRouter_InvalidRequestsAnswer400(t *testing.T) {
	mr := newSharedTestMux(t, buildPerf, newFakeSharedGateway(), true)
	for _, tc := range []struct{ name, method, path, body string }{
		{"malformed flows body", http.MethodPost, "/sdn/gateway/perf/flows", `{`},
		{"count over the limit", http.MethodPost, "/sdn/gateway/perf/flows", `{"count":100001}`},
		{"zone not a number", http.MethodGet, "/sdn/gateway/perf/conntrack?zone=abc", ""},
		{"zone over uint16", http.MethodGet, "/sdn/gateway/perf/conntrack?zone=65536", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rec := serveJSON(mr, tc.method, tc.path, tc.body); rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestPerfRouter_Datapath(t *testing.T) {
	svc := newFakeSharedGateway()
	mr := newSharedTestMux(t, buildPerf, svc, true)
	rec := serveJSON(mr, http.MethodGet, "/sdn/gateway/perf/datapath?bridge=br-ex", "")
	if rec.Code != http.StatusOK || svc.bridge != "br-ex" {
		t.Fatalf("status = %d bridge = %q (body=%s)", rec.Code, svc.bridge, rec.Body.String())
	}
	var got restapi.PerfDatapathResponse
	decodePayload(t, rec, &got)
	if got.Hits != 10 || got.Misses != 2 || got.Lost != 1 || got.OffloadedFlowCount != 4 ||
		!got.HWOffloadEnabled || got.DatapathType != "system" || got.Bridge != "br-int" {
		t.Fatalf("datapath = %+v", got)
	}
}

func TestPerfRouter_ConntrackZoneFilter(t *testing.T) {
	svc := newFakeSharedGateway()
	mr := newSharedTestMux(t, buildPerf, svc, true)

	rec := serveJSON(mr, http.MethodGet, "/sdn/gateway/perf/conntrack", "")
	if rec.Code != http.StatusOK || svc.zone != nil {
		t.Fatalf("no zone: status = %d zone = %v", rec.Code, svc.zone)
	}
	var got restapi.PerfConntrackResponse
	decodePayload(t, rec, &got)
	if got.TotalEntries != 9 || got.PerZone[7] != 5 || got.PerZone[0] != 4 {
		t.Fatalf("conntrack = %+v", got)
	}

	rec = serveJSON(mr, http.MethodGet, "/sdn/gateway/perf/conntrack?zone=0", "")
	if rec.Code != http.StatusOK || svc.zone == nil || *svc.zone != 0 {
		t.Fatalf("zone=0: status = %d zone = %v", rec.Code, svc.zone)
	}
}

var perfRoutes = []struct{ method, path string }{
	{http.MethodPost, "/sdn/gateway/perf/flows"},
	{http.MethodGet, "/sdn/gateway/perf/datapath"},
	{http.MethodGet, "/sdn/gateway/perf/conntrack"},
}

func TestPerfRouter_NotConfiguredAnswers503(t *testing.T) {
	for name, svc := range map[string]platformv1.GatewayServiceServer{
		"no gateway service": nil,
		"no perf backend":    &unavailableGateway{},
	} {
		mr := newSharedTestMux(t, buildPerf, svc, true)
		for _, route := range perfRoutes {
			t.Run(name+" "+route.method+" "+route.path, func(t *testing.T) {
				rec := serveJSON(mr, route.method, route.path, `{"count":10}`)
				if rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
				}
			})
		}
	}
}

func TestPerfRouter_WithoutTheSystemTenantGuardAnswers403(t *testing.T) {
	svc := newFakeSharedGateway()
	mr := newSharedTestMux(t, buildPerf, svc, false)
	for _, route := range perfRoutes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			if rec := serveJSON(mr, route.method, route.path, `{"count":10}`); rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
		})
	}
	if svc.flowsReq != nil {
		t.Fatal("the flow measurement ran without the system tenant guard")
	}
}
