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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// fakeSharedGateway is a GatewayService holding VIPs in memory, with the
// NAT64 and perf answers set per test.
type fakeSharedGateway struct {
	platformv1.UnimplementedGatewayServiceServer

	vips     map[string]*platformv1.VIPStatus
	lastKey  string
	nat64    *platformv1.GetNAT64StatusResponse
	nat64Err error
	flowsReq *platformv1.GetPerfFlowsRequest
	bridge   string
	zone     *uint32
	perfErr  error
}

func newFakeSharedGateway() *fakeSharedGateway {
	return &fakeSharedGateway{vips: map[string]*platformv1.VIPStatus{}}
}

func fakeVIPKey(protocol, address string, port uint32) string {
	return fmt.Sprintf("%s|%s|%d", protocol, address, port)
}

func (f *fakeSharedGateway) AddVIP(_ context.Context, req *platformv1.AddVIPRequest) (*platformv1.AddVIPResponse, error) {
	cfg := req.GetVip()
	if cfg.GetAddress() == "not-an-ip" {
		return nil, status.Error(codes.InvalidArgument, "invalid VIP address")
	}
	key := fakeVIPKey(cfg.GetProtocol(), cfg.GetAddress(), cfg.GetPort())
	if _, ok := f.vips[key]; ok {
		return nil, status.Error(codes.AlreadyExists, "VIP already exists")
	}
	st := &platformv1.VIPStatus{Vip: cfg, CtZone: 7, GroupId: 42}
	for _, b := range cfg.GetBackends() {
		st.Backends = append(st.Backends, &platformv1.VIPBackendStatus{Backend: b, Healthy: true})
	}
	f.vips[key] = st
	return &platformv1.AddVIPResponse{Vip: st}, nil
}

func (f *fakeSharedGateway) lookup(protocol, address string, port uint32) (*platformv1.VIPStatus, error) {
	f.lastKey = fakeVIPKey(protocol, address, port)
	st, ok := f.vips[f.lastKey]
	if !ok {
		return nil, status.Error(codes.NotFound, "VIP not found")
	}
	return st, nil
}

func (f *fakeSharedGateway) GetVIP(_ context.Context, req *platformv1.GetVIPRequest) (*platformv1.GetVIPResponse, error) {
	st, err := f.lookup(req.GetProtocol(), req.GetAddress(), req.GetPort())
	if err != nil {
		return nil, err
	}
	return &platformv1.GetVIPResponse{Vip: st}, nil
}

func (f *fakeSharedGateway) ListVIPs(context.Context, *platformv1.ListVIPsRequest) (*platformv1.ListVIPsResponse, error) {
	out := &platformv1.ListVIPsResponse{}
	for _, v := range f.vips {
		out.Vips = append(out.Vips, v)
	}
	return out, nil
}

func (f *fakeSharedGateway) RemoveVIP(_ context.Context, req *platformv1.RemoveVIPRequest) (*platformv1.RemoveVIPResponse, error) {
	if _, err := f.lookup(req.GetProtocol(), req.GetAddress(), req.GetPort()); err != nil {
		return nil, err
	}
	delete(f.vips, f.lastKey)
	return &platformv1.RemoveVIPResponse{}, nil
}

func (f *fakeSharedGateway) SetVIPBackends(_ context.Context, req *platformv1.SetVIPBackendsRequest) (*platformv1.SetVIPBackendsResponse, error) {
	st, err := f.lookup(req.GetProtocol(), req.GetAddress(), req.GetPort())
	if err != nil {
		return nil, err
	}
	st.Vip.Backends = req.GetBackends()
	st.Backends = nil
	for _, b := range req.GetBackends() {
		st.Backends = append(st.Backends, &platformv1.VIPBackendStatus{Backend: b, Healthy: false})
	}
	return &platformv1.SetVIPBackendsResponse{Vip: st}, nil
}

func (f *fakeSharedGateway) GetLBStatus(context.Context, *platformv1.GetLBStatusRequest) (*platformv1.GetLBStatusResponse, error) {
	return &platformv1.GetLBStatusResponse{Status: &platformv1.LBStatus{
		Active: true, VipCount: uint32(len(f.vips)), HealthyBackends: 2, TotalBackends: 3,
	}}, nil
}

// passGuard stands in for the system tenant guard: it admits the request.
func passGuard(h http.Handler) http.Handler { return h }

type sharedTestRouter interface {
	RegisterRoutes(*mux.Router)
	SetSystemTenantGuard(func(http.Handler) http.Handler)
}

func newSharedTestMux(t *testing.T, build func(*logging.Logger, platformv1.GatewayServiceServer, response.HttpWriter) sharedTestRouter, svc platformv1.GatewayServiceServer, guard bool) *mux.Router {
	t.Helper()
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	writer := response.NewResponseWriter(logger, nil)
	r := build(logger, svc, writer)
	if guard {
		r.SetSystemTenantGuard(passGuard)
	}
	mr := mux.NewRouter()
	r.RegisterRoutes(mr)
	return mr
}

func buildLB(l *logging.Logger, s platformv1.GatewayServiceServer, w response.HttpWriter) sharedTestRouter {
	return NewLBRouter(l, s, w)
}

func newLBTestMux(t *testing.T, svc platformv1.GatewayServiceServer) *mux.Router {
	return newSharedTestMux(t, buildLB, svc, true)
}

func serveJSON(mr *mux.Router, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	var rdr io.Reader
	if body != "" {
		rdr = bytes.NewBufferString(body)
	}
	mr.ServeHTTP(rec, httptest.NewRequest(method, path, rdr))
	return rec
}

func decodePayload(t *testing.T, rec *httptest.ResponseRecorder, out any) {
	t.Helper()
	env := decodeIPAMEnvelope(t, rec)
	if err := json.Unmarshal(env.Payload, out); err != nil {
		t.Fatalf("decode payload: %v (payload=%s)", err, env.Payload)
	}
}

const addVIPBody = `{"address":"192.0.2.10","port":443,"protocol":"tcp","algorithm":"hash",` +
	`"backends":[{"address":"198.51.100.1","port":8443,"weight":2}]}`

func TestLBRouter_AddVIPAnswers201WithTheDaemonShape(t *testing.T) {
	mr := newLBTestMux(t, newFakeSharedGateway())
	rec := serveJSON(mr, http.MethodPost, "/sdn/gateway/lb/vips", addVIPBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body=%s)", rec.Code, rec.Body.String())
	}
	var got restapi.LBVIPResponse
	decodePayload(t, rec, &got)
	if got.Address != "192.0.2.10" || got.Port != 443 || got.Protocol != "tcp" ||
		got.Algorithm != "hash" || got.CTZone != 7 || got.GroupID != 42 {
		t.Fatalf("vip = %+v", got)
	}
	if len(got.Backends) != 1 || got.Backends[0].Backend.Port != 8443 ||
		got.Backends[0].Backend.Weight != 2 || !got.Backends[0].Healthy {
		t.Fatalf("backends = %+v", got.Backends)
	}
}

func TestLBRouter_AddVIPDuplicateAnswers409(t *testing.T) {
	mr := newLBTestMux(t, newFakeSharedGateway())
	serveJSON(mr, http.MethodPost, "/sdn/gateway/lb/vips", addVIPBody)
	rec := serveJSON(mr, http.MethodPost, "/sdn/gateway/lb/vips", addVIPBody)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409 (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestLBRouter_InvalidVIPAnswers400(t *testing.T) {
	mr := newLBTestMux(t, newFakeSharedGateway())
	for _, tc := range []struct{ name, method, path, body string }{
		{"invalid address", http.MethodPost, "/sdn/gateway/lb/vips", `{"address":"not-an-ip","port":80,"protocol":"tcp"}`},
		{"malformed body", http.MethodPost, "/sdn/gateway/lb/vips", `{`},
		{"port out of range in body", http.MethodPost, "/sdn/gateway/lb/vips", `{"address":"192.0.2.1","port":70000,"protocol":"tcp"}`},
		{"port zero in path", http.MethodGet, "/sdn/gateway/lb/vips/tcp/192.0.2.10/0", ""},
		{"port not a number", http.MethodDelete, "/sdn/gateway/lb/vips/tcp/192.0.2.10/https", ""},
		{"port out of range in path", http.MethodPut, "/sdn/gateway/lb/vips/tcp/192.0.2.10/65536/backends", `{"backends":[]}`},
		{"malformed backends body", http.MethodPut, "/sdn/gateway/lb/vips/tcp/192.0.2.10/443/backends", `{`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := serveJSON(mr, tc.method, tc.path, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 (body=%s)", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestLBRouter_UnknownVIPAnswers404(t *testing.T) {
	mr := newLBTestMux(t, newFakeSharedGateway())
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/sdn/gateway/lb/vips/tcp/192.0.2.99/443", ""},
		{http.MethodDelete, "/sdn/gateway/lb/vips/tcp/192.0.2.99/443", ""},
		{http.MethodPut, "/sdn/gateway/lb/vips/tcp/192.0.2.99/443/backends", `{"backends":[]}`},
	} {
		t.Run(tc.method, func(t *testing.T) {
			rec := serveJSON(mr, tc.method, tc.path, tc.body)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestLBRouter_ListGetSetRemove(t *testing.T) {
	mr := newLBTestMux(t, newFakeSharedGateway())
	serveJSON(mr, http.MethodPost, "/sdn/gateway/lb/vips", addVIPBody)

	rec := serveJSON(mr, http.MethodGet, "/sdn/gateway/lb/vips", "")
	var list restapi.LBVIPListResponse
	decodePayload(t, rec, &list)
	if rec.Code != http.StatusOK || list.Count != 1 || len(list.VIPs) != 1 || list.Timestamp.IsZero() {
		t.Fatalf("list = %d %+v", rec.Code, list)
	}

	rec = serveJSON(mr, http.MethodGet, "/sdn/gateway/lb/vips/tcp/192.0.2.10/443", "")
	var got restapi.LBVIPResponse
	decodePayload(t, rec, &got)
	if rec.Code != http.StatusOK || got.Address != "192.0.2.10" {
		t.Fatalf("get = %d %+v", rec.Code, got)
	}

	rec = serveJSON(mr, http.MethodPut, "/sdn/gateway/lb/vips/tcp/192.0.2.10/443/backends",
		`{"backends":[{"address":"198.51.100.2","port":80},{"address":"198.51.100.3","port":81}]}`)
	got = restapi.LBVIPResponse{}
	decodePayload(t, rec, &got)
	if rec.Code != http.StatusOK || len(got.Backends) != 2 || got.Backends[1].Backend.Address != "198.51.100.3" {
		t.Fatalf("set backends = %d %+v", rec.Code, got)
	}

	rec = serveJSON(mr, http.MethodDelete, "/sdn/gateway/lb/vips/tcp/192.0.2.10/443", "")
	var action restapi.GatewayActionResponse
	decodePayload(t, rec, &action)
	if rec.Code != http.StatusOK || !action.Success || action.Action != "remove" ||
		action.ResourceID != "tcp/192.0.2.10:443" {
		t.Fatalf("remove = %d %+v", rec.Code, action)
	}
	rec = serveJSON(mr, http.MethodGet, "/sdn/gateway/lb/vips/tcp/192.0.2.10/443", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get after remove = %d, want 404", rec.Code)
	}
}

// TestLBRouter_IPv6AddressInThePath proves an IPv6 VIP key reaches the
// service whole, with its colons raw or percent-encoded as the SDK sends
// them (encodeURIComponent).
func TestLBRouter_IPv6AddressInThePath(t *testing.T) {
	svc := newFakeSharedGateway()
	mr := newLBTestMux(t, svc)
	rec := serveJSON(mr, http.MethodPost, "/sdn/gateway/lb/vips",
		`{"address":"2001:db8::10","port":443,"protocol":"tcp","backends":[]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add = %d (body=%s)", rec.Code, rec.Body.String())
	}
	for _, path := range []string{
		"/sdn/gateway/lb/vips/tcp/2001:db8::10/443",
		"/sdn/gateway/lb/vips/tcp/2001%3Adb8%3A%3A10/443",
	} {
		t.Run(path, func(t *testing.T) {
			rec := serveJSON(mr, http.MethodGet, path, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("get = %d (body=%s)", rec.Code, rec.Body.String())
			}
			if want := fakeVIPKey("tcp", "2001:db8::10", 443); svc.lastKey != want {
				t.Fatalf("service key = %q, want %q", svc.lastKey, want)
			}
		})
	}
	rec = serveJSON(mr, http.MethodDelete, "/sdn/gateway/lb/vips/tcp/2001%3Adb8%3A%3A10/443", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("remove = %d (body=%s)", rec.Code, rec.Body.String())
	}
}

func TestLBRouter_Status(t *testing.T) {
	mr := newLBTestMux(t, newFakeSharedGateway())
	rec := serveJSON(mr, http.MethodGet, "/sdn/gateway/lb/status", "")
	var st restapi.LBStatusResponse
	decodePayload(t, rec, &st)
	if rec.Code != http.StatusOK || !st.Active || st.HealthyBackends != 2 || st.TotalBackends != 3 || st.Timestamp.IsZero() {
		t.Fatalf("status = %d %+v", rec.Code, st)
	}
}

// lbRoutes are the six load balancer routes, for the 503 and guard tests.
var lbRoutes = []struct{ method, path string }{
	{http.MethodPost, "/sdn/gateway/lb/vips"},
	{http.MethodGet, "/sdn/gateway/lb/vips"},
	{http.MethodGet, "/sdn/gateway/lb/vips/tcp/192.0.2.10/443"},
	{http.MethodDelete, "/sdn/gateway/lb/vips/tcp/192.0.2.10/443"},
	{http.MethodPut, "/sdn/gateway/lb/vips/tcp/192.0.2.10/443/backends"},
	{http.MethodGet, "/sdn/gateway/lb/status"},
}

func TestLBRouter_NotConfiguredAnswers503(t *testing.T) {
	for name, svc := range map[string]platformv1.GatewayServiceServer{
		"no gateway service": nil,
		"no load balancer":   &unavailableGateway{},
	} {
		mr := newLBTestMux(t, svc)
		for _, route := range lbRoutes {
			t.Run(name+" "+route.method+" "+route.path, func(t *testing.T) {
				rec := serveJSON(mr, route.method, route.path, `{"backends":[]}`)
				if rec.Code != http.StatusServiceUnavailable {
					t.Fatalf("status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
				}
			})
		}
	}
}

func TestLBRouter_WithoutTheSystemTenantGuardAnswers403(t *testing.T) {
	mr := newSharedTestMux(t, buildLB, newFakeSharedGateway(), false)
	for _, route := range lbRoutes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			rec := serveJSON(mr, route.method, route.path, addVIPBody)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
		})
	}
}

// unavailableGateway answers Unavailable from every shared-gateway call, as
// the daemon does when no load balancer, NAT64 or perf backend is wired.
type unavailableGateway struct {
	platformv1.UnimplementedGatewayServiceServer
}

var errNotConfigured = status.Error(codes.Unavailable, "not configured")

func (unavailableGateway) AddVIP(context.Context, *platformv1.AddVIPRequest) (*platformv1.AddVIPResponse, error) {
	return nil, errNotConfigured
}
func (unavailableGateway) GetVIP(context.Context, *platformv1.GetVIPRequest) (*platformv1.GetVIPResponse, error) {
	return nil, errNotConfigured
}
func (unavailableGateway) ListVIPs(context.Context, *platformv1.ListVIPsRequest) (*platformv1.ListVIPsResponse, error) {
	return nil, errNotConfigured
}
func (unavailableGateway) RemoveVIP(context.Context, *platformv1.RemoveVIPRequest) (*platformv1.RemoveVIPResponse, error) {
	return nil, errNotConfigured
}
func (unavailableGateway) SetVIPBackends(context.Context, *platformv1.SetVIPBackendsRequest) (*platformv1.SetVIPBackendsResponse, error) {
	return nil, errNotConfigured
}
func (unavailableGateway) GetLBStatus(context.Context, *platformv1.GetLBStatusRequest) (*platformv1.GetLBStatusResponse, error) {
	return nil, errNotConfigured
}
func (unavailableGateway) GetNAT64Status(context.Context, *platformv1.GetNAT64StatusRequest) (*platformv1.GetNAT64StatusResponse, error) {
	return nil, errNotConfigured
}
func (unavailableGateway) GetPerfFlows(context.Context, *platformv1.GetPerfFlowsRequest) (*platformv1.GetPerfFlowsResponse, error) {
	return nil, errNotConfigured
}
func (unavailableGateway) GetPerfDatapath(context.Context, *platformv1.GetPerfDatapathRequest) (*platformv1.GetPerfDatapathResponse, error) {
	return nil, errNotConfigured
}
func (unavailableGateway) GetPerfConntrack(context.Context, *platformv1.GetPerfConntrackRequest) (*platformv1.GetPerfConntrackResponse, error) {
	return nil, errNotConfigured
}
