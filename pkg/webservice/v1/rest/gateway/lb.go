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
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/mux"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// lbBasePath is the web service prefix of the gateway load balancer. It
// matches the daemon transport (pkg/api/rest registerLBRoutes) under
// /api/v1, so the SDK reaches both with one path (#2052).
const lbBasePath = "/sdn/gateway/lb"

// prefixed registers routes under base on the parent router itself. A
// PathPrefix subrouter would add a bare prefix route the route walk lists.
type prefixed struct {
	router *mux.Router
	base   string
}

func (p prefixed) Handle(path string, h http.Handler) *mux.Route {
	return p.router.Handle(p.base+path, h)
}

// sharedGateway is the common part of the load balancer, NAT64 and perf
// sub-routers: the in-process GatewayService, the response writer and the
// system tenant guard. These controls act on one shared gateway whose keys
// carry no tenant, so behind the admin gate only the system tenant reaches
// them; with no guard set every route answers 403 (fail closed).
type sharedGateway struct {
	logger       *logging.Logger
	server       platformv1.GatewayServiceServer
	respWriter   response.HttpWriter
	systemTenant func(http.Handler) http.Handler
}

// SetSystemTenantGuard sets the guard that admits only the system tenant.
func (g *sharedGateway) SetSystemTenantGuard(guard func(http.Handler) http.Handler) {
	g.systemTenant = guard
}

// systemOnly wraps h in the system tenant guard, failing closed when no
// guard is set.
func (g *sharedGateway) systemOnly(h http.HandlerFunc) http.Handler {
	if g.systemTenant == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		})
	}
	return g.systemTenant(h)
}

// ensure answers 503 when no gateway service is wired.
func (g *sharedGateway) ensure(w http.ResponseWriter, req *http.Request) bool {
	if g.server == nil {
		protorest.WriteError(w, req, g.respWriter, &protorest.ErrServiceUnavailable{Service: "gateway"})
		return false
	}
	return true
}

// LBRouter serves the gateway load balancer VIPs under /sdn/gateway/lb with
// the pkg/api/rest wire types (LBVIPRequest, LBVIPResponse, ...).
type LBRouter struct {
	sharedGateway
}

// NewLBRouter creates the load balancer router.
func NewLBRouter(
	logger *logging.Logger,
	server platformv1.GatewayServiceServer,
	respWriter response.HttpWriter,
) *LBRouter {
	return &LBRouter{sharedGateway{logger: logger, server: server, respWriter: respWriter}}
}

// RegisterRoutes mounts the load balancer routes:
//
//	POST   /sdn/gateway/lb/vips                                     - AddVIP (201)
//	GET    /sdn/gateway/lb/vips                                     - ListVIPs
//	GET    /sdn/gateway/lb/vips/{protocol}/{address}/{port}          - GetVIP
//	DELETE /sdn/gateway/lb/vips/{protocol}/{address}/{port}          - RemoveVIP
//	PUT    /sdn/gateway/lb/vips/{protocol}/{address}/{port}/backends - SetVIPBackends
//	GET    /sdn/gateway/lb/status                                   - GetLBStatus
func (r *LBRouter) RegisterRoutes(parent *mux.Router) {
	sr := prefixed{router: parent, base: lbBasePath}
	sr.Handle("/vips", r.systemOnly(r.addVIP)).Methods(http.MethodPost)
	sr.Handle("/vips", r.systemOnly(r.listVIPs)).Methods(http.MethodGet)
	sr.Handle("/vips/{protocol}/{address}/{port}", r.systemOnly(r.getVIP)).Methods(http.MethodGet)
	sr.Handle("/vips/{protocol}/{address}/{port}", r.systemOnly(r.removeVIP)).Methods(http.MethodDelete)
	sr.Handle("/vips/{protocol}/{address}/{port}/backends", r.systemOnly(r.setVIPBackends)).Methods(http.MethodPut)
	sr.Handle("/status", r.systemOnly(r.getLBStatus)).Methods(http.MethodGet)
}

// vipKey reads a VIP key from the route, as the daemon's vipVars does: the
// port must be 1-65535. mux matches the decoded path, so an IPv6 address
// arrives whole whether or not the client percent-encoded its colons.
func vipKey(req *http.Request) (protocol, address string, port uint32, err error) {
	vars := mux.Vars(req)
	p, parseErr := strconv.ParseUint(vars["port"], 10, 16)
	if parseErr != nil || p == 0 {
		return "", "", 0, restapi.ErrLBInvalidVIP{Reason: "port must be 1-65535"}
	}
	return vars["protocol"], vars["address"], uint32(p), nil
}

func lbBackendsToProto(in []restapi.LBBackend) []*platformv1.VIPBackend {
	out := make([]*platformv1.VIPBackend, 0, len(in))
	for _, b := range in {
		out = append(out, &platformv1.VIPBackend{
			Address: b.Address,
			Port:    uint32(b.Port),
			Weight:  uint32(b.Weight),
		})
	}
	return out
}

func lbBackendFromProto(b *platformv1.VIPBackend) restapi.LBBackend {
	return restapi.LBBackend{
		Address: b.GetAddress(),
		Port:    uint16(b.GetPort()),
		Weight:  uint16(b.GetWeight()),
	}
}

// vipStatusToREST maps a VIPStatus to the daemon's LBVIPResponse.
func vipStatusToREST(s *platformv1.VIPStatus) restapi.LBVIPResponse {
	cfg := s.GetVip()
	backends := make([]restapi.LBBackendStatus, 0, len(s.GetBackends()))
	for _, b := range s.GetBackends() {
		backends = append(backends, restapi.LBBackendStatus{
			Backend: lbBackendFromProto(b.GetBackend()),
			Healthy: b.GetHealthy(),
		})
	}
	return restapi.LBVIPResponse{
		Address:   cfg.GetAddress(),
		Port:      uint16(cfg.GetPort()),
		Protocol:  cfg.GetProtocol(),
		Algorithm: cfg.GetAlgorithm(),
		CTZone:    uint16(s.GetCtZone()),
		GroupID:   s.GetGroupId(),
		Backends:  backends,
	}
}

func (r *LBRouter) addVIP(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	var body restapi.LBVIPRequest
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		r.respWriter.Error400(w, req, restapi.ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	resp, err := r.server.AddVIP(req.Context(), &platformv1.AddVIPRequest{Vip: &platformv1.VIPConfig{
		Address:   body.Address,
		Port:      uint32(body.Port),
		Protocol:  body.Protocol,
		Algorithm: body.Algorithm,
		Backends:  lbBackendsToProto(body.Backends),
	}})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success201(w, req, vipStatusToREST(resp.GetVip()))
}

func (r *LBRouter) listVIPs(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.ListVIPs(req.Context(), &platformv1.ListVIPsRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	vips := make([]restapi.LBVIPResponse, 0, len(resp.GetVips()))
	for _, v := range resp.GetVips() {
		vips = append(vips, vipStatusToREST(v))
	}
	r.respWriter.Success200(w, req, restapi.LBVIPListResponse{
		VIPs:      vips,
		Count:     len(vips),
		Timestamp: time.Now().UTC(),
	})
}

func (r *LBRouter) getVIP(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	protocol, address, port, err := vipKey(req)
	if err != nil {
		r.respWriter.Error400(w, req, err)
		return
	}
	resp, err := r.server.GetVIP(req.Context(), &platformv1.GetVIPRequest{
		Protocol: protocol, Address: address, Port: port,
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success200(w, req, vipStatusToREST(resp.GetVip()))
}

func (r *LBRouter) removeVIP(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	protocol, address, port, err := vipKey(req)
	if err != nil {
		r.respWriter.Error400(w, req, err)
		return
	}
	if _, err := r.server.RemoveVIP(req.Context(), &platformv1.RemoveVIPRequest{
		Protocol: protocol, Address: address, Port: port,
	}); err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success200(w, req, restapi.GatewayActionResponse{
		ResourceID:   protocol + "/" + address + ":" + strconv.Itoa(int(port)),
		ResourceType: "vip",
		Action:       "remove",
		Success:      true,
	})
}

// setVIPBackends replaces a VIP's backend set; the key comes from the URL.
func (r *LBRouter) setVIPBackends(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	protocol, address, port, err := vipKey(req)
	if err != nil {
		r.respWriter.Error400(w, req, err)
		return
	}
	var body restapi.LBSetBackendsRequest
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		r.respWriter.Error400(w, req, restapi.ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	resp, err := r.server.SetVIPBackends(req.Context(), &platformv1.SetVIPBackendsRequest{
		Protocol: protocol,
		Address:  address,
		Port:     port,
		Backends: lbBackendsToProto(body.Backends),
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success200(w, req, vipStatusToREST(resp.GetVip()))
}

func (r *LBRouter) getLBStatus(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.GetLBStatus(req.Context(), &platformv1.GetLBStatusRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	st := resp.GetStatus()
	out := restapi.LBStatusResponse{
		Active:          st.GetActive(),
		VIPCount:        int(st.GetVipCount()),
		HealthyBackends: int(st.GetHealthyBackends()),
		TotalBackends:   int(st.GetTotalBackends()),
		Timestamp:       time.Now().UTC(),
	}
	if st.GetLastReconcile() != nil {
		out.LastReconcile = st.GetLastReconcile().AsTime().UTC()
	}
	r.respWriter.Success200(w, req, out)
}
