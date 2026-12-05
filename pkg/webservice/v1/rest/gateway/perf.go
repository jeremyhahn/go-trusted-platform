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

	"github.com/gorilla/mux"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// perfBasePath matches the daemon's /api/v1/sdn/gateway/perf (#2052).
const perfBasePath = "/sdn/gateway/perf"

// PerfRouter serves the datapath performance probes with the daemon's
// PerfFlowsRequest, PerfFlowsResponse, PerfDatapathResponse and
// PerfConntrackResponse wire types.
type PerfRouter struct {
	sharedGateway
}

// NewPerfRouter creates the perf router.
func NewPerfRouter(
	logger *logging.Logger,
	server platformv1.GatewayServiceServer,
	respWriter response.HttpWriter,
) *PerfRouter {
	return &PerfRouter{sharedGateway{logger: logger, server: server, respWriter: respWriter}}
}

// RegisterRoutes mounts the perf routes:
//
//	POST /sdn/gateway/perf/flows     - GetPerfFlows (installs and deletes temporary flows)
//	GET  /sdn/gateway/perf/datapath  - GetPerfDatapath (?bridge=)
//	GET  /sdn/gateway/perf/conntrack - GetPerfConntrack (?zone=)
func (r *PerfRouter) RegisterRoutes(parent *mux.Router) {
	sr := prefixed{router: parent, base: perfBasePath}
	// POST: the measurement writes to a live bridge's flow table.
	sr.Handle("/flows", r.systemOnly(r.getPerfFlows)).Methods(http.MethodPost)
	sr.Handle("/datapath", r.systemOnly(r.getPerfDatapath)).Methods(http.MethodGet)
	sr.Handle("/conntrack", r.systemOnly(r.getPerfConntrack)).Methods(http.MethodGet)
}

// getPerfFlows runs one flow-programming measurement. The service checks
// the count (InvalidArgument answers 400) and removes the flows it installs.
func (r *PerfRouter) getPerfFlows(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	var body restapi.PerfFlowsRequest
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		r.respWriter.Error400(w, req, restapi.ErrInvalidRequestBody{Reason: err.Error()})
		return
	}
	resp, err := r.server.GetPerfFlows(req.Context(), &platformv1.GetPerfFlowsRequest{
		Count:  body.Count,
		Batch:  body.Batch,
		Bridge: body.Bridge,
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success200(w, req, restapi.PerfFlowsResponse{
		Installed:      resp.GetInstalled(),
		DurationNs:     resp.GetDurationNs(),
		FlowsPerSecond: resp.GetFlowsPerSecond(),
		Batched:        resp.GetBatched(),
		Bridge:         resp.GetBridge(),
	})
}

// getPerfDatapath reads the datapath counters of ?bridge= (empty: the
// default bridge).
func (r *PerfRouter) getPerfDatapath(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.GetPerfDatapath(req.Context(), &platformv1.GetPerfDatapathRequest{
		Bridge: req.URL.Query().Get("bridge"),
	})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	r.respWriter.Success200(w, req, restapi.PerfDatapathResponse{
		Hits:               resp.GetHits(),
		Misses:             resp.GetMisses(),
		Lost:               resp.GetLost(),
		OffloadedFlowCount: resp.GetOffloadedFlowCount(),
		HWOffloadEnabled:   resp.GetHwOffloadEnabled(),
		DatapathType:       resp.GetDatapathType(),
		Bridge:             resp.GetBridge(),
	})
}

// getPerfConntrack summarizes the conntrack table for ?zone= (absent: every
// zone). A zone outside 0-65535 answers 400, as on the daemon.
func (r *PerfRouter) getPerfConntrack(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	pbReq := &platformv1.GetPerfConntrackRequest{}
	if z := req.URL.Query().Get("zone"); z != "" {
		v, err := strconv.ParseUint(z, 10, 16)
		if err != nil {
			r.respWriter.Error400(w, req, restapi.ErrPerfInvalidRequest{Reason: "zone must be 0-65535"})
			return
		}
		zone := uint32(v)
		pbReq.Zone = &zone
	}
	resp, err := r.server.GetPerfConntrack(req.Context(), pbReq)
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	perZone := make(map[uint32]uint64, len(resp.GetPerZone()))
	for k, v := range resp.GetPerZone() {
		perZone[k] = v
	}
	r.respWriter.Success200(w, req, restapi.PerfConntrackResponse{
		TotalEntries: resp.GetTotalEntries(),
		PerZone:      perZone,
	})
}
