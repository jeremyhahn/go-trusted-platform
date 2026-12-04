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
	"net/http"
	"time"

	"github.com/gorilla/mux"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/internal/protorest"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// nat64BasePath matches the daemon's /api/v1/sdn/gateway/nat64 (#2052).
const nat64BasePath = "/sdn/gateway/nat64"

// NAT64Router serves the NAT64 translator status with the daemon's
// NAT64StatusResponse wire type.
type NAT64Router struct {
	sharedGateway
}

// NewNAT64Router creates the NAT64 router.
func NewNAT64Router(
	logger *logging.Logger,
	server platformv1.GatewayServiceServer,
	respWriter response.HttpWriter,
) *NAT64Router {
	return &NAT64Router{sharedGateway{logger: logger, server: server, respWriter: respWriter}}
}

// RegisterRoutes mounts GET /sdn/gateway/nat64/status (GetNAT64Status).
func (r *NAT64Router) RegisterRoutes(parent *mux.Router) {
	sr := prefixed{router: parent, base: nat64BasePath}
	sr.Handle("/status", r.systemOnly(r.getNAT64Status)).Methods(http.MethodGet)
}

// getNAT64Status reads the translator status. The service answers
// Unavailable (503) when no translator is wired.
func (r *NAT64Router) getNAT64Status(w http.ResponseWriter, req *http.Request) {
	if !r.ensure(w, req) {
		return
	}
	resp, err := r.server.GetNAT64Status(req.Context(), &platformv1.GetNAT64StatusRequest{})
	if err != nil {
		protorest.WriteError(w, req, r.respWriter, err)
		return
	}
	st := resp.GetStatus()
	out := restapi.NAT64StatusResponse{
		Active:          st.GetActive(),
		InstancePresent: st.GetInstancePresent(),
		Prefix:          st.GetPrefix(),
		Instance:        st.GetInstance(),
		Sessions:        st.GetSessions(),
		Pool4Used:       st.GetPool4Used(),
		ModuleVersion:   st.GetModuleVersion(),
		FlowCount:       int(st.GetFlowCount()),
		LastError:       st.GetLastError(),
		Timestamp:       time.Now().UTC(),
	}
	if st.GetLastReconcile() != nil {
		out.LastReconcile = st.GetLastReconcile().AsTime().UTC()
	}
	r.respWriter.Success200(w, req, out)
}
