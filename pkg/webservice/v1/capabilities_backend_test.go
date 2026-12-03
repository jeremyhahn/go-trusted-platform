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

package v1

import (
	"net/http"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
)

type backendGate struct {
	http.Handler
	unimplemented bool
}

func (g backendGate) CapabilityUnimplemented() bool { return g.unimplemented }

// A route whose handler says its backend does not serve the operation is
// advertised as disabled ("unimplemented"); a served one stays enabled.
func TestBuildCapabilities_BackendUnimplementedRouteIsDisabled(t *testing.T) {
	noop := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	router := mux.NewRouter()
	router.Handle("/iam/apps/{id}", backendGate{Handler: noop, unimplemented: true}).Methods(http.MethodPut)
	router.Handle("/iam/apps/{id}", backendGate{Handler: noop}).Methods(http.MethodGet)

	caps := buildCapabilities(router, "", nil, nil, nil, nil)
	byOp := map[string]Capability{}
	for _, c := range caps.Capabilities {
		byOp[c.Op] = c
	}
	assert.False(t, byOp["PUT /iam/apps/{id}"].Enabled)
	assert.Equal(t, CapabilityReasonUnimplemented, byOp["PUT /iam/apps/{id}"].Reason)
	assert.True(t, byOp["GET /iam/apps/{id}"].Enabled)
	assert.Equal(t, 1, caps.Enabled)
}
