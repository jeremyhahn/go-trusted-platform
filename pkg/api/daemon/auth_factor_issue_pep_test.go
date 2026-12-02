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

//go:build codec_msgpack

package daemon

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	quiciam "github.com/jeremyhahn/go-quicbaas/pkg/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth/iamuser/iamusertest"
)

// issueCertStatus serves POST /api/v1/users/alice/factors/mtls/issue-cert
// for bearer on a REST server wired as New wires it: the auth-factor PEP is
// the decision point certificatePrincipalPEP picks for the app service, over
// the pinned embedded transport's SDK PEP. The body is malformed, so a caller
// the PEP admits gets 400 and one it refuses gets 403.
func issueCertStatus(t *testing.T, appService any, bearer string) int {
	t.Helper()
	embedded := iamusertest.NewEmbedded(t)
	pep, _ := certificatePrincipalPEP(context.Background(), appService, embedded.Client.PEP())

	config := DefaultConfig()
	service, err := NewService(config)
	require.NoError(t, err)
	server, err := NewRESTServer(config, service, slog.Default())
	require.NoError(t, err)
	server.SetAuthFactorPEP(pep)
	server.SetCAHandlers(&fakeRESTCA{}, restapi.NewScopeGuard(roleTokens{
		"operator": {TenantID: "acme"},
		"viewer":   {TenantID: "acme"},
	}, nil, nil))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/users/alice/factors/mtls/issue-cert", strings.NewReader(`{"csr_pem":`))
	req.Header.Set("Authorization", "Bearer "+bearer)
	w := httptest.NewRecorder()
	server.router.ServeHTTP(w, req)
	return w.Code
}

// TestIssueCert_ThePolicyEngineDecidesOverTheEmbeddedTransport: the embedded
// transport's SDK PEP cannot answer Check, so issuance asks the app's policy
// engine, which admits the operator it grants user_authfactors:add and
// refuses a caller it does not.
func TestIssueCert_ThePolicyEngineDecidesOverTheEmbeddedTransport(t *testing.T) {
	engine := quiciam.NewPolicyEngine(quiciam.PolicyEngineOptions{
		RBACAuthorizer: stubRBACAuthorizer{allowed: map[string]bool{
			"operator|acme|user_authfactors:add": true,
		}},
	})
	app := stubIAMProviderService{engine: engine}

	assert.Equal(t, http.StatusBadRequest, issueCertStatus(t, app, "operator"),
		"the engine admits the operator, so the request reaches the body check")
	assert.Equal(t, http.StatusForbidden, issueCertStatus(t, app, "viewer"),
		"the engine refuses a caller without user_authfactors:add")
}

// TestIssueCert_WithoutAPolicyEngineTheEmbeddedSDKPEPFailsClosed: with no app
// policy engine the route falls back to the embedded SDK PEP, which answers
// no Check, so every caller is refused.
func TestIssueCert_WithoutAPolicyEngineTheEmbeddedSDKPEPFailsClosed(t *testing.T) {
	assert.Equal(t, http.StatusForbidden, issueCertStatus(t, stubPlainService{}, "operator"))
}
