package daemon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net/http"

	bmcwebsvc "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
)

// bmcGuardTokenValidator accepts every token and grants it scopes. It is
// this file's own, so the guard test builds without the codec_msgpack tag.
type bmcGuardTokenValidator struct {
	scopes []string
	// tenant is the token's tenant; empty means bmcRESTSystemTenant.
	tenant string
}

// bmcRESTSystemTenant is the system tenant bmcRESTRouter mounts the routes
// for.
const bmcRESTSystemTenant = "system-tenant"

func (v bmcGuardTokenValidator) ValidateToken(ctx context.Context, token string) (bool, error) {
	return true, nil
}

func (v bmcGuardTokenValidator) AuthorizeToken(ctx context.Context, token, requiredPerm, dpopProof, htm, htu string) (*platformtoken.AuthorizedContext, error) {
	tenant := v.tenant
	if tenant == "" {
		tenant = bmcRESTSystemTenant
	}
	return &platformtoken.AuthorizedContext{Subject: "u", TenantID: tenant, Scopes: v.scopes}, nil
}

// bmcRESTReachedHandler is what serveBMCREST answers when the request got
// past the guard: bmcRESTRecorder answered it.
const bmcRESTReachedHandler = "handler"

// bmcRESTAdminRoutes are the BMC routes that need bmc:admin, with their
// placeholders normalised to "{}".
var bmcRESTAdminRoutes = map[string]bool{
	"POST /api/v1/bmc/{}/provision":         true,
	"POST /api/v1/bmc/{}/enroll":            true,
	"POST /api/v1/bmc/{}/cert/restore":      true,
	"PUT /api/v1/bmc/{}/cert":               true,
	"POST /api/v1/bmc/{}/users":             true,
	"DELETE /api/v1/bmc/{}/users/{}":        true,
	"PUT /api/v1/bmc/{}/users/{}/password":  true,
	"POST /api/v1/bmc/{}/users/{}/enable":   true,
	"POST /api/v1/bmc/{}/users/{}/disable":  true,
	"PUT /api/v1/bmc/{}/users/{}/privilege": true,
}

// bmcRESTRoute is one METHOD+template pair the daemon REST router mounts
// under /api/v1/bmc/.
type bmcRESTRoute struct {
	method, template string
}

func (r bmcRESTRoute) String() string { return r.method + " " + r.template }

func (r bmcRESTRoute) admin() bool {
	return bmcRESTAdminRoutes[r.method+" "+testutil.NormalisePlaceholders(r.template)]
}

// bmcRESTRouter mounts the BMC route table on a daemon REST server behind
// guard and returns its router with every BMC route it walks.
// bmcRESTReachedStatus is the status every bmcRESTRecorder handler writes:
// only a request the guard let through can carry it, and a panic anywhere
// (guard or router) fails the test instead of passing as "reached".
const bmcRESTReachedStatus = http.StatusTeapot

// bmcRESTRecorder answers every BMC REST route with bmcRESTReachedStatus.
type bmcRESTRecorder struct{ bmcwebsvc.RestHandler }

func bmcRESTReach(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(bmcRESTReachedStatus) }

func (bmcRESTRecorder) PowerAction(w http.ResponseWriter, r *http.Request)   { bmcRESTReach(w, r) }
func (bmcRESTRecorder) PowerStatus(w http.ResponseWriter, r *http.Request)   { bmcRESTReach(w, r) }
func (bmcRESTRecorder) SetBootDevice(w http.ResponseWriter, r *http.Request) { bmcRESTReach(w, r) }
func (bmcRESTRecorder) GetBootDevice(w http.ResponseWriter, r *http.Request) { bmcRESTReach(w, r) }
func (bmcRESTRecorder) MountISO(w http.ResponseWriter, r *http.Request)      { bmcRESTReach(w, r) }
func (bmcRESTRecorder) UnmountISO(w http.ResponseWriter, r *http.Request)    { bmcRESTReach(w, r) }
func (bmcRESTRecorder) VirtualMediaStatus(w http.ResponseWriter, r *http.Request) {
	bmcRESTReach(w, r)
}
func (bmcRESTRecorder) GetSensors(w http.ResponseWriter, r *http.Request)      { bmcRESTReach(w, r) }
func (bmcRESTRecorder) GetSystemInfo(w http.ResponseWriter, r *http.Request)   { bmcRESTReach(w, r) }
func (bmcRESTRecorder) Provision(w http.ResponseWriter, r *http.Request)       { bmcRESTReach(w, r) }
func (bmcRESTRecorder) ProvisionStatus(w http.ResponseWriter, r *http.Request) { bmcRESTReach(w, r) }
func (bmcRESTRecorder) ProvisioningConfigured() bool                           { return true }
func (bmcRESTRecorder) GetWebCertificate(w http.ResponseWriter, r *http.Request) {
	bmcRESTReach(w, r)
}
func (bmcRESTRecorder) ReplaceWebCertificate(w http.ResponseWriter, r *http.Request) {
	bmcRESTReach(w, r)
}
func (bmcRESTRecorder) ListUsers(w http.ResponseWriter, r *http.Request)        { bmcRESTReach(w, r) }
func (bmcRESTRecorder) CreateUser(w http.ResponseWriter, r *http.Request)       { bmcRESTReach(w, r) }
func (bmcRESTRecorder) DeleteUser(w http.ResponseWriter, r *http.Request)       { bmcRESTReach(w, r) }
func (bmcRESTRecorder) SetUserPassword(w http.ResponseWriter, r *http.Request)  { bmcRESTReach(w, r) }
func (bmcRESTRecorder) EnableUser(w http.ResponseWriter, r *http.Request)       { bmcRESTReach(w, r) }
func (bmcRESTRecorder) DisableUser(w http.ResponseWriter, r *http.Request)      { bmcRESTReach(w, r) }
func (bmcRESTRecorder) SetUserPrivilege(w http.ResponseWriter, r *http.Request) { bmcRESTReach(w, r) }
func (bmcRESTRecorder) EnrollBMC(w http.ResponseWriter, r *http.Request)        { bmcRESTReach(w, r) }
func (bmcRESTRecorder) RestoreBMC(w http.ResponseWriter, r *http.Request)       { bmcRESTReach(w, r) }

func bmcRESTRouter(t *testing.T, guard *restapi.ScopeGuard) (http.Handler, []bmcRESTRoute) {
	t.Helper()
	return bmcRESTRouterForTenant(t, guard, bmcRESTSystemTenant)
}

// bmcRESTRouterForTenant is bmcRESTRouter with systemTenantID as the system
// tenant.
func bmcRESTRouterForTenant(t *testing.T, guard *restapi.ScopeGuard, systemTenantID string) (http.Handler, []bmcRESTRoute) {
	t.Helper()

	cfg := DefaultConfig()
	cfg.RESTListenAddr = "127.0.0.1:0"
	svc, err := NewService(cfg)
	require.NoError(t, err)
	s, err := NewRESTServer(cfg, svc, slog.Default())
	require.NoError(t, err)
	s.SetBMCHandler(bmcRESTRecorder{}, guard, systemTenantID)

	var routes []bmcRESTRoute
	for _, route := range testutil.WalkRoutes(t, s.Router()) {
		method, template, _ := strings.Cut(route, " ")
		if strings.HasPrefix(template, "/api/v1/bmc/") {
			routes = append(routes, bmcRESTRoute{method: method, template: template})
		}
	}
	return s.Router(), routes
}

// serveBMCREST sends one request for route and answers bmcRESTReachedHandler
// when it reached the handler, or the status code the guard answered.
func serveBMCREST(router http.Handler, route bmcRESTRoute, prepare func(*http.Request)) string {
	var body *strings.Reader
	if route.method == http.MethodPost && strings.HasSuffix(route.template, "/power") {
		// powerActionRoute decodes the action before the guard runs.
		body = strings.NewReader(`{"action":"off"}`)
	} else {
		body = strings.NewReader("")
	}
	req := httptest.NewRequest(route.method, testutil.ConcreteFor(route.template), body)
	if prepare != nil {
		prepare(req)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, req)
	if recorder.Code == bmcRESTReachedStatus {
		return bmcRESTReachedHandler
	}
	return strconv.Itoa(recorder.Code)
}

func withBMCBearer(req *http.Request) { req.Header.Set("Authorization", "Bearer tok") }

func TestDaemonBMCREST_GuardsEveryRoute(t *testing.T) {
	_, routes := bmcRESTRouter(t, nil)
	require.Len(t, routes, 22, "every BMC route must be in this table: %v", routes)
	var admin []string
	for _, route := range routes {
		if route.admin() {
			admin = append(admin, route.method+" "+testutil.NormalisePlaceholders(route.template))
		}
	}
	want := make([]string, 0, len(bmcRESTAdminRoutes))
	for route := range bmcRESTAdminRoutes {
		want = append(want, route)
	}
	sort.Strings(admin)
	sort.Strings(want)
	require.Equal(t, want, admin, "the admin routes")

	forbidden := strconv.Itoa(http.StatusForbidden)
	nonAdminScopes := []string{"bmc:read", "bmc:power", "bmc:write", "bmc:media"}

	t.Run("a token without any bmc scope is refused on every route", func(t *testing.T) {
		router, _ := bmcRESTRouter(t, restapi.NewScopeGuard(bmcGuardTokenValidator{scopes: []string{"dns:read"}}, nil, nil))
		for _, route := range routes {
			assert.Equal(t, forbidden, serveBMCREST(router, route, withBMCBearer), route.String())
		}
	})

	t.Run("a token without bmc:admin is refused on the admin routes only", func(t *testing.T) {
		router, _ := bmcRESTRouter(t, restapi.NewScopeGuard(bmcGuardTokenValidator{scopes: nonAdminScopes}, nil, nil))
		for _, route := range routes {
			want := bmcRESTReachedHandler
			if route.admin() {
				want = forbidden
			}
			assert.Equal(t, want, serveBMCREST(router, route, withBMCBearer), route.String())
		}
	})

	t.Run("a token with every bmc scope reaches every route", func(t *testing.T) {
		scopes := append([]string{"bmc:admin"}, nonAdminScopes...)
		router, _ := bmcRESTRouter(t, restapi.NewScopeGuard(bmcGuardTokenValidator{scopes: scopes}, nil, nil))
		for _, route := range routes {
			assert.Equal(t, bmcRESTReachedHandler, serveBMCREST(router, route, withBMCBearer), route.String())
		}
	})

	t.Run("a token of another tenant with every bmc scope is refused on every route", func(t *testing.T) {
		scopes := append([]string{"bmc:admin"}, nonAdminScopes...)
		router, _ := bmcRESTRouter(t, restapi.NewScopeGuard(bmcGuardTokenValidator{scopes: scopes, tenant: "tenant-b"}, nil, nil))
		for _, route := range routes {
			assert.Equal(t, forbidden, serveBMCREST(router, route, withBMCBearer), route.String())
		}
	})

	// The test client certificate's subject OU, its tenant.
	const certTenant = "Test Platform Client"
	certBundle := testutil.GenerateTestTLSBundle(t)
	withClientCert := func(req *http.Request) {
		req.TLS = &tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{{leafOf(t, certBundle.ClientCert), certBundle.CACert}},
		}
	}

	t.Run("the operator client certificate in the system tenant reaches every route", func(t *testing.T) {
		// A certificate caller holds no wildcard scope (#2016): the IAM PEP
		// behind the guard decides it, here one that grants the operator.
		router, _ := bmcRESTRouterForTenant(t, restapi.NewScopeGuard(nil, newTestMTLSPeerAuthenticator(t, certBundle.CAPool), nil,
			restapi.WithPeerAuthorizationChecker(allowingPeerChecker{})), certTenant)
		for _, route := range routes {
			assert.Equal(t, bmcRESTReachedHandler, serveBMCREST(router, route, withClientCert), route.String())
		}
	})

	t.Run("a client certificate of another tenant is refused on every route", func(t *testing.T) {
		router, _ := bmcRESTRouter(t, restapi.NewScopeGuard(nil, newTestMTLSPeerAuthenticator(t, certBundle.CAPool), nil))
		toggles := 0
		for _, route := range routes {
			if strings.HasSuffix(route.template, "/enable") || strings.HasSuffix(route.template, "/disable") {
				toggles++
			}
			assert.Equal(t, forbidden, serveBMCREST(router, route, withClientCert), route.String())
		}
		assert.Equal(t, 2, toggles, "the enable and disable routes are in the table")
	})

	t.Run("a nil guard refuses every route", func(t *testing.T) {
		router, _ := bmcRESTRouter(t, nil)
		for _, route := range routes {
			assert.Equal(t, forbidden, serveBMCREST(router, route, withBMCBearer), route.String())
		}
	})
}
