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
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/mux"
	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	dekclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/dek"
	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	secretsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	quicbaasca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ca"
	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/healthprobe"
	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/issuance"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/configdelivery"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	bmcwebsvc "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	restca "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/ca"
	restgateway "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/gateway"
	restkms "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/kms"
	restregistry "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/registry"
	switchapi "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/switch"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

const (
	restAPIVersion = "v1"
	restBasePath   = "/api/" + restAPIVersion
)

// serviceStatusStringMap provides O(1) lookup from protobuf ServiceStatus to
// human-readable REST API string representations.
var serviceStatusStringMap = map[platformv1.ServiceStatus]string{
	platformv1.ServiceStatus_SERVICE_STATUS_UNSPECIFIED: "unspecified",
	platformv1.ServiceStatus_SERVICE_STATUS_STOPPED:     "stopped",
	platformv1.ServiceStatus_SERVICE_STATUS_STARTING:    "starting",
	platformv1.ServiceStatus_SERVICE_STATUS_RUNNING:     "running",
	platformv1.ServiceStatus_SERVICE_STATUS_STOPPING:    "stopping",
	platformv1.ServiceStatus_SERVICE_STATUS_ERROR:       "error",
}

// serviceStatusToString converts an atomic int32 service status value to
// a human-readable string using the protobuf ServiceStatus enum.
// restServiceRefusalStatus answers ErrServiceNotControllable. The refusal is
// FailedPrecondition, which the platform webservice REST mapper
// (protorest.WriteError) sends as 409 Conflict (#665); this server matches it
// so both REST surfaces answer the same refusal the same way.
const restServiceRefusalStatus = http.StatusConflict

func serviceStatusToString(rawStatus int32) string {
	s, ok := serviceStatusStringMap[platformv1.ServiceStatus(rawStatus)]
	if !ok {
		return "unknown"
	}
	return s
}

// RESTServer wraps the http.Server with daemon-specific functionality
type RESTServer struct {
	server                *http.Server
	router                *mux.Router
	service               *Service
	logger                *slog.Logger
	config                *Config
	running               atomic.Bool
	tpm2Service           xkmssdk.TrustedPlatformModule
	vtpmService           vtpm.VTPMService
	configDeliveryHandler configdelivery.RestHandler
	bmcHandler            bmcwebsvc.RestHandler
	sdnHandlers           *restapi.SDNHandlers
	gatewayHandlers       *restapi.GatewayHandlers
	gatewayService        *gatewayRESTService
	idevidService         *IDevIDGRPCService
	iamTokens             *IAMTokenService
	// authFactorPEP decides user_authfactors:add on certificate issuance.
	authFactorPEP restapi.AuthFactorPEP
	// registryMaxPushBytes overrides the image push body cap when non-zero.
	registryMaxPushBytes int64
}

// NewRESTServer creates a new REST server for the daemon
// newRESTServer is the constructor New uses for the built-in REST server. It
// is a variable so a test can force a construction failure and assert that
// New refuses to run without an enabled transport (#444).
var newRESTServer = NewRESTServer

func NewRESTServer(config *Config, service *Service, logger *slog.Logger) (*RESTServer, error) {
	if logger == nil {
		logger = slog.Default()
	}

	router := mux.NewRouter()
	restServer := &RESTServer{
		router:  router,
		service: service,
		logger:  logger,
		config:  config,
	}

	// Register daemon-level REST endpoints
	restServer.registerRoutes()

	// Apply middleware
	handler := restServer.applyMiddleware(router)

	// Create HTTP server
	restServer.server = &http.Server{
		Addr:           config.RESTListenAddr,
		Handler:        handler,
		ReadTimeout:    config.RESTConfig.ReadTimeout,
		WriteTimeout:   config.RESTConfig.WriteTimeout,
		IdleTimeout:    config.RESTConfig.IdleTimeout,
		MaxHeaderBytes: config.RESTConfig.MaxHeaderBytes,
	}

	return restServer, nil
}

// Start starts the REST server
func (s *RESTServer) Start() error {
	if s.running.Load() {
		return ErrRESTServerAlreadyRunning{}
	}

	// Fail closed (#550, #312): mTLS at the TLS layer is this server's only
	// authentication, so without it the listener would serve BMC power
	// control and the rest of the daemon API anonymously. SkipIAMValidation
	// (testing only) is the explicit opt-out.
	if !s.config.SkipIAMValidation && !s.config.EnableMTLS {
		return ErrTransportAuthRequired{
			Transport: transportREST,
			Reason:    "the daemon REST server authenticates by mTLS only and mTLS is disabled",
		}
	}

	s.running.Store(true)

	// Configure TLS: prefer a USABLE in-memory certificate, fall back to
	// files. tlsCertificateUsable treats a structurally empty certificate
	// as absent (#32): binding with it would report a healthy TLS
	// transport whose every handshake fails.
	inMemory := s.config.inMemoryCertificate()
	if tlsCertificateUsable(inMemory) || (s.config.RESTTLSCertFile != "" && s.config.RESTTLSKeyFile != "") {
		var cert tls.Certificate
		if tlsCertificateUsable(inMemory) {
			cert = *inMemory
		} else {
			var err error
			cert, err = tls.LoadX509KeyPair(s.config.RESTTLSCertFile, s.config.RESTTLSKeyFile)
			if err != nil {
				s.running.Store(false)
				return ErrRESTServerStartFailed{Reason: "failed to load TLS certificates: " + err.Error()}
			}
		}
		// Enable mutual TLS if configured. Fails closed: mTLS with no
		// resolvable client CA pool is a typed error, never a listener that
		// merely does not ask for a client certificate (#550).
		tlsConfig, tlsErr := newServerTLSConfig(s.config, transportREST, cert)
		if tlsErr != nil {
			s.running.Store(false)
			return tlsErr
		}
		if tlsConfig.ClientCAs != nil {
			s.logger.Info("REST server mTLS enabled", "addr", s.config.RESTListenAddr)
		}

		s.server.TLSConfig = tlsConfig

		// Bind synchronously so listener failures (address in use, bad
		// address) surface as the typed startup error instead of being
		// logged from a goroutine after Start has already reported
		// success (#32). ServeTLS on the bound listener keeps the
		// net/http HTTP/2 setup that ListenAndServeTLS provided.
		listener, lnErr := net.Listen("tcp", s.config.RESTListenAddr)
		if lnErr != nil {
			s.running.Store(false)
			return ErrRESTServerStartFailed{Reason: "failed to bind " + s.config.RESTListenAddr + ": " + lnErr.Error()}
		}

		s.logger.Info("REST server starting with TLS", "addr", s.config.RESTListenAddr)
		go func() {
			if err := s.server.ServeTLS(listener, "", ""); err != nil && err != http.ErrServerClosed {
				s.logger.Error("REST server error", "error", err)
				s.running.Store(false)
			}
		}()
	} else {
		// Fail closed (#32): the REST listener carries platform credentials
		// on the canonical TLS port, so absent TLS material means refusing
		// to serve — never a plaintext listener. The Unix-domain-socket
		// transport is the single sanctioned non-TLS carve-out.
		s.running.Store(false)
		return ErrRESTServerStartFailed{
			Reason: "TLS material absent (no in-memory certificate and no cert/key files): refusing to start a plaintext listener on " + s.config.RESTListenAddr,
		}
	}

	return nil
}

// Stop gracefully stops the REST server
func (s *RESTServer) Stop(ctx context.Context) error {
	if !s.running.Load() {
		return ErrRESTServerNotRunning{}
	}

	s.logger.Info("Stopping REST server...")
	if err := s.server.Shutdown(ctx); err != nil {
		s.logger.Error("REST server shutdown error", "error", err)
		return ErrRESTServerStopFailed{Reason: err.Error()}
	}

	s.running.Store(false)
	s.logger.Info("REST server stopped")
	return nil
}

// ForceStop immediately stops the REST server
func (s *RESTServer) ForceStop() error {
	if !s.running.Load() {
		return ErrRESTServerNotRunning{}
	}

	s.logger.Info("Force stopping REST server...")
	if err := s.server.Close(); err != nil {
		return ErrRESTServerStopFailed{Reason: err.Error()}
	}

	s.running.Store(false)
	return nil
}

// IsRunning returns whether the REST server is running
func (s *RESTServer) IsRunning() bool {
	return s.running.Load()
}

// Router returns the underlying mux router for external route registration
func (s *RESTServer) Router() *mux.Router {
	return s.router
}

// registerRoutes registers all daemon-level REST endpoints
func (s *RESTServer) registerRoutes() {
	// Root-level probes for service discovery and load balancers: GET /health,
	// /health/live and /health/ready, status only, the answers the webservice
	// listener and every other transport give (docs/health/api.md §4).
	healthprobe.NewHandlers(s.service.currentHealthRegistry).RegisterRoutes(s.router)

	api := s.router.PathPrefix(restBasePath).Subrouter()

	// Health and status endpoints (also available under /api/v1 for consistency)
	api.HandleFunc("/health", s.handleHealth).Methods(http.MethodGet)
	api.HandleFunc("/status", s.handleStatus).Methods(http.MethodGet)
	api.HandleFunc("/version", s.handleVersion).Methods(http.MethodGet)

	// Protocol status endpoint
	api.HandleFunc("/protocols", s.handleProtocols).Methods(http.MethodGet)

	// Register IDevID/IAK routes
	s.registerIDevIDRoutes()

	s.logger.Info("REST routes registered", "basePath", restBasePath)
}

// SetTPM2Service sets the TPM2 service for REST handlers.
// This allows IDevID/IAK operations via REST API using go-xkms's TPM2 directly.
func (s *RESTServer) SetTPM2Service(svc xkmssdk.TrustedPlatformModule) {
	s.tpm2Service = svc
}

// SetIDevIDService injects the shared IDevID gRPC service used for LDevID
// (802.1AR) issuance over REST.
func (s *RESTServer) SetIDevIDService(svc *IDevIDGRPCService) {
	s.idevidService = svc
}

// SetConfigDeliveryHandler sets the config delivery handler and registers
// provisioning routes on the daemon's REST API. These routes are unprotected
// (no mTLS) since devices at boot time have no client certificate.
func (s *RESTServer) SetConfigDeliveryHandler(handler configdelivery.RestHandler) {
	if handler == nil {
		return
	}
	s.configDeliveryHandler = handler

	api := s.router.PathPrefix(restBasePath).Subrouter()
	api.HandleFunc("/provisioning/config", handler.FetchConfig).Methods(http.MethodPost)
	api.HandleFunc("/provisioning/config/nonce", handler.GetNonce).Methods(http.MethodGet)
	api.HandleFunc("/provisioning/sign", handler.SignDigest).Methods(http.MethodPost)
	api.HandleFunc("/provisioning/sessions", handler.ListSessions).Methods(http.MethodGet)
	api.HandleFunc("/provisioning/sessions/{sessionID}", handler.GetSession).Methods(http.MethodGet)
	api.HandleFunc("/provisioning/sessions/{sessionID}/poll", handler.PollSession).Methods(http.MethodGet)
	api.HandleFunc("/provisioning/sessions/{sessionID}/fulfill", handler.FulfillSession).Methods(http.MethodPost)

	s.logger.Info("Provisioning config delivery routes registered")
}

// SetBMCHandler sets the BMC handler and registers bare metal management
// routes on the daemon's REST API: the same route table the web console
// mounts. guard checks each route's bmc:* scope; nil refuses every route.
// A bearer-token caller must also belong to systemTenantID (bmcRESTGuard).
func (s *RESTServer) SetBMCHandler(handler bmcwebsvc.RestHandler, guard *restapi.ScopeGuard, systemTenantID string) {
	if handler == nil {
		return
	}
	s.bmcHandler = handler

	_ = bmcwebsvc.RegisterRoutes(s.router.PathPrefix(restBasePath).Subrouter(), handler, bmcRESTGuard{guard: guard, systemTenantID: systemTenantID})

	s.logger.Info("BMC management routes registered")
}

// SetNTPHandlers wires the time-synchronization REST handlers onto the
// daemon's REST router so /api/v1/ntp/* is served. The handlers delegate to
// the same in-process NTPServiceServer that backs gRPC, QUIC, MCP, and the
// Unix socket, so every transport reports one clock. A nil server leaves the
// routes unmounted, which is the correct signal on a node with no `ntp:`
// section. guard checks each route's ntp:* scope; nil refuses every route.
func (s *RESTServer) SetNTPHandlers(server platformv1.NTPServiceServer, guard *restapi.ScopeGuard) {
	if server == nil {
		return
	}
	handlers := restapi.NewNTPHandlers(server, guard, s.logger)
	handlers.RegisterRoutes(s.router)
	s.logger.Info("NTP REST routes registered")
}

// SetVPNHandlers wires the VPN control-plane REST handlers onto the daemon's
// REST router so /api/v1/vpn/* is served. The handlers delegate to the same
// in-process VPNServiceServer that backs gRPC, QUIC, MCP, and the Unix
// socket. A nil server leaves the routes unmounted. guard checks each route's
// vpn:* scope; nil refuses every route.
func (s *RESTServer) SetVPNHandlers(server platformv1.VPNServiceServer, guard *restapi.ScopeGuard) {
	if server == nil {
		return
	}
	handlers := restapi.NewVPNHandlers(server, guard, s.logger)
	handlers.RegisterRoutes(s.router)
	s.logger.Info("VPN REST routes registered")
}

// SetGatewayControlPlane mounts the gatewayd-facing control-plane routes
// (POST /api/v1/gateway/telemetry, GET /api/v1/gateway/desired-config/{id},
// PUT and DELETE /api/v1/gateway/vpn-leases/...) on the daemon REST server,
// so a control plane without a webservice listener still takes its gateways'
// reports (docs/gateway/api.md). Each route authenticates the gateway by its
// verified mTLS client certificate, as on the webservice router; the operator
// /gateway/state surface is not mounted here. A nil control plane leaves the
// routes unmounted.
func (s *RESTServer) SetGatewayControlPlane(cp *restgateway.ControlPlane) {
	if cp == nil {
		return
	}
	cp.RegisterGatewayFacingRoutes(s.router.PathPrefix(restBasePath).Subrouter())
	s.logger.Info("Gateway control-plane REST routes registered")
}

// SetAppServiceHandlers wires the Cache, Scheduler and Messaging REST
// handlers onto the daemon's REST router so /api/v1/cache/*,
// /api/v1/scheduler/* and /api/v1/messaging/* are served by the same
// in-process servers that back gRPC, QUIC, MCP, and the Unix socket. A nil
// server answers its routes with 503. guard checks each route's scope; nil
// refuses every route.
func (s *RESTServer) SetAppServiceHandlers(servers restapi.AppServiceServers, guard *restapi.ScopeGuard) {
	handlers := restapi.NewAppServiceHandlers(servers, guard, s.logger)
	handlers.RegisterRoutes(s.router)
	s.logger.Info("Application service REST routes registered")
}

// SetDeviceHandlers wires the device REST handlers (CRUD + profiles) onto
// the daemon's REST router. The handlers reuse the device service +
// profile service that the gRPC and QUIC adapters share, so REST clients
// see the same data as every other transport.
//
// attestSvc is the in-process DeviceService gRPC implementation, which owns
// the platform's single DeviceQuoteVerifier. Passing it is what makes
// POST /api/v1/devices/{id}/attest verify a quote; without it the route is
// not registered at all. Before #403 the REST package carried its own
// "verifier" that returned true for any input, so this route reported every
// device attested.
//
// Every route authenticates through guard and needs the device:* scope the
// gRPC catalog gives its rpc; a nil guard is an ErrDeviceRESTUnavailable.
// Without a device or profile service nothing is mounted.
func (s *RESTServer) SetDeviceHandlers(deviceSvc restapi.DeviceServiceInterface, profileSvc restapi.ProfileServiceInterface, attestSvc platformv1.DeviceServiceServer, guard *restapi.ScopeGuard) error {
	if guard == nil {
		return ErrDeviceRESTUnavailable{Reason: "no REST scope guard"}
	}
	if deviceSvc == nil && profileSvc == nil {
		return nil
	}
	opts := []restapi.DeviceHandlerOption{}
	if attestSvc != nil {
		opts = append(opts, restapi.WithDeviceAttestService(attestSvc))
	}
	handlers := restapi.NewDeviceHandlers(deviceSvc, profileSvc, s.logger, opts...)
	respWriter := response.NewResponseWriter(logging.NewFromSlog(s.logger), nil)
	authz := restScopeAuthorization{guard: guard, respWriter: respWriter, routeScope: deviceRouteScope}
	sub := s.router.NewRoute().Subrouter()
	sub.Use(authz.authorize)
	handlers.RegisterRoutes(sub)
	s.logger.Info("Device REST routes registered", "attestation", attestSvc != nil)
	return nil
}

// SetTenantHandlers wires the tenant REST handlers onto the daemon's REST
// router so /api/v1/tenants/* endpoints are served. The handlers delegate to
// the platform's tenant.Manager — the same instance used by the gRPC, QUIC,
// MCP, and Unix-socket adapters — so per-tenant state (CRUD, quotas, VLAN,
// barrier lifecycle) is identical across every transport.
//
// Without this wiring /api/v1/tenants/* would 404 even though the gRPC
// TenantService is registered. Mirrors SetDeviceHandlers / SetCAHandlers.
//
// Every route runs behind guard and authorizes the caller it verified as the
// tenant gRPC server does, with systemTenantID as the one tenant allowed to
// act on every other (restapi.TenantHandlers). A nil guard answers 403.
//
// opts are applied after the defaults above, e.g. restapi.WithTenantInitialAdmin
// to serve the owner-invitation route.
func (s *RESTServer) SetTenantHandlers(manager restapi.TenantManagerInterface, guard *restapi.ScopeGuard, systemTenantID string, opts ...restapi.TenantHandlersOption) {
	if manager == nil {
		return
	}
	handlers := restapi.NewTenantHandlers(append([]restapi.TenantHandlersOption{
		restapi.WithTenantManager(manager),
		restapi.WithTenantLogger(s.logger),
		restapi.WithTenantGuard(guard),
		restapi.WithTenantSystemTenant(systemTenantID),
	}, opts...)...)
	handlers.RegisterRoutes(s.router)
	s.logger.Info("Tenant REST routes registered")
}

// SetKMSHandlers wires the KMS REST handlers onto the daemon's REST router so
// /api/v1/kms/* endpoints are served. The service delegates to the same
// QuicBaaS SDK KMS and Crypto clients used by the gRPC, QUIC, MCP, and
// embedded transports, so keys created via REST are visible everywhere else
// and vice-versa. Mirrors SetDeviceHandlers / SetTenantHandlers.
func (s *RESTServer) SetKMSHandlers(service restapi.KMSService) {
	if service == nil {
		return
	}
	handlers := restapi.NewKMSHandlers(service, s.logger)
	handlers.RegisterRoutes(s.router)
	s.logger.Info("KMS REST routes registered")
}

// SetKMSRouter mounts the KMS routes of docs/kms/api.md, the contract the SDK
// REST transport and the integration REST adapter speak: the key name in the
// path of the crypto routes (POST /api/v1/kms/sign/{name}), the stored DEKs
// under /deks and the secrets under /secrets. It is the webservice listener's
// KMS router, so both REST listeners answer one contract. Call it before
// SetKMSHandlers: a path this router does not serve (the bare-path crypto
// routes, export, batch, rewrap, status) falls through to those handlers. A
// nil client answers its routes 503, never 404.
//
// Every route runs behind guard and needs the scope the gRPC catalog gives
// the method it serves (catalogRouteRPCs): with no credential it answers 401,
// without the scope 403, and a route with no mapping fails closed.
func (s *RESTServer) SetKMSRouter(kms kmsclient.Client, crypto cryptoclient.Client, dek dekclient.Client, secrets secretsclient.Client, guard *restapi.ScopeGuard) {
	logger := logging.NewFromSlog(s.logger)
	restkms.NewKMSRouter(logger, kms, crypto, dek, secrets, response.NewResponseWriter(logger, nil)).
		RegisterRoutes(s.tenantBoundCatalogAPI(guard, s.kmsDEKPlatformTenantGate))
	s.logger.Info("KMS REST routes registered (docs/kms/api.md contract)")
}

// kmsPlatformTenantOnlyRoutes are the KMS key routes the tenant-bound router
// serves to the platform tenant only: the pinned upstream GetKeyMetadata,
// UpdateKeyMetadata and SetKeyPolicy look the key up by ID without tenant
// scoping, so binding the caller's tenant does not stop a tenant from reading
// or changing another tenant's key policy and metadata.
var kmsPlatformTenantOnlyRoutes = map[string]bool{
	restBasePath + "/kms/keys/{name}/policy":   true,
	restBasePath + "/kms/keys/{name}/metadata": true,
}

// kmsDEKPlatformTenantGate refuses the DEK routes and the key policy and
// metadata routes to every tenant but the platform's. The embedded go-quicbaas
// DEK store is keyed by path alone and ignores the tenant, so binding the
// caller's tenant does not isolate DEKs; the key policy and metadata routes
// are refused for the reason kmsPlatformTenantOnlyRoutes gives.
func (s *RESTServer) kmsDEKPlatformTenantGate(callerTenantID, route string) error {
	dek := strings.HasPrefix(route, restBasePath+"/kms/deks")
	if !dek && !kmsPlatformTenantOnlyRoutes[route] {
		return nil
	}
	if s.config != nil && callerTenantID == s.config.PlatformTenantID {
		return nil
	}
	if !dek {
		return restapi.ErrRouteForbidden{Scope: route, Reason: "the key policy and metadata routes serve the platform tenant only until the KMS service scopes them by tenant"}
	}
	return restapi.ErrRouteForbidden{Scope: route, Reason: "the DEK routes serve the platform tenant only until the DEK store enforces tenant ownership"}
}

// SetComputeHandlers wires the compute (VM and container) REST handlers onto
// the daemon's REST router. Every /api/v1/compute/* route runs the same
// ComputeService RPC gRPC serves, over protobuf JSON, behind the scope that
// RPC requires on gRPC, checked by guard.
func (s *RESTServer) SetComputeHandlers(compute platformv1.ComputeServiceServer, guard *restapi.ScopeGuard) {
	if compute == nil {
		return
	}
	restapi.NewComputeHandlers(compute, guard, s.logger).RegisterRoutes(s.router)
}

// SetRegistryHandlers mounts the image registry REST routes
// (/api/v1/compute/images) on the daemon listener, each behind the
// scope its gRPC RegistryService method needs: the reads need
// registry:read, a push registry:write and a delete registry:delete.
// A nil service mounts nothing.
func (s *RESTServer) SetRegistryHandlers(svc grpcapi.RegistryService, guard *restapi.ScopeGuard) {
	if svc == nil {
		return
	}
	logger := logging.NewFromSlog(s.logger)
	h := restregistry.NewHandlers(logger, svc, response.NewResponseWriter(logger, nil))
	if s.registryMaxPushBytes > 0 {
		h.SetMaxPushBytes(s.registryMaxPushBytes)
	}
	// The web listener mounts these routes through gated(ROLE_ADMIN), and
	// docs/registry/api.md requires the admin role on
	// /api/v1/compute/images/**: a registry scope alone does not let a
	// caller read or mutate the platform registry here either.
	admin := func(scope string, next http.HandlerFunc) http.HandlerFunc {
		return guard.RequireCaller(scope, func(w http.ResponseWriter, r *http.Request, caller *platformtoken.AuthorizedContext) {
			if caller == nil || !slices.Contains(caller.Roles, common.ROLE_ADMIN) {
				http.Error(w, "the registry image routes require the admin role", http.StatusForbidden)
				return
			}
			next(w, r)
		})
	}
	sr := s.router.PathPrefix("/api/v1/compute/images").Subrouter()
	sr.HandleFunc("", admin("registry:read", h.ListImages)).Methods(http.MethodGet)
	sr.HandleFunc("/", admin("registry:read", h.ListImages)).Methods(http.MethodGet)
	sr.HandleFunc("", admin("registry:write", h.PushImage)).Methods(http.MethodPost)
	sr.HandleFunc("/", admin("registry:write", h.PushImage)).Methods(http.MethodPost)
	sr.HandleFunc("/status", admin("registry:read", h.Status)).Methods(http.MethodGet)
	sr.HandleFunc("/{repository:.+}", admin("registry:read", h.GetImage)).Methods(http.MethodGet)
	sr.HandleFunc("/{repository:.+}", admin("registry:delete", h.DeleteImage)).Methods(http.MethodDelete)
}

// SetOverlayHandlers wires the overlay REST handlers onto the daemon's REST
// router so /api/v1/sdn/overlay/* endpoints are served. When svc is nil the
// method is a no-op — routes are not mounted, so callers that 404 get a clear
// signal that the overlay feature is disabled rather than an internal error.
// Mirrors SetDeviceHandlers / SetTenantHandlers.
func (s *RESTServer) SetOverlayHandlers(svc restapi.OverlayServiceInterface, guard *restapi.ScopeGuard) error {
	if guard == nil {
		return ErrOverlayRESTUnavailable{Reason: "no REST scope guard"}
	}
	if svc == nil {
		return nil
	}
	handlers := restapi.NewOverlayHandlers(svc, s.logger)
	handlers.RegisterRoutes(s.catalogGuardedRoot(guard))
	s.logger.Info("Overlay REST routes registered")
	return nil
}

// SetCAHandlers wires the CA REST handlers onto the daemon's REST router so
// /api/v1/ca/* endpoints are served. The handlers wrap the production CA
// (quicbaasca.CACertificateAuthority) via CAAuthorityAdapter, which delegates to
// the same CA instance used by the gRPC, QUIC, MCP and Unix-socket adapters.
// All transports therefore share state — certificates issued via gRPC are
// visible via REST and vice-versa.
//
// guard authorizes POST /api/v1/ca/sign-csr, which needs a platform token
// granting ca:sign-csr (a client certificate alone is refused); when it is
// nil, sign-csr refuses every request.
// SetAuthFactorPEP sets the IAM PEP that decides user_authfactors:add on the
// auth-factor certificate issuance route. Call it before SetCAHandlers; with
// no PEP the route refuses every caller.
func (s *RESTServer) SetAuthFactorPEP(pep restapi.AuthFactorPEP) {
	s.authFactorPEP = pep
}

func (s *RESTServer) SetCAHandlers(ca quicbaasca.CACertificateAuthority, guard *restapi.ScopeGuard) {
	if ca == nil {
		return
	}
	s.SetCAHolder(NewCAHolder(ca), guard)
}

// SetCAHolder mounts the CA REST routes on the CA held by holder, read on
// every request, so a CA InitCA swaps into the holder is served without a
// restart. A nil holder mounts nothing.
func (s *RESTServer) SetCAHolder(holder *CAHolder, guard *restapi.ScopeGuard) {
	if holder == nil {
		return
	}
	var caObjStorage objectstorage.Client
	var caKMS issuance.KMS
	if s.config != nil {
		caKMS = s.config.csrKMS()
		if s.config.App != nil {
			caObjStorage = s.config.App.Storage
		}
	}
	source := func() restapi.CAServiceInterface {
		ca := holder.Get()
		if ca == nil {
			// Untyped nil: a typed nil *CAAuthorityAdapter in the
			// interface would pass the handlers' nil check.
			return nil
		}
		return restapi.NewCAAuthorityAdapter(ca)
	}
	handlers := restapi.NewCAHandlers(nil, s.logger, caObjStorage).WithCASource(source).WithKMS(caKMS).WithScopeGuard(guard)
	handlers.RegisterRoutes(s.router)
	s.logger.Info("CA REST routes registered")

	// Wire auth factor endpoints (AAGUID lookup, mTLS probe, cert issuance,
	// MFA policy). They read the holder on every request, so an empty holder
	// answers 503 and a CA InitCA swaps in is served without a restart.
	authFactorSource := func() restapi.AuthFactorCA {
		ca := holder.Get()
		if ca == nil {
			// Untyped nil: a typed nil CA in the interface would pass the
			// handlers' nil check.
			return nil
		}
		return ca
	}
	// Issuance is decided by the IAM PEP for the principal the guard
	// authenticates; a nil PEP (IAM off) refuses it.
	authFactorHandlers := restapi.NewAuthFactorHandlers(nil, s.logger).
		WithCASource(authFactorSource).
		WithAuthorization(guard, s.authFactorPEP)
	authFactorHandlers.RegisterRoutes(s.router)
	s.logger.Info("Auth factor REST routes registered")
}

// SetCALifecycle mounts POST /api/v1/ca/init, /ca/trust/install and
// /ca/trust/uninstall on service behind the catalog scope guard (ca:create,
// trust:write), with or without a loaded CA. A nil service mounts nothing.
func (s *RESTServer) SetCALifecycle(service platformv1.CAServiceServer, guard *restapi.ScopeGuard) {
	if service == nil {
		return
	}
	logger := logging.NewFromSlog(s.logger)
	h := restca.NewCAHandlers(logger, nil, response.NewResponseWriter(logger, nil)).WithService(service)
	api := s.catalogGuardedAPI(guard)
	api.HandleFunc("/ca/init", h.InitCA).Methods(http.MethodPost)
	api.HandleFunc("/ca/trust/install", h.InstallCACertificates).Methods(http.MethodPost)
	api.HandleFunc("/ca/trust/uninstall", h.UninstallCACertificates).Methods(http.MethodPost)
	s.logger.Info("CA lifecycle REST routes registered")
}

// SetTPMHandlers mounts the physical TPM routes (/api/v1/tpm/...). Every
// route runs on tpm, the daemon's TPM service, with the protobuf JSON request
// and response the SDK speaks, so a REST call is the one gRPC, QUIC, MCP and
// Unix serve. Every route requires tpm:read, tpm:write or tpm:delete, checked
// by guard (a platform token, else the verified client certificate); with no
// guard every route refuses. A nil TPM service mounts nothing.
func (s *RESTServer) SetTPMHandlers(tpm platformv1.TPMServiceServer, guard *restapi.ScopeGuard) {
	if tpm == nil {
		return
	}
	restapi.NewTPMHandlers(s.logger).WithTPMService(tpm).WithScopeGuard(guard).RegisterRoutes(s.router)
}

// SetServiceControlHandlers mounts the service-control routes
// (/api/v1/services) behind guard with the scopes the gRPC catalog gives
// their PlatformDaemon twins: platform:read to list or read a service,
// platform:write to start, stop or restart one. A nil guard mounts nothing.
func (s *RESTServer) SetServiceControlHandlers(guard *restapi.ScopeGuard) error {
	if guard == nil {
		return ErrServiceRESTUnavailable{Reason: "no REST scope guard"}
	}
	api := s.catalogGuardedAPI(guard)
	api.HandleFunc("/services", s.handleListServices).Methods(http.MethodGet)
	api.HandleFunc("/services/{service}", s.handleGetService).Methods(http.MethodGet)
	api.HandleFunc("/services/{service}/start", s.handleStartService).Methods(http.MethodPost)
	api.HandleFunc("/services/{service}/stop", s.handleStopService).Methods(http.MethodPost)
	api.HandleFunc("/services/{service}/restart", s.handleRestartService).Methods(http.MethodPost)
	return nil
}

// applyMiddleware wraps the router with middleware handlers
func (s *RESTServer) applyMiddleware(handler http.Handler) http.Handler {
	// Apply CORS middleware if enabled
	if s.config.RESTConfig.EnableCORS {
		handler = s.corsMiddleware(handler)
	}

	// Apply compression middleware if enabled
	if s.config.RESTConfig.EnableCompression {
		handler = s.compressionMiddleware(handler)
	}

	// Apply request logging middleware
	handler = s.loggingMiddleware(handler)

	// Apply request ID middleware
	handler = s.requestIDMiddleware(handler)

	return handler
}

// corsMiddleware handles CORS headers
func (s *RESTServer) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			allowed := false
			for _, o := range s.config.RESTConfig.AllowedOrigins {
				if o == "*" || o == origin {
					allowed = true
					break
				}
			}
			if allowed {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", strings.Join(s.config.RESTConfig.AllowedMethods, ", "))
				w.Header().Set("Access-Control-Allow-Headers", strings.Join(s.config.RESTConfig.AllowedHeaders, ", "))
				w.Header().Set("Access-Control-Max-Age", "86400")
			}
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// compressionMiddleware handles gzip compression for responses
func (s *RESTServer) compressionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}

		gz := gzip.NewWriter(w)
		defer gz.Close()

		w.Header().Set("Content-Encoding", "gzip")
		gzw := &gzipResponseWriter{Writer: gz, ResponseWriter: w}
		next.ServeHTTP(gzw, r)
	})
}

// loggingMiddleware logs HTTP requests
func (s *RESTServer) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}

		next.ServeHTTP(sw, r)

		s.logger.Debug("HTTP request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", sw.status,
			"duration", time.Since(start),
			"remote", r.RemoteAddr,
		)
	})
}

// requestIDMiddleware adds a request ID to each request
func (s *RESTServer) requestIDMiddleware(next http.Handler) http.Handler {
	var requestCounter atomic.Uint64
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestID := r.Header.Get("X-Request-ID")
		if requestID == "" {
			requestID = generateRequestID(requestCounter.Add(1))
		}
		w.Header().Set("X-Request-ID", requestID)
		next.ServeHTTP(w, r)
	})
}

// Handler implementations

// handleHealth handles GET /api/v1/health
func (s *RESTServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	healthResp := HealthResponse{
		Status:    "healthy",
		Timestamp: time.Now().UTC(),
	}

	// Check if health registry is available for detailed health
	if s.service.healthRegistry != nil {
		systemHealth := s.service.healthRegistry.Check(ctx)
		healthResp.Status = string(systemHealth.Status)
		healthResp.Components = make([]ComponentHealthResponse, 0, len(systemHealth.Components))
		for _, comp := range systemHealth.Components {
			healthResp.Components = append(healthResp.Components, ComponentHealthResponse{
				Name:      comp.Name,
				Status:    string(comp.Status),
				Message:   comp.Message,
				LastCheck: comp.LastChecked,
			})
		}
	}

	s.writeJSON(w, http.StatusOK, healthResp)
}

// handleStatus handles GET /api/v1/status
func (s *RESTServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)

	appVersion := app.GetVersion()

	statusResp := StatusResponse{
		Status:    "ready",
		Version:   appVersion.Version,
		BuildTime: appVersion.BuildDate,
		GitCommit: appVersion.GitHash,
		GoVersion: runtime.Version(),
		System: SystemInfoResponse{
			OS:                runtime.GOOS,
			Arch:              runtime.GOARCH,
			NumCPUs:           runtime.NumCPU(),
			TotalMemoryMB:     memStats.Sys / 1024 / 1024,
			AvailableMemoryMB: (memStats.Sys - memStats.Alloc) / 1024 / 1024,
			Uptime:            time.Since(s.service.startTime).String(),
		},
		Timestamp: time.Now().UTC(),
	}

	s.writeJSON(w, http.StatusOK, statusResp)
}

// handleVersion handles GET /api/v1/version
func (s *RESTServer) handleVersion(w http.ResponseWriter, r *http.Request) {
	appVersion := app.GetVersion()

	versionResp := VersionResponse{
		Version:   appVersion.Version,
		BuildTime: appVersion.BuildDate,
		GitCommit: appVersion.GitHash,
		GoVersion: runtime.Version(),
	}

	s.writeJSON(w, http.StatusOK, versionResp)
}

// handleListServices handles GET /api/v1/services
func (s *RESTServer) handleListServices(w http.ResponseWriter, r *http.Request) {
	s.service.mu.RLock()
	defer s.service.mu.RUnlock()

	services := make([]ServiceInfoResponse, 0, len(s.service.services))
	for name, state := range s.service.services {
		state.mu.RLock()
		status := serviceStatusToString(int32(state.observedStatus()))

		var uptime string
		if !state.startedAt.IsZero() {
			uptime = time.Since(state.startedAt).String()
		}

		svcInfo := ServiceInfoResponse{
			Name:       name,
			Status:     status,
			StartedAt:  state.startedAt,
			Uptime:     uptime,
			StartCount: state.startCount.Load(),
			StopCount:  state.stopCount.Load(),
			LastError:  state.lastError,
		}
		state.mu.RUnlock()
		services = append(services, svcInfo)
	}

	s.writeJSON(w, http.StatusOK, ServicesListResponse{
		Services:  services,
		Count:     len(services),
		Timestamp: time.Now().UTC(),
	})
}

// handleGetService handles GET /api/v1/services/{service}
func (s *RESTServer) handleGetService(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	serviceName := vars["service"]

	s.service.mu.RLock()
	state, exists := s.service.services[serviceName]
	s.service.mu.RUnlock()

	if !exists {
		s.writeError(w, http.StatusNotFound, ErrServiceNotFound{ServiceName: serviceName})
		return
	}

	state.mu.RLock()
	status := serviceStatusToString(int32(state.observedStatus()))

	var uptime string
	if !state.startedAt.IsZero() {
		uptime = time.Since(state.startedAt).String()
	}

	svcInfo := ServiceInfoResponse{
		Name:       serviceName,
		Status:     status,
		StartedAt:  state.startedAt,
		Uptime:     uptime,
		StartCount: state.startCount.Load(),
		StopCount:  state.stopCount.Load(),
		LastError:  state.lastError,
	}
	state.mu.RUnlock()

	s.writeJSON(w, http.StatusOK, svcInfo)
}

// handleStartService handles POST /api/v1/services/{service}/start
func (s *RESTServer) handleStartService(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	serviceName := vars["service"]

	s.service.mu.RLock()
	state, exists := s.service.services[serviceName]
	s.service.mu.RUnlock()

	if !exists {
		s.writeError(w, http.StatusNotFound, ErrServiceNotFound{ServiceName: serviceName})
		return
	}
	if refusal, owned := processOwned(state.service); owned {
		s.writeError(w, restServiceRefusalStatus, refusal)
		return
	}

	state.mu.Lock()
	if state.observedStatus() == platformv1.ServiceStatus_SERVICE_STATUS_RUNNING {
		state.mu.Unlock()
		s.writeError(w, http.StatusConflict, ErrServiceAlreadyRunning{ServiceName: serviceName})
		return
	}

	state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_STARTING))
	state.lastError = ""

	if err := state.service.Start(r.Context()); err != nil {
		state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_ERROR))
		state.lastError = err.Error()
		state.mu.Unlock()
		s.writeError(w, http.StatusInternalServerError, ErrServiceStartFailed{ServiceName: serviceName, Reason: err.Error()})
		return
	}

	state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_RUNNING))
	state.startedAt = time.Now()
	state.startCount.Add(1)
	state.mu.Unlock()

	s.writeJSON(w, http.StatusOK, ServiceActionResponse{
		Service: serviceName,
		Action:  "start",
		Success: true,
		Message: "service started successfully",
	})
}

// handleStopService handles POST /api/v1/services/{service}/stop
func (s *RESTServer) handleStopService(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	serviceName := vars["service"]

	s.service.mu.RLock()
	state, exists := s.service.services[serviceName]
	s.service.mu.RUnlock()

	if !exists {
		s.writeError(w, http.StatusNotFound, ErrServiceNotFound{ServiceName: serviceName})
		return
	}
	if refusal, owned := processOwned(state.service); owned {
		s.writeError(w, restServiceRefusalStatus, refusal)
		return
	}

	state.mu.Lock()
	if state.observedStatus() == platformv1.ServiceStatus_SERVICE_STATUS_STOPPED {
		state.mu.Unlock()
		s.writeError(w, http.StatusConflict, ErrServiceNotRunning{ServiceName: serviceName})
		return
	}

	state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_STOPPING))

	if err := state.service.Stop(r.Context()); err != nil {
		state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_ERROR))
		state.lastError = err.Error()
		state.mu.Unlock()
		s.writeError(w, http.StatusInternalServerError, ErrServiceStopFailed{ServiceName: serviceName, Reason: err.Error()})
		return
	}

	state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_STOPPED))
	state.stopCount.Add(1)
	state.mu.Unlock()

	s.writeJSON(w, http.StatusOK, ServiceActionResponse{
		Service: serviceName,
		Action:  "stop",
		Success: true,
		Message: "service stopped successfully",
	})
}

// handleRestartService handles POST /api/v1/services/{service}/restart
func (s *RESTServer) handleRestartService(w http.ResponseWriter, r *http.Request) {
	vars := mux.Vars(r)
	serviceName := vars["service"]

	s.service.mu.RLock()
	state, exists := s.service.services[serviceName]
	s.service.mu.RUnlock()

	if !exists {
		s.writeError(w, http.StatusNotFound, ErrServiceNotFound{ServiceName: serviceName})
		return
	}
	if refusal, owned := processOwned(state.service); owned {
		s.writeError(w, restServiceRefusalStatus, refusal)
		return
	}

	ctx := r.Context()

	state.mu.Lock()
	// Stop if running
	if state.observedStatus() == platformv1.ServiceStatus_SERVICE_STATUS_RUNNING {
		state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_STOPPING))
		if err := state.service.Stop(ctx); err != nil {
			state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_ERROR))
			state.lastError = err.Error()
			state.mu.Unlock()
			s.writeError(w, http.StatusInternalServerError, ErrServiceStopFailed{ServiceName: serviceName, Reason: err.Error()})
			return
		}
		state.stopCount.Add(1)
	}

	// Start
	state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_STARTING))
	state.lastError = ""
	if err := state.service.Start(ctx); err != nil {
		state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_ERROR))
		state.lastError = err.Error()
		state.mu.Unlock()
		s.writeError(w, http.StatusInternalServerError, ErrServiceStartFailed{ServiceName: serviceName, Reason: err.Error()})
		return
	}

	state.status.Store(int32(platformv1.ServiceStatus_SERVICE_STATUS_RUNNING))
	state.startedAt = time.Now()
	state.startCount.Add(1)
	state.mu.Unlock()

	s.writeJSON(w, http.StatusOK, ServiceActionResponse{
		Service: serviceName,
		Action:  "restart",
		Success: true,
		Message: "service restarted successfully",
	})
}

// handleProtocols handles GET /api/v1/protocols
func (s *RESTServer) handleProtocols(w http.ResponseWriter, r *http.Request) {
	protocols := []ProtocolStatusResponse{
		{
			Name:    "REST",
			Enabled: s.config.EnableREST,
			Address: s.config.RESTListenAddr,
			Port:    extractPort(s.config.RESTListenAddr),
			Status:  boolToStatus(s.running.Load()),
			TLS:     s.config.RESTTLSCertFile != "",
		},
		{
			Name:    "gRPC",
			Enabled: s.config.EnableGRPCTCP,
			Address: s.config.GRPCListenAddr,
			Port:    extractPort(s.config.GRPCListenAddr),
			Status:  "unknown", // Would need reference to gRPC server
			TLS:     s.config.GRPCTLSCertFile != "",
		},
		{
			Name:    "Unix Socket",
			Enabled: true,
			Address: s.config.SocketPath,
			Port:    0,
			Status:  "running",
			TLS:     false,
		},
		{
			Name:    "QUIC",
			Enabled: s.config.EnableQUIC,
			Address: s.config.QUICListenAddr,
			Port:    extractPort(s.config.QUICListenAddr),
			Status:  boolToStatus(s.config.EnableQUIC),
			TLS:     true, // QUIC always uses TLS
		},
		{
			Name:    "MCP",
			Enabled: s.config.EnableMCP,
			Address: getMCPAddress(s.config),
			Port:    extractPort(getMCPAddress(s.config)),
			Status:  boolToStatus(s.config.EnableMCP),
			TLS:     s.config.MCPServesHTTP(),
		},
	}

	s.writeJSON(w, http.StatusOK, ProtocolsResponse{
		Protocols: protocols,
		Timestamp: time.Now().UTC(),
	})
}

// Helper methods

func (s *RESTServer) writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		s.logger.Error("Failed to encode JSON response", "error", err)
	}
}

func (s *RESTServer) writeError(w http.ResponseWriter, status int, err error) {
	s.writeJSON(w, status, ErrorResponse{
		Error:     err.Error(),
		Code:      status,
		Timestamp: time.Now().UTC(),
	})
}

// Response types

// HealthResponse represents the health check response
type HealthResponse struct {
	Status     string                    `json:"status"`
	Components []ComponentHealthResponse `json:"components,omitempty"`
	Timestamp  time.Time                 `json:"timestamp"`
}

// ComponentHealthResponse represents individual component health
type ComponentHealthResponse struct {
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	Message   string    `json:"message,omitempty"`
	LastCheck time.Time `json:"last_check"`
}

// StatusResponse represents the daemon status response
type StatusResponse struct {
	Status    string             `json:"status"`
	Version   string             `json:"version"`
	BuildTime string             `json:"build_time"`
	GitCommit string             `json:"git_commit"`
	GoVersion string             `json:"go_version"`
	System    SystemInfoResponse `json:"system"`
	Timestamp time.Time          `json:"timestamp"`
}

// SystemInfoResponse represents system information
type SystemInfoResponse struct {
	OS                string `json:"os"`
	Arch              string `json:"arch"`
	NumCPUs           int    `json:"num_cpus"`
	TotalMemoryMB     uint64 `json:"total_memory_mb"`
	AvailableMemoryMB uint64 `json:"available_memory_mb"`
	Uptime            string `json:"uptime"`
}

// VersionResponse represents the version response
type VersionResponse struct {
	Version   string `json:"version"`
	BuildTime string `json:"build_time"`
	GitCommit string `json:"git_commit"`
	GoVersion string `json:"go_version"`
}

// ServiceInfoResponse represents service information
type ServiceInfoResponse struct {
	Name       string    `json:"name"`
	Status     string    `json:"status"`
	StartedAt  time.Time `json:"started_at,omitempty"`
	Uptime     string    `json:"uptime,omitempty"`
	StartCount uint64    `json:"start_count"`
	StopCount  uint64    `json:"stop_count"`
	LastError  string    `json:"last_error,omitempty"`
}

// ServicesListResponse represents the list of services
type ServicesListResponse struct {
	Services  []ServiceInfoResponse `json:"services"`
	Count     int                   `json:"count"`
	Timestamp time.Time             `json:"timestamp"`
}

// ServiceActionResponse represents a service action result
type ServiceActionResponse struct {
	Service string `json:"service"`
	Action  string `json:"action"`
	Success bool   `json:"success"`
	Message string `json:"message"`
}

// ProtocolStatusResponse represents a protocol's status
type ProtocolStatusResponse struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Status  string `json:"status"`
	TLS     bool   `json:"tls"`
}

// ProtocolsResponse represents all protocol statuses
type ProtocolsResponse struct {
	Protocols []ProtocolStatusResponse `json:"protocols"`
	Timestamp time.Time                `json:"timestamp"`
}

// ErrorResponse represents an error response
type ErrorResponse struct {
	Error     string    `json:"error"`
	Code      int       `json:"code"`
	Timestamp time.Time `json:"timestamp"`
}

// Helper types for middleware

type gzipResponseWriter struct {
	io.Writer
	http.ResponseWriter
}

func (w *gzipResponseWriter) Write(b []byte) (int, error) {
	return w.Writer.Write(b)
}

// Unwrap returns the wrapped writer, so http.ResponseController reaches the
// connection through the middleware (a stop route moves its write deadline).
func (w *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// Unwrap returns the wrapped writer, so http.ResponseController reaches the
// connection through the middleware (a stop route moves its write deadline).
func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Utility functions

func generateRequestID(counter uint64) string {
	return time.Now().Format("20060102150405") + "-" + strconv.FormatUint(counter, 10)
}

func extractPort(addr string) int {
	parts := strings.Split(addr, ":")
	if len(parts) < 2 {
		return 0
	}
	port := 0
	for _, c := range parts[len(parts)-1] {
		if c >= '0' && c <= '9' {
			port = port*10 + int(c-'0')
		} else {
			return 0
		}
	}
	return port
}

func boolToStatus(running bool) string {
	if running {
		return "running"
	}
	return "stopped"
}

func getMCPAddress(config *Config) string {
	if config.MCPConfig != nil {
		return config.MCPConfig.HTTPAddr
	}
	return ""
}

// SetCeremonyService wires the ceremony service into the REST server and
// registers its routes.
func (s *RESTServer) SetCeremonyService(svc *CeremonyService, guard *restapi.ScopeGuard) error {
	if guard == nil {
		return ErrCeremonyRESTUnavailable{Reason: "no REST scope guard"}
	}
	if svc == nil {
		return nil
	}
	newCeremonyRESTHandlers(svc).registerCeremonyRoutes(s.catalogGuardedAPI(guard))
	s.logger.Info("Ceremony REST routes registered")
	return nil
}

// SetPIVService mounts the PIV routes behind guard; each needs the scope the
// gRPC catalog gives the PIVService method it serves.
func (s *RESTServer) SetPIVService(svc *PIVService, guard *restapi.ScopeGuard) error {
	if guard == nil {
		return ErrPIVRESTUnavailable{Reason: "no REST scope guard"}
	}
	if svc == nil {
		return nil
	}
	newPIVRESTHandlers(svc).registerPIVRoutes(s.catalogGuardedAPI(guard))
	s.logger.Info("PIV REST routes registered")
	return nil
}

// SetLUKSService mounts the LUKS routes behind guard; each needs the scope
// the gRPC catalog gives the LUKSService method it serves.
func (s *RESTServer) SetLUKSService(svc *LUKSService, guard *restapi.ScopeGuard) error {
	if guard == nil {
		return ErrLUKSRESTUnavailable{Reason: "no REST scope guard"}
	}
	if svc == nil {
		return nil
	}
	newLUKSRESTHandlers(svc).registerLUKSRoutes(s.catalogGuardedAPI(guard))
	s.logger.Info("LUKS REST routes registered")
	return nil
}

// SetFIDO2Service mounts the FIDO2 routes behind guard; each needs the scope
// the gRPC catalog gives the FIDO2Service method it serves.
func (s *RESTServer) SetFIDO2Service(svc *FIDO2Service, guard *restapi.ScopeGuard) error {
	if guard == nil {
		return ErrFIDO2RESTUnavailable{Reason: "no REST scope guard"}
	}
	if svc == nil {
		return nil
	}
	newFIDO2RESTHandlers(svc).registerFIDO2Routes(s.catalogGuardedAPI(guard))
	s.logger.Info("FIDO2 REST routes registered")
	return nil
}

// SetClusterService wires the Cluster gRPC service into the REST server
// and mounts /api/v1/cluster routes. The handlers fall through to the
// gRPC implementation, so REST and gRPC report identical state when the
// underlying coordinator is missing (HTTP 503 + Unavailable code). Each
// route runs behind guard and needs the scope the gRPC catalog gives its
// rpc; a nil guard is refused with ErrClusterRESTUnavailable.
func (s *RESTServer) SetClusterService(svc platformv1.ClusterServiceServer, guard *restapi.ScopeGuard) error {
	if guard == nil {
		return ErrClusterRESTUnavailable{Reason: "no REST scope guard"}
	}
	h := newClusterRESTHandlers(svc)
	h.registerClusterRoutes(s.catalogGuardedAPI(guard))
	if svc == nil {
		s.logger.Info("Cluster REST routes registered (no backend; will return 503)")
		return nil
	}
	s.logger.Info("Cluster REST routes registered")
	return nil
}

// SetSwitchHandlers mounts the switch port routes (the switchapi router) on
// the daemon REST listener behind the REST scope guard, each route needing
// the scope of its SwitchService rpc. A nil guard is refused; a nil service
// mounts nothing, since the node has no switches block.
func (s *RESTServer) SetSwitchHandlers(svc device.SwitchServiceProvider, guard *restapi.ScopeGuard) error {
	if guard == nil {
		return ErrSwitchRESTUnavailable{Reason: "no REST scope guard"}
	}
	if svc == nil {
		return nil
	}
	log := logging.NewFromSlog(s.logger)
	// The web listener mounts the switch routes through gated(ROLE_ADMIN),
	// and docs/switch/api.md requires the admin role on every switch REST
	// route: the catalog guard checks switch:read/switch:write only, so the
	// caller it authorized must also carry the admin role. No caller fails
	// closed.
	api := s.catalogGuardedAPI(guard)
	api.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			caller, ok := restCaller(r)
			if !ok || !slices.Contains(caller.Roles, common.ROLE_ADMIN) {
				http.Error(w, "the switch routes require the admin role", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	switchapi.NewSwitchRouter(log, svc, response.NewResponseWriter(log, nil)).RegisterRoutes(api)
	s.logger.Info("Switch REST routes registered")
	return nil
}
