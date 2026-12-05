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
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	qbservice "github.com/jeremyhahn/go-quicbaas/pkg/service"
	sdkiam "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	qbembedded "github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/quic"
	"github.com/jeremyhahn/go-trusted-platform/pkg/app"
	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/jwt"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// The gRPC TCP and QUIC transports used to install their token interceptor with
// WithRequireAuth(tokenValidator != nil): whenever no validator could be
// built the interceptor was present but inert and the whole daemon API was
// served anonymously (#550). These tests pin the fail-closed contract: with
// SkipIAMValidation off, no authentication backend means no server, and the
// refusal is a typed error rather than a Warn.

// alwaysValidJWTVerifier accepts every token and reports claims as its
// verified principal.
type alwaysValidJWTVerifier struct {
	claims jwt.TokenClaims
}

func (v alwaysValidJWTVerifier) VerifyTokenClaims(string) (*jwt.TokenClaims, error) {
	claims := v.claims
	return &claims, nil
}

// pepAllowing is an IAM PEP double that allows exactly one subject to perform
// one action on one resource, and records the last request it decided.
func pepAllowing(subject, resource, action string, last **sdkiam.CheckRequest) *mockSDKPEPClient {
	return &mockSDKPEPClient{checkFunc: func(_ context.Context, req *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
		*last = req
		allowed := req.Subject.ID == subject && req.Resource == resource && req.Action == action
		return &sdkiam.CheckResponse{Allowed: allowed}, nil
	}}
}

// pepAllowingAll is a PEP that admits every Check: tests that need a
// certificate principal admitted give it, since without a PEP every
// certificate principal is refused (#2016).
func pepAllowingAll() *mockSDKPEPClient {
	return &mockSDKPEPClient{checkFunc: func(context.Context, *sdkiam.CheckRequest) (*sdkiam.CheckResponse, error) {
		return &sdkiam.CheckResponse{Allowed: true}, nil
	}}
}

func failClosedConfig() *Config {
	config := DefaultConfig()
	config.SkipIAMValidation = false
	return config
}

// --- selectGRPCTCPAuth ------------------------------------------------------

func TestSelectGRPCTCPAuth_NoBackend_ReturnsTypedError(t *testing.T) {
	t.Parallel()
	cases := map[string]*Config{
		"nil App, nil verifier": failClosedConfig(),
		"App without QuicBaaS, nil verifier": func() *Config {
			c := failClosedConfig()
			c.App = &app.App{}
			return c
		}(),
	}
	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			sel, err := selectGRPCTCPAuth(config, nil, nil, logging.DefaultLogger(), nil)
			require.Error(t, err)
			var want ErrTransportAuthRequired
			require.True(t, errors.As(err, &want), "error is %T, want ErrTransportAuthRequired", err)
			assert.Equal(t, transportGRPCTCP, want.Transport)
			assert.Nil(t, sel.unary, "no interceptor may be built without a backend")
			assert.Nil(t, sel.stream)
			assert.Nil(t, sel.validator)
		})
	}
}

func TestSelectGRPCTCPAuth_MTLSWithoutCAService_ReturnsTypedError(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.EnableMTLS = true
	config.App = &app.App{}
	config.PlatformJWTVerifier = alwaysValidJWTVerifier{}

	_, err := selectGRPCTCPAuth(config, nil, nil, logging.DefaultLogger(), nil)
	require.Error(t, err)
	var want ErrTransportAuthRequired
	require.True(t, errors.As(err, &want), "error is %T", err)
	assert.Equal(t, transportGRPCTCP, want.Transport)
	assert.Contains(t, want.Reason, "mTLS")
}

func TestSelectGRPCTCPAuth_JWTVerifier_BuildsRequiredAuth(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.App = &app.App{}
	config.PlatformJWTVerifier = alwaysValidJWTVerifier{}

	sel, err := selectGRPCTCPAuth(config, nil, &mockSDKPEPClient{}, logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.Len(t, sel.options(), 2, "unary and stream interceptors")
	require.NotNil(t, sel.validator, "the local validator is retained for SetPlatformJWTVerifier")
	assert.True(t, sel.required, "authentication is always required when a backend exists")
}

// Platform tokens off (the default): the local validator's tokens carry no
// scopes, so without the IAM PEP to authorize them the transport must not
// start — otherwise any valid token would reach every method, Shutdown and
// the BMC power RPCs included (#768).
func TestSelectGRPCTCPAuth_LocalValidatorWithoutPEP_ReturnsTypedError(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.App = &app.App{}
	config.PlatformJWTVerifier = alwaysValidJWTVerifier{}

	sel, err := selectGRPCTCPAuth(config, nil, nil, logging.DefaultLogger(), nil)
	var want ErrTransportAuthRequired
	require.True(t, errors.As(err, &want), "error is %T, want ErrTransportAuthRequired", err)
	assert.Equal(t, transportGRPCTCP, want.Transport)
	assert.Contains(t, want.Reason, "IAM policy enforcement point")
	assert.Nil(t, sel.unary)
	assert.Nil(t, sel.stream)
	assert.Nil(t, sel.validator)
}

func TestSelectGRPCTCPAuth_LocalValidator_AuthorizesEachMethodThroughIAM(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.App = &app.App{}
	config.PlatformJWTVerifier = alwaysValidJWTVerifier{claims: jwt.TokenClaims{
		UserIDStr: "42", TenantID: "acme", Roles: []string{"operator"},
	}}
	var last *sdkiam.CheckRequest
	pep := pepAllowing("42", "platform", "read", &last)

	sel, err := selectGRPCTCPAuth(config, nil, pep, logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.NotNil(t, sel.unary)

	call := func(method string) (bool, error) {
		reached := false
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer jwt"))
		_, err := sel.unary(ctx, struct{}{}, &grpc.UnaryServerInfo{FullMethod: method},
			func(context.Context, interface{}) (interface{}, error) {
				reached = true
				return nil, nil
			})
		return reached, err
	}

	// The principal holds platform:read: GetStatus is allowed...
	reached, err := call("/platform.v1.PlatformDaemon/GetStatus")
	require.NoError(t, err)
	assert.True(t, reached)
	require.NotNil(t, last)
	assert.Equal(t, sdkiam.CheckSubject{ID: "42", TenantID: "acme", Roles: []string{"operator"}}, last.Subject)

	// ...but the same valid token cannot shut the daemon down.
	reached, err = call("/platform.v1.PlatformDaemon/Shutdown")
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.False(t, reached, "a token without platform:admin must never reach Shutdown")
	assert.Equal(t, "admin", last.Action)
}

// Only the unary Health/Check probe and the status-only Liveness and Readiness
// probes are served without a token. GetHealth names every component with its failure message and Health/Watch holds a stream
// open, so the daemon's own skip list must not reopen what the interceptor's
// catalog scopes (#768).
func TestSelectGRPCTCPAuth_OnlyHealthCheckIsAnonymous(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.App = &app.App{}
	config.PlatformJWTVerifier = alwaysValidJWTVerifier{}

	sel, err := selectGRPCTCPAuth(config, nil, &mockSDKPEPClient{}, logging.DefaultLogger(), grpcTCPSkipMethods)
	require.NoError(t, err)
	require.NotNil(t, sel.unary)
	require.NotNil(t, sel.stream)

	for _, method := range []string{
		"/grpc.health.v1.Health/Check",
		platformv1.PlatformDaemon_Liveness_FullMethodName,
		platformv1.PlatformDaemon_Readiness_FullMethodName,
	} {
		reached := false
		_, err = sel.unary(context.Background(), struct{}{},
			&grpc.UnaryServerInfo{FullMethod: method},
			func(context.Context, interface{}) (interface{}, error) {
				reached = true
				return nil, nil
			})
		require.NoError(t, err, method)
		assert.True(t, reached, "the %s probe must answer without a token", method)
	}

	reached := false
	_, err = sel.unary(context.Background(), struct{}{},
		&grpc.UnaryServerInfo{FullMethod: "/platform.v1.PlatformDaemon/GetHealth"},
		func(context.Context, interface{}) (interface{}, error) {
			reached = true
			return nil, nil
		})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	assert.False(t, reached, "the component health report must not answer anonymously")

	reached = false
	err = sel.stream(nil, &mockServerStream{ctx: context.Background()},
		&grpc.StreamServerInfo{FullMethod: "/grpc.health.v1.Health/Watch"},
		func(interface{}, grpc.ServerStream) error {
			reached = true
			return nil
		})
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	assert.False(t, reached, "the health Watch stream must not answer anonymously")
}

func TestSelectGRPCTCPAuth_SharedValidator_BuildsRequiredAuth(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	shared := &platformTokenValidator{}

	sel, err := selectGRPCTCPAuth(config, shared, nil, logging.DefaultLogger(), nil)
	require.NoError(t, err)
	require.Len(t, sel.options(), 2)
	assert.Nil(t, sel.validator, "the shared validator is not a local one")
	assert.True(t, sel.required)
}

func TestSelectGRPCTCPAuth_SkipIAMValidation_IsTheOnlyOptOut(t *testing.T) {
	t.Parallel()
	config := DefaultConfig()
	config.SkipIAMValidation = true

	sel, err := selectGRPCTCPAuth(config, nil, nil, logging.DefaultLogger(), nil)
	require.NoError(t, err)
	assert.Empty(t, sel.options(), "the testing opt-out installs no token interceptor at all")
	assert.False(t, sel.required)
}

// --- selectQUICAuth -----------------------------------------------------------

func TestSelectQUICAuth_NoBackend_ReturnsTypedError(t *testing.T) {
	t.Parallel()
	cases := map[string]*Config{
		"nil App, nil verifier": failClosedConfig(),
		"App without QuicBaaS, nil verifier": func() *Config {
			c := failClosedConfig()
			c.App = &app.App{}
			return c
		}(),
	}
	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			mw, validator, err := selectQUICAuth(config, nil, nil, nil, nil, logging.DefaultLogger())
			require.Error(t, err)
			var want ErrTransportAuthRequired
			require.True(t, errors.As(err, &want), "error is %T, want ErrTransportAuthRequired", err)
			assert.Equal(t, transportQUIC, want.Transport)
			assert.Nil(t, mw)
			assert.Nil(t, validator)
		})
	}
}

func TestSelectQUICAuth_JWTVerifier_BuildsRequiredMiddleware(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.App = remoteQuicBaaSApp()
	config.PlatformJWTVerifier = alwaysValidJWTVerifier{}

	mw, validator, err := selectQUICAuth(config, nil, &mockSDKPEPClient{}, nil, nil, logging.DefaultLogger())
	require.NoError(t, err)
	require.NotNil(t, mw)
	require.NotNil(t, validator)
}

// #1988: a local-token QUIC request is decided by the IAM PEP for the token's
// principal; removing the authorization checker wiring fails this test.
func TestSelectQUICAuth_LocalValidator_AuthorizesEachOperationThroughIAM(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.App = remoteQuicBaaSApp()
	config.PlatformJWTVerifier = alwaysValidJWTVerifier{claims: jwt.TokenClaims{
		UserIDStr: "42", TenantID: "acme", Roles: []string{"operator"},
	}}
	var last *sdkiam.CheckRequest
	pep := pepAllowing("42", "kms", "read", &last)

	mw, _, err := selectQUICAuth(config, nil, pep, nil, nil, logging.DefaultLogger())
	require.NoError(t, err)
	require.NotNil(t, mw)

	// The principal holds kms:read: ListKeys is allowed...
	_, resp := mw.GuardRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpKMSListKeys, Token: "jwt"})
	assert.Nil(t, resp)
	require.NotNil(t, last)
	assert.Equal(t, sdkiam.CheckSubject{ID: "42", TenantID: "acme", Roles: []string{"operator"}}, last.Subject)
	assert.Equal(t, "kms", last.Resource)
	assert.Equal(t, "read", last.Action)

	// ...but the same valid token cannot delete a key: the PEP is asked and refuses.
	_, resp = mw.GuardRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpKMSDeleteKey, Token: "jwt"})
	require.NotNil(t, resp)
	assert.Equal(t, quicwire.StatusPermissionDenied, resp.Status)
	assert.Equal(t, "kms", last.Resource)
	assert.Equal(t, "delete", last.Action)
}

// Local tokens carry no scope claims: without the IAM policy enforcement
// point the QUIC transport has no decision point and is refused (#1988).
func TestSelectQUICAuth_JWTVerifier_NoPEP_ReturnsTypedError(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.App = &app.App{}
	config.PlatformJWTVerifier = alwaysValidJWTVerifier{}

	mw, validator, err := selectQUICAuth(config, nil, nil, nil, nil, logging.DefaultLogger())
	require.Error(t, err)
	var want ErrTransportAuthRequired
	require.True(t, errors.As(err, &want), "error is %T, want ErrTransportAuthRequired", err)
	assert.Equal(t, transportQUIC, want.Transport)
	assert.Nil(t, mw)
	assert.Nil(t, validator)
}

// remoteQuicBaaSApp is an App whose IAM service, and so its policy
// enforcement point, is a remote quicbaas server: the deployment in which
// the PEP answers Check.
func remoteQuicBaaSApp() *app.App {
	return &app.App{QuicBaaSConfig: &quicbaas.Config{Transport: quicbaas.TransportGRPC}}
}

// embeddedQuicBaaSService stands in for the in-process quicbaas service. The
// embedded transport's IAM.PEP/Check handler never reaches the service, so
// no method of it is called.
type embeddedQuicBaaSService struct{ qbservice.QuicBaaS }

// TestSelectQUICAuth_EmbeddedPEP_RefusesLocalTokenListener drives the real
// quicbaas SDK embedded transport, the PEP an embedded deployment (the
// default) gets from Factory.SDK(): its Check cannot decide, so a QUIC
// listener that authorizes local tokens through it would answer every
// classified request with an internal error. selectQUICAuth refuses it at
// startup with ErrEmbeddedPEPUnavailable naming the working alternatives
// (#1988, PR #2000 review).
func TestSelectQUICAuth_EmbeddedPEP_RefusesLocalTokenListener(t *testing.T) {
	t.Parallel()
	tr, err := qbembedded.New(embeddedQuicBaaSService{})
	require.NoError(t, err)
	pep := sdkiam.NewPEPClient(tr)

	// The embedded SDK PEP cannot authorize even a well-formed request.
	_, checkErr := pep.Check(context.Background(), &sdkiam.CheckRequest{
		Subject:  sdkiam.CheckSubject{ID: "42", TenantID: "acme"},
		Action:   "read",
		Resource: "kms",
	})
	require.Error(t, checkErr, "the embedded SDK PEP answered Check; this refusal can be lifted")

	cases := map[string]*app.App{
		"explicit embedded transport":                     {QuicBaaSConfig: &quicbaas.Config{Transport: quicbaas.TransportEmbedded}},
		"absent quicbaas section is the embedded default": {},
	}
	for name, application := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			config := failClosedConfig()
			config.App = application
			config.PlatformJWTVerifier = alwaysValidJWTVerifier{claims: jwt.TokenClaims{UserIDStr: "42", TenantID: "acme"}}

			mw, validator, err := selectQUICAuth(config, nil, pep, nil, nil, logging.DefaultLogger())
			var want ErrEmbeddedPEPUnavailable
			require.True(t, errors.As(err, &want), "error is %T (%v), want ErrEmbeddedPEPUnavailable", err, err)
			assert.Equal(t, transportQUIC, want.Transport)
			for _, remedy := range []string{"platform-token", "--enable-mtls"} {
				assert.Contains(t, err.Error(), remedy)
			}
			assert.Nil(t, mw)
			assert.Nil(t, validator)
		})
	}
}

// Under mTLS a certificate principal is decided by the IAM PEP (#2016). The
// embedded quicbaas SDK PEP cannot decide a Check, so an mTLS QUIC listener
// on it would refuse every classified request: selectQUICAuth refuses it at
// startup, as on the local-token path.
func TestSelectQUICAuth_MTLS_EmbeddedPEP_RefusesListener(t *testing.T) {
	t.Parallel()
	tr, err := qbembedded.New(embeddedQuicBaaSService{})
	require.NoError(t, err)
	pep := sdkiam.NewPEPClient(tr)

	cases := map[string]*app.App{
		"explicit embedded transport":                     {QuicBaaSConfig: &quicbaas.Config{Transport: quicbaas.TransportEmbedded}},
		"absent quicbaas section is the embedded default": {},
	}
	for name, application := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			config := failClosedConfig()
			config.EnableMTLS = true
			config.App = application

			mw, validator, err := selectQUICAuth(config, nil, pep, nil, testutil.GenerateTestTLSBundle(t).CAPool, logging.DefaultLogger())
			var want ErrEmbeddedPEPUnavailable
			require.True(t, errors.As(err, &want), "error is %T (%v), want ErrEmbeddedPEPUnavailable", err, err)
			assert.Equal(t, transportQUIC, want.Transport)
			assert.NotContains(t, err.Error(), "--enable-mtls", "mTLS is already on; the remedy must not name it")
			assert.Nil(t, mw)
			assert.Nil(t, validator)
		})
	}
}

// Without a PEP an mTLS QUIC listener has no decision point for a
// certificate principal: every classified request is refused (fail closed).
func TestSelectQUICAuth_MTLS_NoPEP_RefusesCertificatePrincipal(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.EnableMTLS = true
	bundle := testutil.GenerateTestTLSBundle(t)

	mw, _, err := selectQUICAuth(config, nil, nil, nil, bundle.CAPool, logging.DefaultLogger())
	require.NoError(t, err)
	verified := quic.WithConnectionTLS(context.Background(), &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{leafOf(t, bundle.ClientCert), bundle.CACert}},
	})
	_, resp := mw.GuardRequest(verified, &quicwire.Request{Opcode: quicwire.OpKMSListKeys})
	require.NotNil(t, resp)
	assert.Equal(t, quicwire.StatusPermissionDenied, resp.Status)
}

// Without an IAM client a certificate principal's roles cannot be resolved,
// so the PEP would decide on none: every classified request is refused, even
// by a PEP that would allow it.
func TestSelectQUICAuth_MTLS_NoIAMClient_RefusesCertificatePrincipal(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.EnableMTLS = true
	config.App = remoteQuicBaaSApp()
	bundle := testutil.GenerateTestTLSBundle(t)

	mw, _, err := selectQUICAuth(config, nil, pepAllowingAll(), nil, bundle.CAPool, logging.DefaultLogger())
	require.NoError(t, err)
	verified := quic.WithConnectionTLS(context.Background(), &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{leafOf(t, bundle.ClientCert), bundle.CACert}},
	})
	_, resp := mw.GuardRequest(verified, &quicwire.Request{Opcode: quicwire.OpKMSListKeys})
	require.NotNil(t, resp)
	assert.Equal(t, quicwire.StatusPermissionDenied, resp.Status)
}

func TestSelectQUICAuth_SharedValidator_BuildsRequiredMiddleware(t *testing.T) {
	t.Parallel()
	mw, validator, err := selectQUICAuth(failClosedConfig(), &platformTokenValidator{}, nil, nil, nil, logging.DefaultLogger())
	require.NoError(t, err)
	require.NotNil(t, mw)
	assert.Nil(t, validator)
}

// Under mTLS the QUIC connection's client certificate is the credential, and
// the middleware must turn it into a principal: without one every category
// operation guarded by AuthorizeSubOpcode is refused (#720). The QUIC
// dispatcher always authorizes, so the middleware is never nil (#767). The
// certificate principal is decided by the IAM PEP, not by a wildcard scope
// (#2016): removing the peer checker wiring fails this test.
func TestSelectQUICAuth_MTLS_AuthenticatesByCertificate(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.EnableMTLS = true
	config.App = remoteQuicBaaSApp()
	bundle := testutil.GenerateTestTLSBundle(t)
	var last *sdkiam.CheckRequest
	pep := pepAllowing("1001", "kms", "delete", &last)

	mw, validator, err := selectQUICAuth(config, nil, pep, iamStoringAnyUser(), bundle.CAPool, logging.DefaultLogger())
	require.NoError(t, err)
	require.NotNil(t, mw, "the QUIC dispatcher always authorizes; mTLS supplies the identity")
	assert.Nil(t, validator)

	// The verified peer certificate authenticates a tokenless request, and
	// the PEP decides it for the certificate subject's stored IAM user (its
	// canonical ID, 1001 from iamStoringAnyUser) in the certificate's tenant...
	verified := quic.WithConnectionTLS(context.Background(), &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{leafOf(t, bundle.ClientCert), bundle.CACert}},
	})
	_, resp := mw.GuardRequest(verified, &quicwire.Request{Opcode: quicwire.OpKMSDeleteKey})
	assert.Nil(t, resp)
	require.NotNil(t, last, "the IAM PEP must be asked for a certificate principal")
	assert.Equal(t, "1001", last.Subject.ID)
	assert.Equal(t, "Test Platform Client", last.Subject.TenantID)
	assert.Equal(t, "Test Platform Client", last.TenantID, "the PEP request carries the certificate's tenant")
	assert.Equal(t, "kms", last.Resource)
	assert.Equal(t, "delete", last.Action)
	// ...which refuses what the principal does not hold, whatever the
	// certificate's wildcard scope says...
	_, resp = mw.GuardRequest(verified, &quicwire.Request{Opcode: quicwire.OpKMSListKeys})
	require.NotNil(t, resp)
	assert.Equal(t, quicwire.StatusPermissionDenied, resp.Status)
	assert.Equal(t, "read", last.Action)
	// ...but an unclassified operation is still refused...
	_, resp = mw.GuardRequest(verified, &quicwire.Request{Opcode: quicwire.OpJWTVerify})
	require.NotNil(t, resp)
	assert.Equal(t, quicwire.StatusPermissionDenied, resp.Status)
	// ...and a connection with no verified certificate is not authenticated.
	_, resp = mw.GuardRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpKMSDeleteKey})
	require.NotNil(t, resp)
	assert.Equal(t, quicwire.StatusUnauthorized, resp.Status)
}

func TestSelectQUICAuth_MTLS_WithSharedValidator_ValidatesPresentedTokens(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.EnableMTLS = true
	shared := &platformTokenValidator{}
	mw, _, err := selectQUICAuth(config, shared, nil, nil, testutil.GenerateTestTLSBundle(t).CAPool, logging.DefaultLogger())
	require.NoError(t, err)
	require.NotNil(t, mw)

	// A zero platformTokenValidator has no verifier: a presented token cannot
	// validate, so it must be refused rather than ignored.
	_, resp := mw.GuardRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpKMSDeleteKey, Token: "presented"})
	require.NotNil(t, resp)
	assert.Equal(t, quicwire.StatusUnauthorized, resp.Status)
}

func TestSelectQUICAuth_MTLSWithoutClientCAPool_ReturnsTypedError(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.EnableMTLS = true

	mw, validator, err := selectQUICAuth(config, nil, nil, nil, nil, logging.DefaultLogger())
	require.Error(t, err)
	var want ErrTransportAuthRequired
	require.True(t, errors.As(err, &want), "error is %T, want ErrTransportAuthRequired", err)
	assert.Equal(t, transportQUIC, want.Transport)
	assert.Nil(t, mw)
	assert.Nil(t, validator)
}

// --- mtlsPeerAuthenticator -----------------------------------------------------

func newTestMTLSPeerAuthenticator(t *testing.T, roots *x509.CertPool) mtlsPeerAuthenticator {
	t.Helper()
	adapter, err := auth.NewMTLSAdapterFromRoots(logging.DefaultLogger(), roots)
	require.NoError(t, err)
	return mtlsPeerAuthenticator{authenticator: adapter}
}

func leafOf(t *testing.T, cert tls.Certificate) *x509.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	return leaf
}

func TestMTLSPeerAuthenticator_TrustedCertificate_IsTheOperator(t *testing.T) {
	t.Parallel()
	bundle := testutil.GenerateTestTLSBundle(t)
	peer := newTestMTLSPeerAuthenticator(t, bundle.CAPool)

	authCtx, err := peer.AuthenticatePeer(context.Background(), []*x509.Certificate{leafOf(t, bundle.ClientCert), bundle.CACert})
	require.NoError(t, err)
	assert.Equal(t, "test-client", authCtx.Subject)
	assert.Equal(t, "test-client", authCtx.Username)
	assert.Equal(t, "Test Platform Client", authCtx.TenantID)
	assert.Empty(t, authCtx.Scopes, "a certificate principal carries no scopes: the IAM PEP decides its permissions (#2016)")
	assert.Contains(t, authCtx.Roles, common.ROLE_ADMIN, "the operator certificate is the platform admin")
}

func TestMTLSPeerAuthenticator_UntrustedCertificate_ReturnsError(t *testing.T) {
	t.Parallel()
	trusted := testutil.GenerateTestTLSBundle(t)
	foreign := testutil.GenerateTestTLSBundle(t)
	peer := newTestMTLSPeerAuthenticator(t, trusted.CAPool)

	authCtx, err := peer.AuthenticatePeer(context.Background(), []*x509.Certificate{leafOf(t, foreign.ClientCert)})
	require.Error(t, err)
	assert.Nil(t, authCtx)
}

func TestMTLSPeerAuthenticator_EmptyChain_ReturnsTypedError(t *testing.T) {
	t.Parallel()
	peer := newTestMTLSPeerAuthenticator(t, testutil.GenerateTestTLSBundle(t).CAPool)

	authCtx, err := peer.AuthenticatePeer(context.Background(), nil)
	require.Error(t, err)
	assert.True(t, errors.As(err, &quic.ErrMissingClientCertificate{}), "error is %T", err)
	assert.Nil(t, authCtx)
}

func TestSelectQUICAuth_SkipIAMValidation_IsTheOnlyOptOut(t *testing.T) {
	t.Parallel()
	config := DefaultConfig()
	config.SkipIAMValidation = true
	mw, validator, err := selectQUICAuth(config, nil, nil, nil, nil, logging.DefaultLogger())
	require.NoError(t, err)
	require.NotNil(t, mw)
	assert.Nil(t, validator)

	_, resp := mw.GuardRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpKMSDeleteKey})
	assert.Nil(t, resp, "the opt-out skips authentication")
	_, resp = mw.GuardRequest(context.Background(), &quicwire.Request{Opcode: quicwire.OpJWTVerify})
	require.NotNil(t, resp, "the opt-out never serves an unclassified operation")
	assert.Equal(t, quicwire.StatusPermissionDenied, resp.Status)
}

// --- resolveMTLSClientCAPool ---------------------------------------------------

func TestResolveMTLSClientCAPool_Disabled_ReturnsNil(t *testing.T) {
	t.Parallel()
	pool, err := resolveMTLSClientCAPool(failClosedConfig(), transportQUIC)
	require.NoError(t, err)
	assert.Nil(t, pool)
}

func TestResolveMTLSClientCAPool_ConfiguredPool_IsReturned(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.EnableMTLS = true
	config.MTLSClientCAPool = x509.NewCertPool()
	pool, err := resolveMTLSClientCAPool(config, transportQUIC)
	require.NoError(t, err)
	assert.Same(t, config.MTLSClientCAPool, pool)
}

func TestResolveMTLSClientCAPool_EnabledWithNoPoolAndNoFile_ReturnsTypedError(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.EnableMTLS = true
	pool, err := resolveMTLSClientCAPool(config, transportQUIC)
	require.Error(t, err)
	var want ErrTransportAuthRequired
	require.True(t, errors.As(err, &want), "error is %T", err)
	assert.Equal(t, transportQUIC, want.Transport)
	assert.Nil(t, pool)
}

func TestResolveMTLSClientCAPool_UnreadableFile_ReturnsTLSConfigError(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.EnableMTLS = true
	config.MTLSClientCAFile = filepath.Join(t.TempDir(), "missing.pem")
	pool, err := resolveMTLSClientCAPool(config, transportGRPCTCP)
	require.Error(t, err)
	var want ErrTLSConfigFailed
	require.True(t, errors.As(err, &want), "error is %T", err)
	assert.Nil(t, pool)
}

func TestResolveMTLSClientCAPool_UnparseableFile_ReturnsTLSConfigError(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.EnableMTLS = true
	path := filepath.Join(t.TempDir(), "junk.pem")
	require.NoError(t, os.WriteFile(path, []byte("not a certificate"), 0o600))
	config.MTLSClientCAFile = path
	pool, err := resolveMTLSClientCAPool(config, transportGRPCTCP)
	require.Error(t, err)
	var want ErrTLSConfigFailed
	require.True(t, errors.As(err, &want), "error is %T", err)
	assert.Nil(t, pool)
}

// --- New() ------------------------------------------------------------------

// TestNew_GRPCTCPWithoutAuthBackend_RefusesToConstruct is the daemon-level
// assertion: the state a node is in when its IAM wiring failed (no shared
// validator, no App) must not yield a gRPC server, let alone a listener.
func TestNew_GRPCTCPWithoutAuthBackend_RefusesToConstruct(t *testing.T) {
	t.Parallel()
	config := testConfig(filepath.Join(t.TempDir(), "grpc-fail-closed.sock"))
	config.SkipIAMValidation = false
	config.EnableGRPCTCP = true
	config.GRPCListenAddr = "127.0.0.1:0"

	d, err := New(config)
	require.Error(t, err)
	var want ErrTransportAuthRequired
	require.True(t, errors.As(err, &want), "error is %T, want ErrTransportAuthRequired", err)
	assert.Nil(t, d, "no daemon, and therefore no gRPC server, may exist without an auth backend")
}

func TestNew_QUICMTLSWithUnreadableCAFile_RefusesToConstruct(t *testing.T) {
	t.Parallel()
	config := testConfig(filepath.Join(t.TempDir(), "quic-ca.sock"))
	config.EnableREST = false
	config.EnableMCP = false
	config.EnableQUIC = true
	config.QUICListenAddr = "127.0.0.1:0"
	config.EnableMTLS = true
	config.MTLSClientCAFile = filepath.Join(t.TempDir(), "missing-ca.pem")

	d, err := New(config)
	require.Error(t, err)
	var want ErrTLSConfigFailed
	require.True(t, errors.As(err, &want), "error is %T, want ErrTLSConfigFailed", err)
	assert.True(t, strings.HasPrefix(want.Reason, transportQUIC+":"), "reason %q names the QUIC transport", want.Reason)
	assert.Nil(t, d, "no daemon, and therefore no QUIC listener, may exist without its client CA pool")
}

// TestNew_GRPCTCPWithJWTVerifier_RejectsAnonymousCalls proves the interceptor
// that IS installed requires a credential: an unauthenticated unary call is
// refused with Unauthenticated instead of reaching the handler.
func TestNew_GRPCTCPWithJWTVerifier_RejectsAnonymousCalls(t *testing.T) {
	t.Parallel()
	config := failClosedConfig()
	config.App = &app.App{}
	config.PlatformJWTVerifier = alwaysValidJWTVerifier{}
	sel, err := selectGRPCTCPAuth(config, nil, &mockSDKPEPClient{}, logging.DefaultLogger(), nil)
	require.NoError(t, err)

	unary := sel.unary
	require.NotNil(t, unary)

	handlerCalled := false
	_, err = unary(context.Background(), struct{}{}, &grpc.UnaryServerInfo{FullMethod: "/platform.v1.PlatformDaemon/GetStatus"},
		func(context.Context, interface{}) (interface{}, error) {
			handlerCalled = true
			return nil, nil
		})
	require.Error(t, err)
	assert.Equal(t, codes.Unauthenticated, status.Code(err))
	assert.False(t, handlerCalled, "an anonymous call must never reach the handler")
}

// --- ErrTransportAuthRequired ---------------------------------------------------

func TestErrTransportAuthRequired_Error(t *testing.T) {
	t.Parallel()
	err := ErrTransportAuthRequired{Transport: transportQUIC, Reason: "no validator"}
	assert.Contains(t, err.Error(), "quic")
	assert.Contains(t, err.Error(), "no validator")
	assert.Contains(t, ErrTransportAuthRequired{Transport: transportGRPCTCP}.Error(), "refusing")
}

// --- REST ---------------------------------------------------------------------

// The daemon REST server has no token middleware; mTLS at the TLS layer is its
// only authentication. Before #550/#312 `platformd serve` in daemon-only mode
// (`--enable-rest` true, `--enable-mtls` false by default) bound an
// unauthenticated REST listener serving BMC power control. Both the daemon
// constructor and the server refuse that state now.

func TestNew_RESTWithoutMTLS_RefusesToConstruct(t *testing.T) {
	t.Parallel()
	config := testConfig(filepath.Join(t.TempDir(), "rest-fail-closed.sock"))
	config.SkipIAMValidation = false
	config.EnableREST = true

	d, err := New(config)
	require.Error(t, err)
	var want ErrTransportAuthRequired
	require.True(t, errors.As(err, &want), "error is %T, want ErrTransportAuthRequired", err)
	assert.Equal(t, transportREST, want.Transport)
	assert.Nil(t, d)
}

func TestRESTServerStart_WithoutMTLS_RefusesToListen(t *testing.T) {
	t.Parallel()
	config := DefaultConfig()
	config.RESTListenAddr = "127.0.0.1:0"
	cert := sharedTestTLSCertificate()
	config.TLSCertificate = &cert
	service, err := NewService(config)
	require.NoError(t, err)
	server, err := NewRESTServer(config, service, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	err = server.Start()
	require.Error(t, err)
	var want ErrTransportAuthRequired
	require.True(t, errors.As(err, &want), "error is %T", err)
	assert.Equal(t, transportREST, want.Transport)
	assert.False(t, server.IsRunning(), "a refused start must not report running")
}

// Config.Validate already refuses mTLS with neither a pool nor a file; the
// case Validate cannot see is a file that fails to load at start time, which
// used to be tolerated by REST as a typed start error and by QUIC as a Warn.
func TestRESTServerStart_MTLSWithUnloadableCAFile_RefusesToListen(t *testing.T) {
	t.Parallel()
	config := DefaultConfig()
	config.RESTListenAddr = "127.0.0.1:0"
	cert := sharedTestTLSCertificate()
	config.TLSCertificate = &cert
	config.EnableMTLS = true
	config.MTLSClientCAFile = filepath.Join(t.TempDir(), "missing-ca.pem")
	service, err := NewService(config)
	require.NoError(t, err)
	server, err := NewRESTServer(config, service, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	err = server.Start()
	require.Error(t, err)
	var want ErrTLSConfigFailed
	require.True(t, errors.As(err, &want), "error is %T", err)
	assert.False(t, server.IsRunning())
}

func TestRESTServerStart_MTLSWithPool_Listens(t *testing.T) {
	t.Parallel()
	config := DefaultConfig()
	config.RESTListenAddr = "127.0.0.1:0"
	cert := sharedTestTLSCertificate()
	config.TLSCertificate = &cert
	config.EnableMTLS = true
	config.MTLSClientCAPool = x509.NewCertPool()
	service, err := NewService(config)
	require.NoError(t, err)
	server, err := NewRESTServer(config, service, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(t, err)

	require.NoError(t, server.Start())
	t.Cleanup(func() { _ = server.ForceStop() })
	assert.True(t, server.IsRunning())
}

// quicPEPGuardConfig is a QUIC-only daemon whose local tokens would be
// authorized by the embedded quicbaas SDK PEP, which cannot decide a Check.
func quicPEPGuardConfig() *Config {
	config := pepGuardConfig()
	config.EnableGRPCTCP = false
	config.EnableQUIC = true
	return config
}

// TestValidateQUICAuthorization_RejectsEmbeddedPEPPath: the QUIC local-token
// path through the embedded PEP is refused at configuration time (PR #2000
// review round 3).
func TestValidateQUICAuthorization_RejectsEmbeddedPEPPath(t *testing.T) {
	err := quicPEPGuardConfig().validateQUICAuthorization()
	var want ErrEmbeddedPEPUnavailable
	require.True(t, errors.As(err, &want), "error is %T (%v), want ErrEmbeddedPEPUnavailable", err, err)
	assert.Equal(t, transportQUIC, want.Transport)
}

// A certificate principal is decided by the IAM PEP (#2016), which the
// embedded quicbaas SDK cannot do: config validation refuses mTLS on QUIC
// with the embedded PEP, as selectQUICAuth does, whatever the token mode.
func TestValidateQUICAuthorization_RejectsMTLSWithEmbeddedPEP(t *testing.T) {
	cases := map[string]func(*Config){
		"mTLS":                           func(*Config) {},
		"mTLS with platform tokens":      func(c *Config) { c.PlatformToken.Enabled = true },
		"mTLS with testing-only opt-out": func(c *Config) { c.SkipIAMValidation = true },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			config := quicPEPGuardConfig()
			config.EnableMTLS = true
			mutate(config)
			err := config.validateQUICAuthorization()
			var want ErrEmbeddedPEPUnavailable
			require.True(t, errors.As(err, &want), "error is %T (%v), want ErrEmbeddedPEPUnavailable", err, err)
			assert.Equal(t, transportQUIC, want.Transport)
			assert.True(t, want.MTLS, "the refusal names mTLS")
		})
	}
}

func TestValidateQUICAuthorization_AcceptsWorkingModes(t *testing.T) {
	cases := map[string]func(*Config){
		"mTLS with remote quicbaas": func(c *Config) {
			c.EnableMTLS = true
			c.App.QuicBaaSConfig.Transport = quicbaas.TransportGRPC
		},
		"mTLS with QUIC disabled": func(c *Config) {
			c.EnableMTLS = true
			c.EnableQUIC = false
		},
		"platform tokens enabled": func(c *Config) { c.PlatformToken.Enabled = true },
		"remote quicbaas transport": func(c *Config) {
			c.App.QuicBaaSConfig.Transport = quicbaas.TransportGRPC
		},
		"QUIC disabled":                  func(c *Config) { c.EnableQUIC = false },
		"testing-only IAM opt-out":       func(c *Config) { c.SkipIAMValidation = true },
		"no App leaves it to IAM wiring": func(c *Config) { c.App = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			config := quicPEPGuardConfig()
			mutate(config)
			require.NoError(t, config.validateQUICAuthorization())
		})
	}
}

// TestNew_RefusesEmbeddedQUICPEPPathBeforeSubsystems: New refuses the QUIC
// embedded-PEP path before it starts any subsystem: a New that reached
// subsystem setup would fail there with another error (IAM wiring, then the
// overlay, enabled here with no VTEP settings), and one that got past the
// overlay would leave its controller running with no daemon handle to stop
// it (PR #2000 review round 3).
func TestNew_RefusesEmbeddedQUICPEPPathBeforeSubsystems(t *testing.T) {
	config := quicPEPGuardConfig()
	config.App.SDNConfig = &sdn.Config{Overlay: &sdn.OverlayConfig{Enabled: true}}

	d, err := New(config)
	var want ErrEmbeddedPEPUnavailable
	require.True(t, errors.As(err, &want), "New() error is %T (%v), want ErrEmbeddedPEPUnavailable", err, err)
	assert.Equal(t, transportQUIC, want.Transport)
	assert.Nil(t, d, "New() returned a daemon alongside the refusal")
}
