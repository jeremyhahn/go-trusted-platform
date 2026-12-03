// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package rest

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdkrest "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/rest"
)

// kmsDaemonSDKClient serves the daemon's KMS routes and returns an SDK
// REST client connected to them.
func kmsDaemonSDKClient(t *testing.T, svc *mockKMSService) platformv1.KeyManagementServiceClient {
	t.Helper()
	router := mux.NewRouter()
	router.HandleFunc("/health/live", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	// The daemon listener verifies the client certificate; the guard grants
	// that verified caller the KMS write scope the status route needs.
	guard := NewScopeGuard(nil, grantingPeers{scopes: []string{kmsScopeRead, kmsScopeWrite}}, nil)
	NewKMSHandlers(svc, slog.Default()).WithScopeGuard(guard).RegisterRoutes(router)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS.VerifiedChains = [][]*x509.Certificate{{{Subject: pkix.Name{CommonName: "operator"}}}}
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	trustServer := platform.WithTLSConfig(server.Client().Transport.(*http.Transport).TLSClientConfig.Clone())
	adapter, err := sdkrest.Connect(context.Background(), platform.NewOptions(platform.WithRESTAddr(server.URL), trustServer))
	require.NoError(t, err)
	t.Cleanup(func() { _ = adapter.Close() })
	return platformv1.NewKeyManagementServiceClient(adapter.Connection())
}

// TestKMSImportKey_SDKRoundTripAgainstDaemon: the SDK import body carries
// the key spec where the daemon reads it, and the daemon's nested
// {key, metadata} reply decodes into the proto response.
func TestKMSImportKey_SDKRoundTripAgainstDaemon(t *testing.T) {
	svc := newMockKMSService()
	client := kmsDaemonSDKClient(t, svc)

	resp, err := client.ImportKey(context.Background(), &platformv1.ImportKeyRequest{
		Name:        "kek",
		Description: "imported",
		KeyMaterial: []byte("wrapped"),
		KeySpec: &platformv1.KMSKeySpec{
			Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256,
			Usage:     []platformv1.KeyUsage{platformv1.KeyUsage_KEY_USAGE_ENCRYPT, platformv1.KeyUsage_KEY_USAGE_DECRYPT},
		},
	})
	require.NoError(t, err)

	got := svc.lastImportKeyReq
	require.NotNil(t, got)
	require.Equal(t, "kek", got.Name)
	require.Equal(t, "wrapped", string(got.KeyMaterial))
	require.NotNil(t, got.KeySpec)
	require.Equal(t, int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256), got.KeySpec.Algorithm)
	require.Equal(t, []int32{int32(platformv1.KeyUsage_KEY_USAGE_ENCRYPT), int32(platformv1.KeyUsage_KEY_USAGE_DECRYPT)},
		got.KeySpec.Usage)

	require.Equal(t, "imported-key-123", resp.GetKey().GetKeyId())
	require.Equal(t, uint64(1), resp.GetKey().GetVersion())
	require.Equal(t, platformv1.KMSKeyAlgorithm(3), resp.GetKey().GetAlgorithm())
	require.Equal(t, platformv1.KeyStatus(1), resp.GetKey().GetStatus())
	require.NotZero(t, resp.GetKey().GetCreatedAt())
	require.Equal(t, "kek", resp.GetMetadata().GetName())
	require.Equal(t, "imported", resp.GetMetadata().GetDescription())
	require.NotZero(t, resp.GetTimestamp())
}

// TestKMSGetKeyVersions_SDKRoundTripAgainstDaemon: the CLI's default
// limit and a cursor reach the daemon, and a nonempty daemon page with
// numeric enums, unix times and a next cursor decodes.
func TestKMSGetKeyVersions_SDKRoundTripAgainstDaemon(t *testing.T) {
	svc := newMockKMSService()
	svc.getKeyVersionsResp = &KMSGetKeyVersionsServiceResponse{
		KeyID: "kek",
		Versions: []*KMSKeyVersionInfo{
			{Version: 1, Status: int32(platformv1.KeyStatus_KEY_STATUS_DISABLED),
				Algorithm: int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256), CreatedAt: 1767323045, DisabledAt: 1770001445},
			{Version: 2, Status: int32(platformv1.KeyStatus_KEY_STATUS_ENABLED),
				Algorithm: int32(platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256), CreatedAt: 1772420645},
		},
		NextCursor: "page-2",
		HasMore:    true,
		Timestamp:  1772420700,
	}
	client := kmsDaemonSDKClient(t, svc)

	resp, err := client.GetKeyVersions(context.Background(), &platformv1.GetKeyVersionsRequest{
		KeyId: "kek", Limit: 50, Cursor: "page-1",
	})
	require.NoError(t, err)

	require.NotNil(t, svc.lastGetKeyVersionsReq)
	require.Equal(t, "kek", svc.lastGetKeyVersionsReq.KeyID)
	require.Equal(t, int32(50), svc.lastGetKeyVersionsReq.Limit)
	require.Equal(t, "page-1", svc.lastGetKeyVersionsReq.Cursor)

	require.Equal(t, "kek", resp.GetKeyId())
	require.Equal(t, "page-2", resp.GetNextCursor())
	require.True(t, resp.GetHasMore())
	require.Len(t, resp.GetVersions(), 2)
	v1 := resp.GetVersions()[0]
	require.Equal(t, uint64(1), v1.GetVersion())
	require.Equal(t, platformv1.KeyStatus_KEY_STATUS_DISABLED, v1.GetStatus())
	require.Equal(t, platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256, v1.GetAlgorithm())
	require.Equal(t, int64(1767323045), v1.GetCreatedAt())
	require.Equal(t, int64(1770001445), v1.GetDisabledAt())
	require.Equal(t, platformv1.KeyStatus_KEY_STATUS_ENABLED, resp.GetVersions()[1].GetStatus())
}

// TestKMSUpdateKeyStatus_SDKRoundTripAgainstDaemon: the SDK's claimed
// PUT /api/v1/kms/keys/{id}/status is served by the daemon, statuses by
// name both ways (DESTROYED travels as DELETED).
func TestKMSUpdateKeyStatus_SDKRoundTripAgainstDaemon(t *testing.T) {
	// The mock echoes the request's key, version and status back.
	client := kmsDaemonSDKClient(t, newMockKMSService())

	resp, err := client.UpdateKeyStatus(context.Background(), &platformv1.UpdateKeyStatusRequest{
		KeyId: "kek", Version: 2, Status: platformv1.KeyStatus_KEY_STATUS_DESTROYED,
	})
	require.NoError(t, err)
	require.Equal(t, "kek", resp.GetKeyId())
	require.Equal(t, uint64(2), resp.GetVersion())
	require.Equal(t, platformv1.KeyStatus_KEY_STATUS_DESTROYED, resp.GetKeyStatus())
}

// TestKMSUpdateKeyStatus_DaemonRefusesUnknownStatus: a name with no
// platform.v1 status is a 400, never a default.
func TestKMSUpdateKeyStatus_DaemonRefusesUnknownStatus(t *testing.T) {
	router := mux.NewRouter()
	NewKMSHandlers(newMockKMSService(), slog.Default()).WithScopeGuard(operatorGuard()).RegisterRoutes(router)
	for _, body := range []string{`{"status":"BOGUS"}`, `{}`} {
		req := operatorRequest(http.MethodPut, "/api/v1/kms/keys/kek/status", strings.NewReader(body))
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusBadRequest, rec.Code, body)
	}
}

// statusCountingKMS counts the UpdateKeyStatus calls that reach the service.
type statusCountingKMS struct {
	*mockKMSService
	calls int
}

func (s *statusCountingKMS) UpdateKeyStatus(ctx context.Context, req *KMSUpdateKeyStatusServiceRequest) (*KMSUpdateKeyStatusServiceResponse, error) {
	s.calls++
	return s.mockKMSService.UpdateKeyStatus(ctx, req)
}

// TestKMSUpdateKeyStatus_NeedsKMSWriteScope: the status route runs behind
// the scope guard. A caller with kms:read only, and a router with no
// guard, are refused before the KMS service is called; kms:write passes.
func TestKMSUpdateKeyStatus_NeedsKMSWriteScope(t *testing.T) {
	const readToken, writeToken = "kms-read", "kms-write"
	guard := NewScopeGuard(&scopedAuthorizer{scopes: map[string][]string{
		readToken:  {"kms:read"},
		writeToken: {kmsScopeWrite},
	}}, nil, nil)

	for _, tc := range []struct {
		name  string
		guard *ScopeGuard
		token string
		want  int
		calls int
	}{
		{"kms:read is refused", guard, readToken, http.StatusForbidden, 0},
		{"no guard is refused", nil, writeToken, http.StatusForbidden, 0},
		{"kms:write reaches the service", guard, writeToken, http.StatusOK, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &statusCountingKMS{mockKMSService: newMockKMSService()}
			router := mux.NewRouter()
			NewKMSHandlers(svc, slog.Default()).WithScopeGuard(tc.guard).RegisterRoutes(router)
			req := httptest.NewRequest(http.MethodPut, "/api/v1/kms/keys/kek/status", strings.NewReader(`{"status":"DISABLED"}`))
			req.Header.Set("Authorization", "Bearer "+tc.token)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			require.Equal(t, tc.calls, svc.calls)
		})
	}
}

// TestKMSBackendStatus_SDKRoundTripAgainstDaemon: the SDK's claimed
// /api/v1/kms/backend/status is served by the daemon.
func TestKMSBackendStatus_SDKRoundTripAgainstDaemon(t *testing.T) {
	svc := newMockKMSService()
	svc.backendStatusResp = &KMSBackendStatusServiceResponse{BackendType: "tpm2", Status: "healthy", Device: "tpm0"}
	client := kmsDaemonSDKClient(t, svc)

	resp, err := client.BackendStatus(context.Background(), &platformv1.BackendStatusRequest{})
	require.NoError(t, err)
	require.Equal(t, "tpm2", resp.GetBackendType())
	require.Equal(t, "healthy", resp.GetBackendStatus())
	require.Equal(t, "tpm0", resp.GetDevice())
}

// TestKMSStatusAliasesRequireKMSRead: both backend status aliases are refused
// to a caller without kms:read, and to every caller when no guard is wired,
// without asking the service.
func TestKMSStatusAliasesRequireKMSRead(t *testing.T) {
	const readToken, otherToken = "kms-read", "ca-read"
	guard := NewScopeGuard(&scopedAuthorizer{scopes: map[string][]string{
		readToken:  {kmsScopeRead},
		otherToken: {"ca:read"},
	}}, nil, nil)

	for _, path := range []string{"/api/v1/kms/status", "/api/v1/kms/backend/status"} {
		for _, tc := range []struct {
			name  string
			guard *ScopeGuard
			token string
			want  int
		}{
			{"no kms:read is refused", guard, otherToken, http.StatusForbidden},
			{"no guard is refused", nil, readToken, http.StatusForbidden},
			{"kms:read reaches the service", guard, readToken, http.StatusOK},
		} {
			t.Run(path+" "+tc.name, func(t *testing.T) {
				svc := newMockKMSService()
				router := mux.NewRouter()
				NewKMSHandlers(svc, slog.Default()).WithScopeGuard(tc.guard).RegisterRoutes(router)
				req := httptest.NewRequest(http.MethodGet, path, nil)
				req.Header.Set("Authorization", "Bearer "+tc.token)
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				require.Equal(t, tc.want, rec.Code, rec.Body.String())
			})
		}
	}
}
