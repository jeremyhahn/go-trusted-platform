//go:build raft

package quicbaas

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/require"
)

// newSealEnabledEmbeddedServer starts an embedded server the way Start does,
// but with the quicbaas seal subsystem on. Barrier-isolated tenants need it,
// and ToQuicBaaSConfig never enables it, so the shared test server refuses to
// create one. The root barrier uses the "none" strategy so the embedded boot
// needs no root passphrase; each tenant barrier keeps its own passphrase.
func newSealEnabledEmbeddedServer(t *testing.T) (*Config, *EmbeddedServer) {
	t.Helper()
	cfg := TestConfig(t)
	es, err := NewEmbeddedServer(cfg, logging.DefaultLogger())
	require.NoError(t, err)

	dbConfig := cfg.ToQuicBaaSConfig()
	dbConfig.Seal.Enabled = true
	dbConfig.Seal.Strategy = "none"
	srv, err := quicbaassdk.NewServer(dbConfig)
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	})
	es.server = srv
	require.NoError(t, es.waitForReady(context.Background()))
	es.started.Store(true)
	return cfg, es
}

// randomHex returns n random bytes, hex encoded.
func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// TestTenantBarrierLifecycle runs the lifecycle the Web Console's tenant
// barrier page drives (#2067, PR #2372) against a real embedded backend: a
// barrier-isolated tenant is initialized and holds data; sealed, its data is
// refused and a wrong passphrase does not unseal it; the right passphrase
// unseals it and the data reads back. The real-server Playwright spec cannot
// make a barrier tenant yet (go-quicbaas#358), so the lifecycle runs here.
func TestTenantBarrierLifecycle(t *testing.T) {
	cfg, es := newSealEnabledEmbeddedServer(t)
	sdkc, err := NewSDKClientWithEmbeddedServer(cfg, es)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sdkc.Close() })
	client := sdkc.Client()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tc, err := client.TenantMgmtService().Tenant()
	require.NoError(t, err)
	users := client.Identity().IAM().User()

	id := "barrier-lc-" + randomHex(t, 6)
	_, err = tc.CreateTenant(ctx, &quicbaassdk.QRDBCreateTenantRequest{
		ID: id, Name: id, IsolationType: "barrier",
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := tc.DeleteTenant(context.Background(), id); err != nil {
			t.Logf("delete tenant %s: %v", id, err)
		}
	})
	statusReq := &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: id}

	status, err := tc.TenantBarrierStatus(ctx, statusReq)
	require.NoError(t, err)
	require.False(t, status.Initialized, "a new barrier tenant is not initialized")

	passphrase := randomHex(t, 32)
	_, err = tc.TenantBarrierInit(ctx, &quicbaassdk.QRDBTenantBarrierInitRequest{
		TenantID: id, Passphrase: []byte(passphrase),
	})
	require.NoError(t, err)
	status, err = tc.TenantBarrierStatus(ctx, statusReq)
	require.NoError(t, err)
	require.True(t, status.Initialized, "init reports initialized")
	require.False(t, status.Sealed, "init leaves the barrier unsealed")

	// The tenant's data: a user, held in the tenant's barrier-backed store.
	username := "lc-" + randomHex(t, 4)
	user, err := users.Create(ctx, id, &iam.CreateUserRequest{
		Username: username, Email: username + "@example.internal",
	})
	require.NoError(t, err)
	got, err := users.Get(ctx, id, user.ID)
	require.NoError(t, err)
	require.Equal(t, username, got.Username)

	require.NoError(t, tc.TenantBarrierSeal(ctx, &quicbaassdk.QRDBTenantBarrierSealRequest{TenantID: id}))
	status, err = tc.TenantBarrierStatus(ctx, statusReq)
	require.NoError(t, err)
	require.True(t, status.Sealed, "seal reports sealed")
	require.True(t, status.Initialized)

	_, err = users.Get(ctx, id, user.ID)
	require.Error(t, err, "the sealed tenant's data must be refused")

	wrong := randomHex(t, 32)
	err = tc.TenantBarrierUnseal(ctx, &quicbaassdk.QRDBTenantBarrierUnsealRequest{TenantID: id, Key: []byte(wrong)})
	require.Error(t, err, "a wrong passphrase must not unseal")
	status, err = tc.TenantBarrierStatus(ctx, statusReq)
	require.NoError(t, err)
	require.True(t, status.Sealed, "a refused unseal leaves the barrier sealed")

	require.NoError(t, tc.TenantBarrierUnseal(ctx, &quicbaassdk.QRDBTenantBarrierUnsealRequest{TenantID: id, Key: []byte(passphrase)}))
	status, err = tc.TenantBarrierStatus(ctx, statusReq)
	require.NoError(t, err)
	require.False(t, status.Sealed, "the right passphrase unseals")

	got, err = users.Get(ctx, id, user.ID)
	require.NoError(t, err, "the unsealed tenant's data reads back")
	require.Equal(t, username, got.Username)
}
