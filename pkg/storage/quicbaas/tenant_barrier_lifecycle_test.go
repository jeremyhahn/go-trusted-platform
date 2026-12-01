//go:build raft

package quicbaas

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/stretchr/testify/require"
)

func TestTenantBarrierLifecycleProbe(t *testing.T) {
	t.Skip("wip: the shared client has no embedded QRDB servicers (TransportEmbedded requires WithEmbeddedQRDB); next slice builds the SDK client via NewSDKClientWithEmbeddedServer")
	client := newSharedTestClient(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	tc, err := client.SDK().TenantMgmtService().Tenant()
	require.NoError(t, err)
	require.NotNil(t, tc)

	suffix := make([]byte, 6)
	_, err = rand.Read(suffix)
	require.NoError(t, err)
	id := "barrier-lc-" + hex.EncodeToString(suffix)
	created, err := tc.CreateTenant(ctx, &quicbaassdk.QRDBCreateTenantRequest{ID: id, Name: id, IsolationType: "barrier"})
	t.Logf("create: %+v err=%v", created, err)
	require.NoError(t, err)
	t.Cleanup(func() { t.Logf("delete: %v", tc.DeleteTenant(context.Background(), id)) })

	st, err := tc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: id})
	t.Logf("status0: %+v err=%v", st, err)
	pass := make([]byte, 32)
	_, _ = rand.Read(pass)
	ir, err := tc.TenantBarrierInit(ctx, &quicbaassdk.QRDBTenantBarrierInitRequest{TenantID: id, Passphrase: []byte(hex.EncodeToString(pass))})
	t.Logf("init: %+v err=%v", ir, err)
	st, err = tc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: id})
	t.Logf("status1: %+v err=%v", st, err)

	ds, err := client.SDK().DataStore()
	t.Logf("datastore err=%v", err)
	if ds != nil {
		t.Logf("put: %v", ds.Put(ctx, id+"/k", []byte("v")))
		v, err := ds.Get(ctx, id+"/k")
		t.Logf("get: %q %v", v, err)
	}
	t.Logf("seal: %v", tc.TenantBarrierSeal(ctx, &quicbaassdk.QRDBTenantBarrierSealRequest{TenantID: id}))
	st, err = tc.TenantBarrierStatus(ctx, &quicbaassdk.QRDBTenantBarrierStatusRequest{TenantID: id})
	t.Logf("status2: %+v err=%v", st, err)
	if ds != nil {
		v, err := ds.Get(ctx, id+"/k")
		t.Logf("get sealed: %q %v", v, err)
	}
	t.Logf("unseal wrong: %v", tc.TenantBarrierUnseal(ctx, &quicbaassdk.QRDBTenantBarrierUnsealRequest{TenantID: id, Key: []byte("00")}))
	t.Logf("unseal right: %v", tc.TenantBarrierUnseal(ctx, &quicbaassdk.QRDBTenantBarrierUnsealRequest{TenantID: id, Key: []byte(hex.EncodeToString(pass))}))
}
