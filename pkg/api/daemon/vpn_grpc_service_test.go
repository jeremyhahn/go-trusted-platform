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
	"errors"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/auth"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	gwstate "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/state"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util/peercred"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vpn"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// vpnTestPolicy is a posture policy module that compiles.
const vpnTestPolicy = `package vpn.posture

import rego.v1

default allow := false

allow if input.posture.agent_version == "9.9.9"
`

// vpnTestSnapshots is an in-memory gateway telemetry store.
type vpnTestSnapshots struct {
	snaps map[string]*gwstate.Snapshot
	err   error
}

func (s *vpnTestSnapshots) Put(snap *gwstate.Snapshot) error {
	s.snaps[snap.GatewayID] = snap
	return nil
}

func (s *vpnTestSnapshots) Get(id string) (*gwstate.Snapshot, error) {
	if s.err != nil {
		return nil, s.err
	}
	snap, ok := s.snaps[id]
	if !ok {
		return nil, gwstate.ErrSnapshotNotFound{GatewayID: id}
	}
	return snap, nil
}

func (s *vpnTestSnapshots) List() ([]*gwstate.Snapshot, error) {
	if s.err != nil {
		return nil, s.err
	}
	out := make([]*gwstate.Snapshot, 0, len(s.snaps))
	for _, snap := range s.snaps {
		out = append(out, snap)
	}
	return out, nil
}

func (s *vpnTestSnapshots) Delete(id string) error {
	delete(s.snaps, id)
	return nil
}

// vpnOperatorContext is the local Unix-peer operator, which the server's PEP decides.
func vpnOperatorContext() context.Context {
	return peercred.ContextWithProcessCredentials(context.Background())
}

// newVPNTestServer builds the gRPC service over a real VPN control plane on
// in-memory storage, with a telemetry store holding one VPN gateway and one
// gateway that runs no VPN service.
func newVPNTestServer(t *testing.T) (*VPNGRPCService, *quicbaas.MockStorage) {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	controlPlane, err := vpn.NewService(storage, logging.DefaultLogger())
	require.NoError(t, err)

	reported := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	controlPlane.SetGatewaySnapshotStore(&vpnTestSnapshots{snaps: map[string]*gwstate.Snapshot{
		"gw-1": {
			GatewayID:  "gw-1",
			ReportedAt: reported,
			VPN: &gwstate.VPNState{
				Running:           true,
				Admissions:        7,
				Refusals:          2,
				LastRefusal:       "peer not enrolled",
				EnrolledPeers:     3,
				LeasesByDataPlane: map[string]int{"masque": 1},
				Leases: []gwstate.VPNLeaseState{{
					ID: "lease-1", TenantID: "acme", DeviceID: "laptop-1", Address: "10.99.0.2",
					DataPlane: "masque", Zones: []string{"management"},
					IssuedAt: reported, ExpiresAt: reported.Add(time.Hour), Renewals: 4,
				}},
				PosturePolicyErrors: []string{"globex/corp: compile failed"},
				RejectedPeers: []gwstate.VPNRejectedPeer{
					{TenantID: "acme", DeviceID: "laptop-9", Reason: `zone "storage" is not reachable`},
				},
				Revocations:       map[string]uint64{"expired": 5},
				PostureViolations: map[string]uint64{"secure-boot": 2},
				Reattest: &gwstate.DurationHistogram{Count: 2, SumSeconds: 0.3, Buckets: []gwstate.HistogramBucket{
					{UpperBoundSeconds: 0.25, Count: 1},
				}},
			},
		},
		"gw-2": {GatewayID: "gw-2", ReportedAt: reported},
	}})
	server := NewVPNGRPCService(logging.DefaultLogger(), controlPlane)
	server.SetPEP(allowAllPEP(nil))
	return server, storage
}

func TestVPNGRPCService_PeerLifecycle(t *testing.T) {
	server, _ := newVPNTestServer(t)
	ctx := operatorContext()

	enrolled, err := server.EnrolPeer(ctx, &platformv1.EnrolVPNPeerRequest{
		Peer: &platformv1.VPNPeer{TenantId: "acme", DeviceId: "laptop-1", Zones: []string{"management"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "laptop-1", enrolled.GetPeer().GetDeviceId())
	assert.Equal(t, []string{"management"}, enrolled.GetPeer().GetZones())
	assert.NotZero(t, enrolled.GetPeer().GetEnrolledAtUnix())

	_, err = server.EnrolPeer(ctx, &platformv1.EnrolVPNPeerRequest{
		Peer: &platformv1.VPNPeer{TenantId: "globex", DeviceId: "phone-1"},
	})
	require.NoError(t, err)

	listed, err := server.ListPeers(ctx, &platformv1.ListVPNPeersRequest{TenantId: "acme"})
	require.NoError(t, err)
	require.Len(t, listed.GetPeers(), 1, "the tenant filter must hide other tenants' peers")

	_, err = server.RevokePeer(ctx, &platformv1.RevokeVPNPeerRequest{TenantId: "acme", DeviceId: "laptop-1"})
	require.NoError(t, err)

	_, err = server.RevokePeer(ctx, &platformv1.RevokeVPNPeerRequest{TenantId: "acme", DeviceId: "laptop-1"})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

// TestVPNGRPCService_RefusesCrossTenantCaller proves a tenant-bound caller
// reaches only its own tenant: a request naming another tenant, or no tenant
// (which would list every tenant), is PermissionDenied and reaches no store.
func TestVPNGRPCService_RefusesCrossTenantCaller(t *testing.T) {
	server, _ := newVPNTestServer(t)
	_, err := server.EnrolPeer(operatorContext(), &platformv1.EnrolVPNPeerRequest{
		Peer: &platformv1.VPNPeer{TenantId: "globex", DeviceId: "phone-1"},
	})
	require.NoError(t, err)

	acme := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{ID: "op", TenantID: "acme"})

	calls := map[string]func(tenant string) error{
		"EnrolPeer": func(tenant string) error {
			_, err := server.EnrolPeer(acme, &platformv1.EnrolVPNPeerRequest{
				Peer: &platformv1.VPNPeer{TenantId: tenant, DeviceId: "laptop-1"},
			})
			return err
		},
		"ListPeers": func(tenant string) error {
			_, err := server.ListPeers(acme, &platformv1.ListVPNPeersRequest{TenantId: tenant})
			return err
		},
		"RevokePeer": func(tenant string) error {
			_, err := server.RevokePeer(acme, &platformv1.RevokeVPNPeerRequest{TenantId: tenant, DeviceId: "phone-1"})
			return err
		},
		"GetPosturePolicy": func(tenant string) error {
			_, err := server.GetPosturePolicy(acme, &platformv1.GetVPNPosturePolicyRequest{TenantId: tenant, Name: "corp"})
			return err
		},
		"SetPosturePolicy": func(tenant string) error {
			_, err := server.SetPosturePolicy(acme, &platformv1.SetVPNPosturePolicyRequest{
				Policy: &platformv1.VPNPosturePolicy{TenantId: tenant, Name: "corp", Module: vpnTestPolicy},
			})
			return err
		},
		"DeletePosturePolicy": func(tenant string) error {
			_, err := server.DeletePosturePolicy(acme, &platformv1.DeleteVPNPosturePolicyRequest{TenantId: tenant, Name: "corp"})
			return err
		},
		"ListPosturePolicies": func(tenant string) error {
			_, err := server.ListPosturePolicies(acme, &platformv1.ListVPNPosturePoliciesRequest{TenantId: tenant})
			return err
		},
	}
	for name, call := range calls {
		for _, tenant := range []string{"globex", ""} {
			t.Run(name+"/tenant="+tenant, func(t *testing.T) {
				assert.Equal(t, codes.PermissionDenied, status.Code(call(tenant)))
			})
		}
	}

	// The globex peer survived the refused revocation.
	listed, err := server.ListPeers(operatorContext(), &platformv1.ListVPNPeersRequest{TenantId: "globex"})
	require.NoError(t, err)
	assert.Len(t, listed.GetPeers(), 1)

	// The caller's own tenant is admitted.
	_, err = server.ListPeers(acme, &platformv1.ListVPNPeersRequest{TenantId: "acme"})
	require.NoError(t, err)
}

// TestVPNGRPC_TenantlessCallerCannotListAllTenants proves an authenticated
// caller with no tenant cannot list every tenant's peers or posture policies
// by omitting tenant_id: the empty request tenant reads as "all tenants" in
// the backend, so the refusal must come before the backend is reached.
func TestVPNGRPC_TenantlessCallerCannotListAllTenants(t *testing.T) {
	server, storage := newVPNTestServer(t)
	_, err := server.EnrolPeer(operatorContext(), &platformv1.EnrolVPNPeerRequest{
		Peer: &platformv1.VPNPeer{TenantId: "globex", DeviceId: "phone-1"},
	})
	require.NoError(t, err)

	tenantless := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{ID: "op"})

	// A store failure makes any backend call Unavailable, so PermissionDenied
	// proves the backend was never called.
	storage.ListError = errors.New("backend must not be called")
	peers, err := server.ListPeers(tenantless, &platformv1.ListVPNPeersRequest{TenantId: ""})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Nil(t, peers)
	policies, err := server.ListPosturePolicies(tenantless, &platformv1.ListVPNPosturePoliciesRequest{TenantId: ""})
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
	assert.Nil(t, policies)
	storage.ListError = nil

	// A tenant-bound caller naming its own tenant still lists.
	globex := context.WithValue(context.Background(), ContextKeyIdentity, &auth.Identity{ID: "op", TenantID: "globex"})
	listed, err := server.ListPeers(globex, &platformv1.ListVPNPeersRequest{TenantId: "globex"})
	require.NoError(t, err)
	assert.Len(t, listed.GetPeers(), 1)
	_, err = server.ListPosturePolicies(globex, &platformv1.ListVPNPosturePoliciesRequest{TenantId: "globex"})
	require.NoError(t, err)
}

// The unbound local operator lists every tenant with an empty tenant: the
// service routes it to the system-scope lists, never to a tenant-scoped list
// with "". authorizeVPNTenant has refused every tenant-bound caller by then.
func TestVPNGRPCService_OperatorEmptyTenantListsEveryTenant(t *testing.T) {
	server, _ := newVPNTestServer(t)
	ctx := operatorContext()
	for _, tenant := range []string{"acme", "globex"} {
		_, err := server.EnrolPeer(ctx, &platformv1.EnrolVPNPeerRequest{
			Peer: &platformv1.VPNPeer{TenantId: tenant, DeviceId: "laptop-1"},
		})
		require.NoError(t, err)
	}

	listed, err := server.ListPeers(ctx, &platformv1.ListVPNPeersRequest{TenantId: ""})
	require.NoError(t, err)
	tenants := make([]string, 0, len(listed.GetPeers()))
	for _, p := range listed.GetPeers() {
		tenants = append(tenants, p.GetTenantId())
	}
	assert.ElementsMatch(t, []string{"acme", "globex"}, tenants)

	// Without the opa build tag no posture policy can be stored, so this pins
	// only that the empty tenant is listed rather than refused.
	_, err = server.ListPosturePolicies(ctx, &platformv1.ListVPNPosturePoliciesRequest{TenantId: ""})
	require.NoError(t, err)
}

func TestVPNGRPCService_StoreFailureIsUnavailable(t *testing.T) {
	server, storage := newVPNTestServer(t)
	storage.ListError = errors.New("raft leader lost")

	_, err := server.ListPeers(operatorContext(), &platformv1.ListVPNPeersRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestVPNGRPCService_GetStatusReportsGatewayTelemetry(t *testing.T) {
	server, _ := newVPNTestServer(t)
	ctx := operatorContext()

	resp, err := server.GetStatus(ctx, &platformv1.GetVPNStatusRequest{})
	require.NoError(t, err)
	require.Len(t, resp.GetGateways(), 2)

	vpnGateway := resp.GetGateways()[0]
	assert.Equal(t, "gw-1", vpnGateway.GetGatewayId())
	assert.True(t, vpnGateway.GetReporting())
	assert.True(t, vpnGateway.GetRunning())
	assert.Equal(t, uint64(7), vpnGateway.GetAdmissions())
	assert.Equal(t, uint64(2), vpnGateway.GetRefusals())
	assert.Equal(t, uint32(3), vpnGateway.GetEnrolledPeers())
	assert.Equal(t, map[string]uint32{"masque": 1}, vpnGateway.GetLeasesByDataPlane())
	require.Len(t, vpnGateway.GetLeases(), 1)
	assert.Equal(t, "10.99.0.2", vpnGateway.GetLeases()[0].GetAddress())
	assert.Equal(t, uint32(4), vpnGateway.GetLeases()[0].GetRenewals())
	assert.Equal(t, []string{"globex/corp: compile failed"}, vpnGateway.GetPosturePolicyErrors())
	require.Len(t, vpnGateway.GetRejectedPeers(), 1, "a refused peer is reported with its gateway")
	assert.Equal(t, "acme", vpnGateway.GetRejectedPeers()[0].GetTenantId())
	assert.Equal(t, "laptop-9", vpnGateway.GetRejectedPeers()[0].GetDeviceId())
	assert.Equal(t, `zone "storage" is not reachable`, vpnGateway.GetRejectedPeers()[0].GetReason())
	assert.Equal(t, map[string]uint64{"expired": 5}, vpnGateway.GetRevocations())
	assert.Equal(t, map[string]uint64{"secure-boot": 2}, vpnGateway.GetPostureViolations())
	reattest := vpnGateway.GetReattest()
	require.NotNil(t, reattest)
	assert.Equal(t, uint64(2), reattest.GetCount())
	assert.InDelta(t, 0.3, reattest.GetSumSeconds(), 1e-9)
	require.Len(t, reattest.GetBuckets(), 1)
	assert.Equal(t, 0.25, reattest.GetBuckets()[0].GetUpperBoundSeconds())
	assert.Equal(t, uint64(1), reattest.GetBuckets()[0].GetCount())

	plainGateway := resp.GetGateways()[1]
	assert.False(t, plainGateway.GetReporting(), "a gateway without a VPN section is not reporting")
	assert.Empty(t, plainGateway.GetLeases())
	assert.Nil(t, plainGateway.GetReattest())

	_, err = server.GetStatus(ctx, &platformv1.GetVPNStatusRequest{GatewayId: "gw-missing"})
	assert.Equal(t, codes.NotFound, status.Code(err))
}

func TestVPNGRPCService_GetStatusWithoutTelemetryIsUnavailable(t *testing.T) {
	server, _ := newVPNTestServer(t)
	server.Backend().(*vpn.Service).SetGatewaySnapshotStore(nil)

	_, err := server.GetStatus(operatorContext(), &platformv1.GetVPNStatusRequest{})
	assert.Equal(t, codes.Unavailable, status.Code(err))
}

func TestVPNGRPCService_WithoutBackendEveryRPCIsUnavailable(t *testing.T) {
	server := NewVPNGRPCService(nil, nil)
	ctx := operatorContext()

	calls := map[string]func() error{
		"EnrolPeer": func() error {
			_, err := server.EnrolPeer(ctx, &platformv1.EnrolVPNPeerRequest{})
			return err
		},
		"ListPeers": func() error {
			_, err := server.ListPeers(ctx, &platformv1.ListVPNPeersRequest{})
			return err
		},
		"RevokePeer": func() error {
			_, err := server.RevokePeer(ctx, &platformv1.RevokeVPNPeerRequest{})
			return err
		},
		"GetStatus": func() error {
			_, err := server.GetStatus(ctx, &platformv1.GetVPNStatusRequest{})
			return err
		},
		"GetPosturePolicy": func() error {
			_, err := server.GetPosturePolicy(ctx, &platformv1.GetVPNPosturePolicyRequest{})
			return err
		},
		"SetPosturePolicy": func() error {
			_, err := server.SetPosturePolicy(ctx, &platformv1.SetVPNPosturePolicyRequest{})
			return err
		},
		"DeletePosturePolicy": func() error {
			_, err := server.DeletePosturePolicy(ctx, &platformv1.DeleteVPNPosturePolicyRequest{})
			return err
		},
		"ListPosturePolicies": func() error {
			_, err := server.ListPosturePolicies(ctx, &platformv1.ListVPNPosturePoliciesRequest{})
			return err
		},
	}
	for name, call := range calls {
		assert.Equal(t, codes.Unavailable, status.Code(call()), name)
	}
}

// vpnServiceErrorCases pins the failure class each pkg/vpn error takes on
// the gRPC surface and on the QUIC wire, so the two cannot drift apart. A
// cancelled call has no QUIC status of its own: its caller has gone, and
// nothing reads the answer.
var vpnServiceErrorCases = []struct {
	err  error
	grpc codes.Code
	quic byte
}{
	{&vpn.ErrInvalidArgument{Field: "tenant_id", Reason: "required"}, codes.InvalidArgument, quicwire.StatusInvalidArgument},
	{&vpn.ErrInvalidPosturePolicy{TenantID: "acme", Name: "corp", Reason: "parse"}, codes.InvalidArgument, quicwire.StatusInvalidArgument},
	{&vpn.ErrPeerNotFound{TenantID: "acme", DeviceID: "d"}, codes.NotFound, quicwire.StatusNotFound},
	{&vpn.ErrPosturePolicyNotFound{TenantID: "acme", Name: "corp"}, codes.NotFound, quicwire.StatusNotFound},
	{&vpn.ErrGatewayNotFound{GatewayID: "gw"}, codes.NotFound, quicwire.StatusNotFound},
	{&vpn.ErrKeyCollision{Kind: "peer", Key: "a", Stored: "b"}, codes.Aborted, quicwire.StatusAlreadyExists},
	{&vpn.ErrStoreUnavailable{Op: "list", Cause: errors.New("down")}, codes.Unavailable, quicwire.StatusUnavailable},
	{&vpn.ErrPolicyEngineUnavailable{Cause: errors.New("down")}, codes.Unavailable, quicwire.StatusUnavailable},
	{&vpn.ErrStatusUnavailable{Reason: "no store"}, codes.Unavailable, quicwire.StatusUnavailable},
	{context.Canceled, codes.Canceled, quicwire.StatusInternalError},
	{context.DeadlineExceeded, codes.DeadlineExceeded, quicwire.StatusTimeout},
	{errors.New("unexpected"), codes.Internal, quicwire.StatusInternalError},
}

func TestVPNErrToGRPC_MapsEveryTypedError(t *testing.T) {
	for _, tc := range vpnServiceErrorCases {
		assert.Equal(t, tc.grpc, status.Code(vpnErrToGRPC(tc.err)), "%T", tc.err)
	}
}

func TestClampUint32(t *testing.T) {
	assert.Equal(t, uint32(5), clampUint32(5))
	assert.Equal(t, uint32(0), clampUint32(-1), "a negative count clamps to zero")
	assert.Equal(t, uint32(math.MaxUint32), clampUint32(math.MaxInt), "an overflowing count saturates")
}

func TestBuildVPNControlPlane(t *testing.T) {
	assert.Nil(t, buildVPNControlPlane(nil, logging.DefaultLogger()), "no config means no control plane")
	assert.Nil(t, buildVPNControlPlane(&Config{}, logging.DefaultLogger()), "no platform storage means no control plane")
}
