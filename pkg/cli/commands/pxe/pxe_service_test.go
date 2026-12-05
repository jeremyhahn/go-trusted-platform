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

package pxe

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	computepxe "github.com/jeremyhahn/go-trusted-platform/pkg/compute/pxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/ipxe"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// serverClient drives the real daemon PXE gRPC service, backed by the real
// pkg/compute/pxe service and its state table, as a PXEServiceClient.
type serverClient struct {
	platformv1.PXEServiceClient
	srv    *daemon.PXEGRPCService
	scopes []string
}

// pxeTestSystemTenant is the system tenant the in-process PXE server is
// built with: the PXE gRPC service admits only a caller bound to it (or an
// unbound caller with Unix peer credentials, which an in-process call has not).
const pxeTestSystemTenant = "system-tenant"

// newServerClient builds the daemon PXE gRPC service over svc, bound to the
// system tenant, and a client whose calls carry a system-tenant caller with
// the given scopes.
func newServerClient(svc computepxe.Service, scopes ...string) *serverClient {
	srv := daemon.NewPXEGRPCService(logging.DefaultLogger(), svc)
	srv.SetSystemTenant(pxeTestSystemTenant)
	return &serverClient{srv: srv, scopes: scopes}
}

// caller binds ctx to the system-tenant operator, as the platform-token
// interceptor does for a real gRPC call.
func (c *serverClient) caller(ctx context.Context) context.Context {
	return grpcapi.ContextWithAuthorizedContext(ctx, &platformtoken.AuthorizedContext{
		Subject:  "pxe-operator",
		TenantID: pxeTestSystemTenant,
		Scopes:   c.scopes,
	})
}

func (c *serverClient) GetDevice(ctx context.Context, in *platformv1.GetPXEDeviceRequest, _ ...grpc.CallOption) (*platformv1.GetPXEDeviceResponse, error) {
	return c.srv.GetDevice(c.caller(ctx), in)
}

func (c *serverClient) UpdateState(ctx context.Context, in *platformv1.UpdatePXEStateRequest, _ ...grpc.CallOption) (*platformv1.UpdatePXEStateResponse, error) {
	return c.srv.UpdateState(c.caller(ctx), in)
}

func (c *serverClient) Authorize(ctx context.Context, in *platformv1.AuthorizePXEDeviceRequest, _ ...grpc.CallOption) (*platformv1.AuthorizePXEDeviceResponse, error) {
	return c.srv.Authorize(c.caller(ctx), in)
}

func (c *serverClient) RegisterDevice(ctx context.Context, in *platformv1.RegisterPXEDeviceRequest, _ ...grpc.CallOption) (*platformv1.RegisterPXEDeviceResponse, error) {
	return c.srv.RegisterDevice(c.caller(ctx), in)
}

// newRealService returns an initialized PXE service and a device walked
// through the provisioning states up to (and including) last.
func newRealService(t *testing.T, last computepxe.ProvisioningState) (computepxe.Service, string) {
	t.Helper()
	ctx := context.Background()
	plan, err := netplan.New(netplan.Environment{ID: 4}, zone.Defaults())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	cfg, err := computepxe.NewServiceConfig(plan)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	cfg.BridgeName = "br-test"
	// An unstarted iPXE server: the test drives the state table, never boots.
	// The noop VLAN integration enforces the isolation states (authorized,
	// quarantined, failed), which the service refuses to record unenforced.
	svc := computepxe.NewService(
		computepxe.WithIPXEServer(&ipxe.Server{}),
		computepxe.WithVLANIntegration(computepxe.NewNoopVLANIntegration(plan)),
	)
	if err := svc.Initialize(ctx, cfg); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	dev, err := svc.RegisterDevice(ctx, "00:11:22:33:44:55", "port-1")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	for _, s := range []computepxe.ProvisioningState{
		computepxe.StateBooting, computepxe.StateInstalling, computepxe.StateInstallComplete,
		computepxe.StateEnrolling, computepxe.StateEnrolled,
	} {
		// enrolled is reserved to SetDeviceEnrolled, which records the
		// certificate serial; set-state refuses it.
		var err error
		if s == computepxe.StateEnrolled {
			err = svc.SetDeviceEnrolled(ctx, dev.ID, "0a1b2c")
		} else {
			err = svc.UpdateDeviceState(ctx, dev.ID, s, string(s))
		}
		if err != nil {
			t.Fatalf("to %s: %v", s, err)
		}
		if s == last {
			break
		}
	}
	return svc, dev.ID
}

func runReal(t *testing.T, svc computepxe.Service, args ...string) (string, error) {
	t.Helper()
	client := newServerClient(svc, "pxe:read", "pxe:write")
	flags := &cli.CommonFlags{OutputFormat: cli.OutputFormatTable, NoColor: true}
	open := func(*cli.CommonFlags) (platformv1.PXEServiceClient, func() error, error) {
		return client, func() error { return nil }, nil
	}
	cmd := newCommandWith(func() *cli.CommonFlags { return flags }, open)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// An enrolled device is the documented input of authorize: the command
// moves it through authorizing to authorized on the real service.
func TestAuthorize_EnrolledDevice_RealService(t *testing.T) {
	svc, id := newRealService(t, computepxe.StateEnrolled)

	out, err := runReal(t, svc, "authorize", id, "--target-vlan", "406")
	if err != nil {
		t.Fatalf("authorize: %v\n%s", err, out)
	}
	dev, err := svc.GetDevice(context.Background(), id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if dev.State != computepxe.StateAuthorized {
		t.Errorf("state = %s, want authorized", dev.State)
	}
	if dev.TargetVLAN != 406 {
		t.Errorf("target VLAN = %d, want 406 (the env-4 plan's control-plane VLAN)", dev.TargetVLAN)
	}
	if !strings.Contains(out, "authorized") {
		t.Errorf("output does not show the new state:\n%s", out)
	}
}

// The service's trust checks hold: a device that has not enrolled is
// refused and stays where it was.
func TestAuthorize_NotEnrolledDevice_RealServiceRefuses(t *testing.T) {
	svc, id := newRealService(t, computepxe.StateEnrolling)

	_, err := runReal(t, svc, "authorize", id, "--target-vlan", "406")
	var rpcErr *ErrRPCFailed
	if !errors.As(err, &rpcErr) {
		t.Fatalf("err = %v, want *ErrRPCFailed", err)
	}
	dev, err := svc.GetDevice(context.Background(), id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if dev.State != computepxe.StateEnrolling {
		t.Errorf("state = %s, want enrolling (unchanged)", dev.State)
	}
}

// writeOnlyClient stands in for a credential that holds pxe:write but not
// pxe:read: the method catalog refuses GetDevice, Authorize and UpdateState
// go through.
type writeOnlyClient struct{ *serverClient }

func (c writeOnlyClient) GetDevice(context.Context, *platformv1.GetPXEDeviceRequest, ...grpc.CallOption) (*platformv1.GetPXEDeviceResponse, error) {
	return nil, status.Error(codes.PermissionDenied, "pxe:read not granted")
}

func runRealWith(t *testing.T, client platformv1.PXEServiceClient, args ...string) (string, error) {
	t.Helper()
	flags := &cli.CommonFlags{OutputFormat: cli.OutputFormatTable, NoColor: true}
	open := func(*cli.CommonFlags) (platformv1.PXEServiceClient, func() error, error) {
		return client, func() error { return nil }, nil
	}
	cmd := newCommandWith(func() *cli.CommonFlags { return flags }, open)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// A device already in authorizing needs only Authorize, which the catalog
// grants on pxe:write; the command must not demand pxe:read for it.
func TestAuthorize_AuthorizingDevice_WriteOnlyCredential(t *testing.T) {
	svc, id := newRealService(t, computepxe.StateEnrolled)
	ctx := context.Background()
	if err := svc.UpdateDeviceState(ctx, id, computepxe.StateAuthorizing, "test"); err != nil {
		t.Fatalf("to authorizing: %v", err)
	}
	client := writeOnlyClient{newServerClient(svc, "pxe:write")}

	out, err := runRealWith(t, client, "authorize", id, "--target-vlan", "406")
	if err != nil {
		t.Fatalf("authorize: %v\n%s", err, out)
	}
	dev, err := svc.GetDevice(ctx, id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if dev.State != computepxe.StateAuthorized {
		t.Errorf("state = %s, want authorized", dev.State)
	}
	if dev.TargetVLAN != 406 {
		t.Errorf("target VLAN = %d, want 406 (the env-4 plan's control-plane VLAN)", dev.TargetVLAN)
	}
}

// The documented workflow: an enrolled device authorized by a credential
// holding pxe:write only. The fallback moves it to authorizing without a
// pxe:read lookup and authorizes it.
func TestAuthorize_EnrolledDevice_WriteOnlyCredential(t *testing.T) {
	svc, id := newRealService(t, computepxe.StateEnrolled)
	client := writeOnlyClient{newServerClient(svc, "pxe:write")}

	out, err := runRealWith(t, client, "authorize", id, "--target-vlan", "406")
	if err != nil {
		t.Fatalf("authorize: %v\n%s", err, out)
	}
	dev, err := svc.GetDevice(context.Background(), id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if dev.State != computepxe.StateAuthorized {
		t.Errorf("state = %s, want authorized", dev.State)
	}
	if dev.TargetVLAN != 406 {
		t.Errorf("target VLAN = %d, want 406 (the env-4 plan's control-plane VLAN)", dev.TargetVLAN)
	}
}

// A device not yet enrolled stays where it is: the server refuses the
// authorizing transition and the command reports FailedPrecondition.
func TestAuthorize_NotEnrolledDevice_WriteOnlyCredentialRefuses(t *testing.T) {
	svc, _ := newRealService(t, computepxe.StateBooting)
	fresh, err := svc.RegisterDevice(context.Background(), "00:11:22:33:44:66", "port-2")
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	id := fresh.ID
	client := writeOnlyClient{newServerClient(svc, "pxe:write")}

	out, err := runRealWith(t, client, "authorize", id, "--target-vlan", "406")
	if err == nil {
		t.Fatalf("authorize of a discovered device succeeded:\n%s", out)
	}
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("code = %s, want FailedPrecondition (err %v)", status.Code(err), err)
	}
	dev, err := svc.GetDevice(context.Background(), id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if dev.State != computepxe.StateDiscovered {
		t.Errorf("state = %s, want discovered", dev.State)
	}
}

// A registration whose quarantine flows fail is an error, and the device
// is not left registered as if it were isolated.
func TestRegister_QuarantineFailure_RealServiceRefuses(t *testing.T) {
	ctx := context.Background()
	plan, err := netplan.New(netplan.Environment{ID: 4}, zone.Defaults())
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	cfg, err := computepxe.NewServiceConfig(plan)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	cfg.BridgeName = "br-test"
	vi := computepxe.NewNoopVLANIntegration(plan)
	if err := vi.Close(); err != nil {
		t.Fatalf("close vlan: %v", err)
	}
	svc := computepxe.NewService(computepxe.WithIPXEServer(&ipxe.Server{}), computepxe.WithVLANIntegration(vi))
	if err := svc.Initialize(ctx, cfg); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	_, err = runReal(t, svc, "register", "--mac", "00:11:22:33:44:66", "--port", "port-2")
	var rpcErr *ErrRPCFailed
	if !errors.As(err, &rpcErr) {
		t.Fatalf("err = %v, want *ErrRPCFailed", err)
	}
	if dev, err := svc.GetDeviceByMAC(ctx, "00:11:22:33:44:66"); err == nil {
		t.Errorf("device %s registered although quarantine failed", dev.ID)
	}
}

// set-state cannot record authorized: only authorize applies a target VLAN.
func TestSetState_Authorized_RealServiceRefuses(t *testing.T) {
	svc, id := newRealService(t, computepxe.StateEnrolled)
	ctx := context.Background()
	if err := svc.UpdateDeviceState(ctx, id, computepxe.StateAuthorizing, "test"); err != nil {
		t.Fatalf("to authorizing: %v", err)
	}

	_, err := runReal(t, svc, "set-state", id, "--state", "authorized", "--reason", "test")
	var rpcErr *ErrRPCFailed
	if !errors.As(err, &rpcErr) {
		t.Fatalf("err = %v, want *ErrRPCFailed", err)
	}
	dev, err := svc.GetDevice(ctx, id)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if dev.State != computepxe.StateAuthorizing {
		t.Errorf("state = %s, want authorizing (unchanged)", dev.State)
	}
}

func TestList_VLANFilterRange(t *testing.T) {
	for _, v := range []string{"0", "4095", "65536", "65556"} {
		fake := &fakePXEClient{}
		_, err := run(t, fake, "list", "--vlan", v)
		var vErr *ErrInvalidVLANFilter
		if !errors.As(err, &vErr) {
			t.Errorf("--vlan %s: err = %v, want *ErrInvalidVLANFilter", v, err)
		}
		if fake.calls != 0 {
			t.Errorf("--vlan %s: %d RPCs, want none", v, fake.calls)
		}
	}
	for _, v := range []struct {
		arg  string
		want uint32
	}{{"1", 1}, {"4094", 4094}} {
		fake := &fakePXEClient{}
		if _, err := run(t, fake, "list", "--vlan", v.arg); err != nil {
			t.Fatalf("--vlan %s: %v", v.arg, err)
		}
		if got := fake.listReq.GetFilter().GetVlan(); got != v.want {
			t.Errorf("--vlan %s: filter vlan = %d, want %d", v.arg, got, v.want)
		}
	}
	fake := &fakePXEClient{}
	if _, err := run(t, fake, "list"); err != nil {
		t.Fatalf("list without --vlan: %v", err)
	}
	if got := fake.listReq.GetFilter().GetVlan(); got != 0 {
		t.Errorf("list without --vlan: filter vlan = %d, want 0 (no filter)", got)
	}
}

// The server matches --mac against the canonical lowercase colon form, so the
// CLI sends that form for a full address or a prefix, and refuses anything
// else before any RPC.
func TestList_MACFilterCanonicalAndValidated(t *testing.T) {
	for _, v := range []struct{ arg, want string }{
		{"AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff"},
		{"aa-bb-cc-dd-ee-ff", "aa:bb:cc:dd:ee:ff"},
		{"aabb.ccdd.eeff", "aa:bb:cc:dd:ee:ff"},
		{"AA:BB", "aa:bb"},
		{"aa-bb-c", "aa:bb:c"},
		{"02:", "02:"},
	} {
		fake := &fakePXEClient{}
		if _, err := run(t, fake, "list", "--mac", v.arg); err != nil {
			t.Fatalf("--mac %s: %v", v.arg, err)
		}
		if got := fake.listReq.GetFilter().GetMacAddress(); got != v.want {
			t.Errorf("--mac %s: filter mac = %q, want %q", v.arg, got, v.want)
		}
	}
	for _, v := range []string{"zz:00", "aa:bbb", "aa::bb", ":aa", "aa:bb:cc:dd:ee:ff:00:11:22", "not-a-mac", " "} {
		fake := &fakePXEClient{}
		_, err := run(t, fake, "list", "--mac", v)
		var mErr *ErrInvalidMAC
		if !errors.As(err, &mErr) {
			t.Errorf("--mac %q: err = %v, want *ErrInvalidMAC", v, err)
		}
		if fake.calls != 0 {
			t.Errorf("--mac %q: %d RPCs, want none", v, fake.calls)
		}
	}
}

// TestList_NegativePageBoundsRefusedBeforeOpen: a negative --limit or --offset
// is refused before the client opens. gRPC and Unix would otherwise ignore the
// bound (an unlimited list or the first page) while REST refuses it, so the
// answer would change with the transport.
func TestList_NegativePageBoundsRefusedBeforeOpen(t *testing.T) {
	for _, tc := range []struct {
		flag, value string
	}{
		{"--limit", "-1"},
		{"--offset", "-1"},
		{"--limit", "-2147483648"},
	} {
		fake := &fakePXEClient{}
		opens := 0
		flags := &cli.CommonFlags{OutputFormat: cli.OutputFormatTable, NoColor: true}
		open := func(*cli.CommonFlags) (platformv1.PXEServiceClient, func() error, error) {
			opens++
			return fake, func() error { return nil }, nil
		}
		cmd := newCommandWith(func() *cli.CommonFlags { return flags }, open)
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs([]string{"list", tc.flag, tc.value})
		err := cmd.Execute()
		var pErr *ErrInvalidPageBound
		if !errors.As(err, &pErr) {
			t.Errorf("%s %s: err = %v, want *ErrInvalidPageBound", tc.flag, tc.value, err)
		} else if pErr.Flag != tc.flag {
			t.Errorf("%s %s: error names %q", tc.flag, tc.value, pErr.Flag)
		}
		if opens != 0 || fake.calls != 0 {
			t.Errorf("%s %s: %d opens, %d RPCs, want none", tc.flag, tc.value, opens, fake.calls)
		}
	}
	fake := &fakePXEClient{}
	if _, err := run(t, fake, "list", "--limit", "0", "--offset", "0"); err != nil {
		t.Fatalf("zero bounds: %v", err)
	}
	if _, err := run(t, fake, "list", "--limit", "25", "--offset", "50"); err != nil {
		t.Fatalf("positive bounds: %v", err)
	}
	if f := fake.listReq.GetFilter(); f.GetLimit() != 25 || f.GetOffset() != 50 {
		t.Errorf("filter limit/offset = %d/%d, want 25/50", f.GetLimit(), f.GetOffset())
	}
}
