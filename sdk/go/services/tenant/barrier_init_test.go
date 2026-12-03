package tenant

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// initRecordingClient records InitTenantBarrier requests and refuses an empty
// passphrase as the v2 server does.
type initRecordingClient struct {
	platformv1.TenantServiceClient
	reqs []*platformv1.InitTenantBarrierRequest
}

func (c *initRecordingClient) InitTenantBarrier(_ context.Context, req *platformv1.InitTenantBarrierRequest, _ ...grpc.CallOption) (*platformv1.InitTenantBarrierResponse, error) {
	c.reqs = append(c.reqs, req)
	if req.GetPassphrase() == "" {
		return nil, status.Error(codes.InvalidArgument, "barrier passphrase is required")
	}
	return &platformv1.InitTenantBarrierResponse{}, nil
}

// TestInitTenantBarrier_V1SignatureRefusedOnTheWire keeps the v1 Go method
// compiling for existing callers: it sends the v1 request (no passphrase),
// which the server refuses with InvalidArgument.
func TestInitTenantBarrier_V1SignatureRefusedOnTheWire(t *testing.T) {
	fake := &initRecordingClient{}
	var v1 func(context.Context, string, int32, int32) error = NewClientFromGRPC(fake).InitTenantBarrier

	err := v1(context.Background(), "t1", 0, 0)
	var failed *ErrInitTenantBarrierFailed
	if !errors.As(err, &failed) {
		t.Fatalf("err = %v, want *ErrInitTenantBarrierFailed", err)
	}
	if got := status.Code(failed.Cause); got != codes.InvalidArgument {
		t.Errorf("cause code = %v, want InvalidArgument", got)
	}
	if len(fake.reqs) != 1 || fake.reqs[0].GetPassphrase() != "" || fake.reqs[0].GetTenantId() != "t1" {
		t.Errorf("requests = %v, want one v1 request for t1 with no passphrase", fake.reqs)
	}
}

// TestInitTenantBarrierWithPassphrase_SendsField4 asserts the v2 method sends
// the operator passphrase as given.
func TestInitTenantBarrierWithPassphrase_SendsField4(t *testing.T) {
	fake := &initRecordingClient{}
	if err := NewClientFromGRPC(fake).InitTenantBarrierWithPassphrase(context.Background(), "t1", "operator-pass", 0, 0); err != nil {
		t.Fatalf("InitTenantBarrierWithPassphrase: %v", err)
	}
	if len(fake.reqs) != 1 || fake.reqs[0].GetPassphrase() != "operator-pass" {
		t.Errorf("requests = %v, want one with passphrase operator-pass", fake.reqs)
	}
}
