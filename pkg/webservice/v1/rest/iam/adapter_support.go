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

package iam

import (
	"context"
	"net/http"
	"time"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// IAM operations whose support depends on the IAM backend: the pinned
// embedded transport does not dispatch them, a full IAM service does.
const (
	OpValidatePolicy  = "ValidatePolicy"
	OpUpdatePolicy    = "UpdatePolicy"
	OpUpdateApp       = "UpdateApp"
	OpRotateAppSecret = "RotateAppSecret"
)

// probeName names no policy or app: a probe that reaches a backend which
// serves the operation gets a not-found and changes nothing.
const probeName = "capability-probe-does-not-exist"

// probeTenant is the tenant a probe addresses.
const probeTenant = "system"

// probeTimeout bounds one backend probe.
const probeTimeout = 5 * time.Second

// OperationSupport is implemented by an IAM client that can tell whether
// its backend serves an operation. The router reports an operation its
// client does not serve as disabled ("unimplemented") in the capabilities.
type OperationSupport interface {
	SupportsOperation(ctx context.Context, op string) bool
}

// SupportsOperation reports whether the IAM backend dispatches op. It
// probes the backend once per operation with a request naming nothing
// that exists, and caches the answer: only a typed unknown-method or
// Unimplemented error means the operation is not served. An operation
// this adapter does not probe is served.
func (a *QuicBaaSIAMAdapter) SupportsOperation(ctx context.Context, op string) bool {
	if cached, ok := a.support.Load(op); ok {
		return cached.(bool)
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var err error
	switch op {
	case OpValidatePolicy:
		_, err = a.client.Policy().Validate(ctx, probeTenant, &iamsdk.Policy{TenantID: probeTenant, Name: probeName})
	case OpUpdatePolicy:
		desc := ""
		_, err = a.client.Policy().Update(ctx, probeTenant, probeName, &iamsdk.UpdatePolicyRequest{Description: &desc})
	case OpUpdateApp:
		_, err = a.client.App().Update(ctx, probeTenant, probeName, &iamsdk.UpdateAppRequest{Name: probeName})
	case OpRotateAppSecret:
		_, err = a.client.App().RotateSecret(ctx, probeTenant, probeName)
	default:
		return true
	}
	supported := !(isUnknownMethod(err) || status.Code(err) == codes.Unimplemented)
	a.support.Store(op, supported)
	return supported
}

// backendOperation is a route handler whose operation the IAM backend may
// not serve. The capabilities endpoint asks CapabilityUnimplemented and
// reports the route disabled when it answers true.
type backendOperation struct {
	http.Handler
	op      string
	support OperationSupport
}

// CapabilityUnimplemented reports whether the backend does not serve the
// route's operation.
func (b *backendOperation) CapabilityUnimplemented() bool {
	return !b.support.SupportsOperation(context.Background(), b.op)
}

// backendOp wraps h so the capabilities report follows the backend's
// support for op; a client that cannot tell leaves h as it is.
func (r *IAMRouter) backendOp(op string, h http.Handler) http.Handler {
	support, ok := r.handlers.iamClient.(OperationSupport)
	if !ok {
		return h
	}
	return &backendOperation{Handler: h, op: op, support: support}
}
