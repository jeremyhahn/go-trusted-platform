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
	sdkerrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// IAM operations whose support depends on the IAM backend: the pinned
// embedded transport does not dispatch them, a full IAM service does.
const (
	OpValidatePolicy  = "ValidatePolicy"
	OpTestPolicy      = "TestPolicy"
	OpUpdatePolicy    = "UpdatePolicy"
	OpUpdateApp       = "UpdateApp"
	OpRotateAppSecret = "RotateAppSecret"
)

// probeName names no policy: a read-only probe that reaches a backend
// which serves the operation gets a not-found or a verdict and changes
// nothing.
const probeName = "capability-probe-does-not-exist"

// probeTenant is the tenant a read-only probe addresses.
const probeTenant = "system"

// probeTimeout bounds one backend probe.
const probeTimeout = 5 * time.Second

// probeSpecYAML is a minimal valid policy document a validation probe
// submits; validation never persists it.
const probeSpecYAML = "rules:\n  - name: probe\n    effect: deny\n    actions: [\"capability:probe\"]\n    resources: [\"capability/probe\"]\n"

// OperationSupport is implemented by an IAM client that can tell whether
// its backend serves an operation. The router reports an operation its
// client does not serve as disabled ("unimplemented") in the capabilities.
type OperationSupport interface {
	SupportsOperation(ctx context.Context, op string) bool
}

// SupportsOperation reports whether the IAM backend dispatches op.
//
// Discovery never writes: the read-only verbs (validate, test) are probed
// with a request naming nothing that exists, and the write verbs (policy
// update, app update, secret rotation) are learned from the answers the
// backend gives to the operations themselves (observeSupport). Only a
// definitive answer is cached: a typed unknown-method or Unimplemented
// error (not served), or a success or not-found (served). A timeout, an
// unavailable backend or any other error leaves the operation unknown, to
// be asked again, and an unknown operation is reported as served.
func (a *QuicBaaSIAMAdapter) SupportsOperation(ctx context.Context, op string) bool {
	if cached, ok := a.support.Load(op); ok {
		return cached.(bool)
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var err error
	switch op {
	case OpValidatePolicy:
		_, err = a.client.Policy().Validate(ctx, probeTenant, &iamsdk.Policy{
			TenantID: probeTenant, Name: probeName, SpecYAML: []byte(probeSpecYAML),
		})
	case OpTestPolicy:
		_, err = a.client.Policy().Test(ctx, probeTenant, &iamsdk.TestPolicyRequest{
			PolicyName: probeName,
			TestCases: []iamsdk.TestCase{{
				Name:     "capability-probe",
				Subject:  iamsdk.Subject{ID: probeName, TenantID: probeTenant},
				Action:   "capability:probe",
				Resource: "capability/probe",
			}},
		})
	default:
		// Write verbs are never probed; until an operation has answered
		// definitively it is reported as served.
		return true
	}
	a.observeSupport(op, err)
	supported, known := supportFromError(err)
	return !known || supported
}

// observeSupport records what err, the backend's answer to op, says about
// whether the backend serves op, when the answer is definitive.
func (a *QuicBaaSIAMAdapter) observeSupport(op string, err error) {
	if supported, known := supportFromError(err); known {
		a.support.Store(op, supported)
	}
}

// supportFromError classifies a backend answer: known is false when the
// answer says nothing definite (a transport failure, a timeout, a
// validation or permission error).
func supportFromError(err error) (supported, known bool) {
	switch {
	case err == nil:
		return true, true
	case isUnknownMethod(err) || status.Code(err) == codes.Unimplemented:
		return false, true
	case sdkerrors.IsNotFound(err) || status.Code(err) == codes.NotFound:
		return true, true
	default:
		return false, false
	}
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
