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
	"reflect"

	iamsdk "github.com/jeremyhahn/go-quicbaas/sdk/go/client/iam"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport/embedded"
)

// IAM operations whose support depends on the IAM backend: the pinned
// embedded transport does not dispatch them, a full IAM service does.
const (
	OpValidatePolicy  = "ValidatePolicy"
	OpUpdatePolicy    = "UpdatePolicy"
	OpUpdateApp       = "UpdateApp"
	OpRotateAppSecret = "RotateAppSecret"
)

// OperationSupport is implemented by an IAM client that can tell whether
// its backend serves an operation. The router reports an operation its
// client does not serve as disabled ("unimplemented") in the capabilities.
type OperationSupport interface {
	SupportsOperation(ctx context.Context, op string) bool
}

// backendMethod is the SDK transport's service and method for an
// operation.
type backendMethod struct {
	service string
	method  string
}

// backendMethods maps each backend-dependent operation to the transport
// method the IAM SDK sends it as.
var backendMethods = map[string]backendMethod{
	OpValidatePolicy:  {service: "quicbaas.IAM.Policy", method: "Validate"},
	OpUpdatePolicy:    {service: "quicbaas.IAM.Policy", method: "Update"},
	OpUpdateApp:       {service: "quicbaas.IAM.App", method: "Update"},
	OpRotateAppSecret: {service: "quicbaas.IAM.App", method: "RotateSecret"},
}

// embeddedDispatches is the part of the pinned embedded transport's method
// table that covers backendMethods: true for a method it dispatches. The
// pinned go-quicbaas embedded transport dispatches none of the four;
// TestSupportsOperation_EmbeddedTableMatchesTransport checks this table
// against the real transport so an SDK bump cannot leave it stale.
var embeddedDispatches = map[string]bool{
	OpValidatePolicy:  false,
	OpUpdatePolicy:    false,
	OpUpdateApp:       false,
	OpRotateAppSecret: false,
}

// MethodSupport is the typed capability call: an IAM client that can tell
// from its own method table, without issuing the operation, whether its
// backend dispatches service/method. A non-nil error means the answer is
// not known (for example a transient failure).
type MethodSupport interface {
	SupportsMethod(ctx context.Context, service, method string) (bool, error)
}

// embeddedTransportType is the type of the SDK's in-process transport.
var embeddedTransportType = reflect.TypeOf((*embedded.Transport)(nil))

// usesEmbeddedTransport reports whether client is the IAM SDK's client
// over the in-process embedded transport. It inspects only the dynamic
// type of the client's transport field; it calls nothing.
func usesEmbeddedTransport(client iamsdk.Client) bool {
	v := reflect.ValueOf(client)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return false
	}
	field := v.Elem().FieldByName("transport")
	if !field.IsValid() || field.Kind() != reflect.Interface || field.IsNil() {
		return false
	}
	return field.Elem().Type() == embeddedTransportType
}

// SupportsOperation reports whether the IAM backend dispatches op. It
// never issues the operation, or any other IAM call that could change
// state: the answer comes from read-only information only, in this order:
// the client's typed capability call (MethodSupport), the pinned embedded
// transport's method table when the client runs over that transport, or
// served for any other backend (a full IAM service serves all four). Only
// a definitive answer is cached; an unknown one reports the operation
// served (the handler maps a real unimplemented reply to 501) and is asked
// again next time. An operation outside backendMethods is served.
func (a *QuicBaaSIAMAdapter) SupportsOperation(ctx context.Context, op string) bool {
	if cached, ok := a.support.Load(op); ok {
		return cached.(bool)
	}
	method, ok := backendMethods[op]
	if !ok {
		return true
	}
	var supported bool
	switch {
	case a.client == nil:
		return true
	case isMethodSupport(a.client):
		var err error
		supported, err = a.client.(MethodSupport).SupportsMethod(ctx, method.service, method.method)
		if err != nil {
			return true
		}
	case usesEmbeddedTransport(a.client):
		supported = embeddedDispatches[op]
	default:
		supported = true
	}
	a.support.Store(op, supported)
	return supported
}

func isMethodSupport(client iamsdk.Client) bool {
	_, ok := client.(MethodSupport)
	return ok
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
