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

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// =============================================================================
// QUIC PXE handlers
// =============================================================================
//
// Eight PXEService methods have their own opcodes (0xEC-0xEF, 0xFC-0xFF) and
// carry the method's request message as the whole payload. The other seven
// are PXESub* sub-opcodes of OpProvisioningCategory (0xCF): the first payload
// byte selects the method, the rest is its request message. Every opcode
// calls the same PXEService servicer the gRPC, REST, MCP and embedded
// transports use, so the QUIC path has no logic of its own.

// pxeQUICHandlers maps each direct PXE opcode to its PXEService method.
var pxeQUICHandlers = map[byte]appQUICHandler{
	quicwire.OpPXEListDevices:    pxeQUICCall("PXEListDevices", quicPXEServer, platformv1.PXEServiceServer.ListDevices),
	quicwire.OpPXEGetDevice:      pxeQUICCall("PXEGetDevice", quicPXEServer, platformv1.PXEServiceServer.GetDevice),
	quicwire.OpPXERegisterDevice: pxeQUICCall("PXERegisterDevice", quicPXEServer, platformv1.PXEServiceServer.RegisterDevice),
	quicwire.OpPXEUpdateState:    pxeQUICCall("PXEUpdateState", quicPXEServer, platformv1.PXEServiceServer.UpdateState),
	quicwire.OpPXEAuthorize:      pxeQUICCall("PXEAuthorize", quicPXEServer, platformv1.PXEServiceServer.Authorize),
	quicwire.OpPXEQuarantine:     pxeQUICCall("PXEQuarantine", quicPXEServer, platformv1.PXEServiceServer.Quarantine),
	quicwire.OpPXERetry:          pxeQUICCall("PXERetry", quicPXEServer, platformv1.PXEServiceServer.Retry),
	quicwire.OpPXERemoveDevice:   pxeQUICCall("PXERemoveDevice", quicPXEServer, platformv1.PXEServiceServer.RemoveDevice),
}

// pxeQUICSubHandlers maps each PXE sub-opcode of OpProvisioningCategory to
// its PXEService method.
var pxeQUICSubHandlers = map[byte]appQUICHandler{
	quicwire.PXESubGetDeviceByMAC:    pxeQUICCall("PXEGetDeviceByMAC", quicPXEServer, platformv1.PXEServiceServer.GetDeviceByMAC),
	quicwire.PXESubSetDeviceEnrolled: pxeQUICCall("PXESetDeviceEnrolled", quicPXEServer, platformv1.PXEServiceServer.SetDeviceEnrolled),
	quicwire.PXESubGetEvents:         pxeQUICCall("PXEGetEvents", quicPXEServer, platformv1.PXEServiceServer.GetEvents),
	quicwire.PXESubGetStatus:         pxeQUICCall("PXEGetStatus", quicPXEServer, platformv1.PXEServiceServer.GetStatus),
	quicwire.PXESubStartService:      pxeQUICCall("PXEStartService", quicPXEServer, platformv1.PXEServiceServer.StartService),
	quicwire.PXESubStopService:       pxeQUICCall("PXEStopService", quicPXEServer, platformv1.PXEServiceServer.StopService),
	quicwire.PXESubWebhookComplete:   pxeQUICCall("PXEWebhookComplete", quicPXEServer, platformv1.PXEServiceServer.WebhookComplete),
}

func quicPXEServer(h *QUICServiceHandler) platformv1.PXEServiceServer {
	return h.pxeServer
}

// pxeQUICCall is appQUICCall for the PXE service, except that a refused
// state transition (FailedPrecondition) keeps its code on the wire: the
// shared delegate mapping folds it into StatusInvalidRequest, which the SDK
// decodes as InvalidArgument, and the CLI's authorize of an enrolled device
// advances it to authorizing only on FailedPrecondition (docs/SPEC.md
// transport parity).
func pxeQUICCall[Req any, Resp any](op string, server func(*QUICServiceHandler) platformv1.PXEServiceServer, method func(platformv1.PXEServiceServer, context.Context, *Req) (Resp, error)) appQUICHandler {
	return func(h *QUICServiceHandler, ctx context.Context, body []byte) *quicwire.Response {
		var request Req
		if err := quicwire.DecodePayload(body, &request); err != nil {
			return h.errorResponse(quicwire.StatusInvalidRequest, ErrQUICDecodingFailed{Cause: err})
		}

		resp, err := method(server(h), ctx, &request)
		if err != nil {
			if status.Code(err) == codes.FailedPrecondition {
				return h.errorResponse(quicwire.StatusFailedPrecondition, ErrQUICOperationFailed{Op: op, Cause: err})
			}
			return h.grpcDelegateErrorToQUIC(op, err)
		}
		return h.encodeGRPCDelegateResponse(resp)
	}
}

// SetPXEServer wires the PXEService servicer the PXE opcodes delegate to.
// Until it is set every PXE opcode answers unavailable.
func (h *QUICServiceHandler) SetPXEServer(server platformv1.PXEServiceServer) {
	h.pxeServer = server
}

// handlePXEOperation handles the direct PXE opcodes (0xEC-0xEF, 0xFC-0xFF).
func (h *QUICServiceHandler) handlePXEOperation(ctx context.Context, req *quicwire.Request) *quicwire.Response {
	if h.pxeServer == nil {
		return h.errorResponse(quicwire.StatusUnavailable, ErrQUICServiceUnavailable{Service: "pxe"})
	}

	handler, ok := pxeQUICHandlers[req.Opcode]
	if !ok {
		return h.errorResponse(quicwire.StatusNotImplemented, ErrQUICUnknownOpcode{Opcode: req.Opcode})
	}
	return handler(h, ctx, req.Payload)
}

// handlePXECategorySub handles the PXE sub-opcodes of OpProvisioningCategory
// (0xCF). It reports false for any other sub-opcode so the category's
// remaining dispatchers can take it.
func (h *QUICServiceHandler) handlePXECategorySub(ctx context.Context, req *quicwire.Request) (*quicwire.Response, bool) {
	if len(req.Payload) == 0 {
		return nil, false
	}
	handler, ok := pxeQUICSubHandlers[req.Payload[0]]
	if !ok {
		return nil, false
	}
	if h.pxeServer == nil {
		return h.errorResponse(quicwire.StatusUnavailable, ErrQUICServiceUnavailable{Service: "pxe"}), true
	}
	return handler(h, ctx, req.Payload[1:]), true
}
