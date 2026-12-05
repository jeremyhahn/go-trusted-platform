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

package mcp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"reflect"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	tpmsvc "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/tpm"
)

func TestTPMSealNVMethodsAreRouted(t *testing.T) {
	want := map[string]string{
		platformv1.TPMService_Seal_FullMethodName:          "platform_tpm_seal",
		platformv1.TPMService_Unseal_FullMethodName:        "platform_tpm_unseal",
		platformv1.TPMService_ReadNVRAM_FullMethodName:     "platform_tpm_nv_read",
		platformv1.TPMService_WriteNVRAM_FullMethodName:    "platform_tpm_nv_write",
		platformv1.TPMService_UndefineNVRAM_FullMethodName: "platform_tpm_nv_delete",
	}
	for method, tool := range want {
		if got := grpcMethodToMCPToolMap[method]; got != tool {
			t.Errorf("%s routes to %q, want %q", method, got, tool)
		}
	}
	if got, ok := grpcMethodToMCPToolMap[platformv1.TPMService_DefineNVRAM_FullMethodName]; ok {
		t.Errorf("DefineNVRAM routes to %q, want no route (the server has no define tool)", got)
	}
}

func TestInvoke_TPMSeal_SendsTheToolArguments(t *testing.T) {
	var calls []toolCall
	adapter := provisioningTLSTestServer(t, map[string]interface{}{
		"platform_tpm_seal": map[string]interface{}{"sealed_data": base64.StdEncoding.EncodeToString([]byte("blob"))},
	}, &calls)

	reply := &platformv1.SealResponse{}
	if err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_Seal_FullMethodName,
		&platformv1.SealRequest{Data: []byte("secret"), Cn: "disk-key", Password: "pw", PcrIndices: []uint32{0, 7}}, reply); err != nil {
		t.Fatalf("Invoke: %v", err)
	}

	if len(calls) != 1 || calls[0].Name != "platform_tpm_seal" {
		t.Fatalf("calls = %v, want one platform_tpm_seal call", calls)
	}
	want := map[string]interface{}{
		"data":     base64.StdEncoding.EncodeToString([]byte("secret")),
		"cn":       "disk-key",
		"password": "pw",
		"pcrs":     []interface{}{float64(0), float64(7)},
	}
	if !reflect.DeepEqual(calls[0].Arguments, want) {
		t.Errorf("wire args = %v, want %v", calls[0].Arguments, want)
	}
	if string(reply.GetSealedData()) != "blob" {
		t.Errorf("sealed data = %q, want %q", reply.GetSealedData(), "blob")
	}
	if !reply.GetStatus().GetSuccess() {
		t.Errorf("status = %v, want success", reply.GetStatus())
	}
}

func TestInvoke_TPMSeal_RefusesAnotherParent(t *testing.T) {
	cases := map[string]*platformv1.SealRequest{
		"parent_handle":   {Data: []byte("secret"), ParentHandle: 0x81000002},
		"parent_password": {Data: []byte("secret"), ParentPassword: "p"},
		"pcr_bank":        {Data: []byte("secret"), PcrBank: platformv1.PCRBank_PCR_BANK_SHA1},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			var calls []toolCall
			adapter := provisioningTLSTestServer(t, map[string]interface{}{}, &calls)
			err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_Seal_FullMethodName,
				req, &platformv1.SealResponse{})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("Invoke code = %v, want InvalidArgument", status.Code(err))
			}
			if len(calls) != 0 {
				t.Errorf("calls = %v, want no tool call", calls)
			}
		})
	}
}

func TestInvoke_TPMUnseal_RefusesAnotherParent(t *testing.T) {
	cases := map[string]*platformv1.UnsealRequest{
		"parent_handle":   {Cn: "disk-key", ParentHandle: 0x81000002},
		"parent_password": {Cn: "disk-key", ParentPassword: "p"},
		"pcr_bank":        {Cn: "disk-key", PcrBank: platformv1.PCRBank_PCR_BANK_SHA1},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			var calls []toolCall
			adapter := provisioningTLSTestServer(t, map[string]interface{}{}, &calls)
			err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_Unseal_FullMethodName,
				req, &platformv1.UnsealResponse{})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("Invoke code = %v, want InvalidArgument", status.Code(err))
			}
			if len(calls) != 0 {
				t.Errorf("calls = %v, want no tool call", calls)
			}
		})
	}
}

func TestInvoke_TPMUnseal_CarriesTheData(t *testing.T) {
	var calls []toolCall
	adapter := provisioningTLSTestServer(t, map[string]interface{}{
		"platform_tpm_unseal": map[string]interface{}{"data": base64.StdEncoding.EncodeToString([]byte("secret"))},
	}, &calls)

	reply := &platformv1.UnsealResponse{}
	if err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_Unseal_FullMethodName,
		&platformv1.UnsealRequest{Cn: "disk-key", Password: "pw"}, reply); err != nil {
		t.Fatalf("Invoke: %v", err)
	}

	if len(calls) != 1 || calls[0].Name != "platform_tpm_unseal" {
		t.Fatalf("calls = %v, want one platform_tpm_unseal call", calls)
	}
	want := map[string]interface{}{"cn": "disk-key", "password": "pw"}
	if !reflect.DeepEqual(calls[0].Arguments, want) {
		t.Errorf("wire args = %v, want %v", calls[0].Arguments, want)
	}
	if string(reply.GetData()) != "secret" {
		t.Errorf("data = %q, want %q", reply.GetData(), "secret")
	}
	if !reply.GetStatus().GetSuccess() {
		t.Errorf("status = %v, want success", reply.GetStatus())
	}
}

func TestInvoke_TPMReadNVRAM_CarriesTheData(t *testing.T) {
	var calls []toolCall
	adapter := provisioningTLSTestServer(t, map[string]interface{}{
		"platform_tpm_nv_read": map[string]interface{}{
			"index": 0x01500000,
			"data":  base64.StdEncoding.EncodeToString([]byte("abcd")),
			"size":  4,
		},
	}, &calls)

	reply := &platformv1.ReadNVRAMResponse{}
	if err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_ReadNVRAM_FullMethodName,
		&platformv1.ReadNVRAMRequest{Index: 0x01500000, Size: 4, Offset: 2, Password: "pw"}, reply); err != nil {
		t.Fatalf("Invoke: %v", err)
	}

	if len(calls) != 1 || calls[0].Name != "platform_tpm_nv_read" {
		t.Fatalf("calls = %v, want one platform_tpm_nv_read call", calls)
	}
	args := calls[0].Arguments
	if args["index"] != float64(0x01500000) || args["size"] != float64(4) ||
		args["offset"] != float64(2) || args["password"] != "pw" {
		t.Errorf("wire args = %v, want index, size, offset and password", args)
	}
	if string(reply.GetData()) != "abcd" {
		t.Errorf("data = %q, want %q", reply.GetData(), "abcd")
	}
}

// TestInvoke_TPMReadNVRAM_CapsTheSize pins the size ReadNVRAM sends to
// platform_tpm_nv_read: no NV index exceeds 65535 bytes, so a larger size
// reads the whole index (as TPMGRPCService.ReadNVRAM does) instead of being
// refused by the tool, 65535 passes unchanged and 0 sends no size.
func TestInvoke_TPMReadNVRAM_CapsTheSize(t *testing.T) {
	tests := []struct {
		name     string
		size     uint32
		wantSize interface{}
	}{
		{name: "oversized", size: math.MaxUint32, wantSize: float64(math.MaxUint16)},
		{name: "largest", size: math.MaxUint16, wantSize: float64(math.MaxUint16)},
		{name: "unset", size: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls []toolCall
			adapter := provisioningTLSTestServer(t, map[string]interface{}{
				"platform_tpm_nv_read": map[string]interface{}{
					"index": 0x01500000,
					"data":  base64.StdEncoding.EncodeToString([]byte("abcd")),
					"size":  4,
				},
			}, &calls)

			reply := &platformv1.ReadNVRAMResponse{}
			if err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_ReadNVRAM_FullMethodName,
				&platformv1.ReadNVRAMRequest{Index: 0x01500000, Size: tc.size}, reply); err != nil {
				t.Fatalf("Invoke: %v", err)
			}

			if len(calls) != 1 || calls[0].Name != "platform_tpm_nv_read" {
				t.Fatalf("calls = %v, want one platform_tpm_nv_read call", calls)
			}
			args := calls[0].Arguments
			size, hasSize := args["size"]
			if tc.wantSize == nil {
				if hasSize {
					t.Errorf("size = %v, want no size key for an unset size", size)
				}
			} else if size != tc.wantSize {
				t.Errorf("size = %v, want 65535: no NV index is larger, and the tool refuses more", size)
			}
			if args["index"] != float64(0x01500000) {
				t.Errorf("index = %v, want %v", args["index"], float64(0x01500000))
			}
			if _, ok := args["offset"]; ok {
				t.Errorf("wire args = %v, want no offset", args)
			}
			if _, ok := args["password"]; ok {
				t.Errorf("wire args = %v, want no password", args)
			}
			if string(reply.GetData()) != "abcd" {
				t.Errorf("data = %q, want %q", reply.GetData(), "abcd")
			}
		})
	}
}

func TestInvoke_TPMWriteNVRAM_CarriesTheStatus(t *testing.T) {
	var calls []toolCall
	adapter := provisioningTLSTestServer(t, map[string]interface{}{
		"platform_tpm_nv_write": map[string]interface{}{"success": true, "message": "wrote 4 bytes"},
	}, &calls)

	reply := &platformv1.WriteNVRAMResponse{}
	if err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_WriteNVRAM_FullMethodName,
		&platformv1.WriteNVRAMRequest{Index: 0x01500000, Data: []byte("abcd")}, reply); err != nil {
		t.Fatalf("Invoke: %v", err)
	}

	if len(calls) != 1 || calls[0].Name != "platform_tpm_nv_write" {
		t.Fatalf("calls = %v, want one platform_tpm_nv_write call", calls)
	}
	args := calls[0].Arguments
	if args["index"] != float64(0x01500000) || args["data"] != base64.StdEncoding.EncodeToString([]byte("abcd")) {
		t.Errorf("wire args = %v, want index and base64 data", args)
	}
	if !reply.GetStatus().GetSuccess() || reply.GetStatus().GetMessage() != "wrote 4 bytes" {
		t.Errorf("status = %v, want the daemon's success", reply.GetStatus())
	}
}

func TestInvoke_TPMUndefineNVRAM_SendsTheOwnerAuth(t *testing.T) {
	var calls []toolCall
	adapter := provisioningTLSTestServer(t, map[string]interface{}{
		"platform_tpm_nv_delete": map[string]interface{}{"success": true, "message": "undefined"},
	}, &calls)

	reply := &platformv1.UndefineNVRAMResponse{}
	if err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_UndefineNVRAM_FullMethodName,
		&platformv1.UndefineNVRAMRequest{Index: 0x01500000, ParentPassword: "owner"}, reply); err != nil {
		t.Fatalf("Invoke: %v", err)
	}

	if len(calls) != 1 || calls[0].Name != "platform_tpm_nv_delete" {
		t.Fatalf("calls = %v, want one platform_tpm_nv_delete call", calls)
	}
	want := map[string]interface{}{"index": float64(0x01500000), "parent_password": "owner"}
	if !reflect.DeepEqual(calls[0].Arguments, want) {
		t.Errorf("wire args = %v, want %v", calls[0].Arguments, want)
	}
	if !reply.GetStatus().GetSuccess() || reply.GetStatus().GetMessage() != "undefined" {
		t.Errorf("status = %v, want the daemon's success", reply.GetStatus())
	}

	calls = nil
	err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_UndefineNVRAM_FullMethodName,
		&platformv1.UndefineNVRAMRequest{Index: 0x01500000, Password: "x"}, &platformv1.UndefineNVRAMResponse{})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("Invoke code = %v, want InvalidArgument for an index password", status.Code(err))
	}
	if len(calls) != 0 {
		t.Errorf("calls = %v, want no tool call", calls)
	}
}

func TestTPMSealNVDecoders_RejectWrongTypes(t *testing.T) {
	wrongReq := &platformv1.QuoteRequest{}
	builders := map[string]mcpArgBuilder{
		"seal":     buildTPMSealNVSealArgs,
		"unseal":   buildTPMSealNVUnsealArgs,
		"read":     buildTPMSealNVReadArgs,
		"undefine": buildTPMSealNVUndefineArgs,
	}
	for name, build := range builders {
		var wrongArgs ErrUnexpectedArgsType
		if _, err := build(wrongReq); !errors.As(err, &wrongArgs) {
			t.Errorf("%s args: got %v, want ErrUnexpectedArgsType", name, err)
		}
	}

	wrongReply := &platformv1.QuoteResponse{}
	decoders := map[string]mcpReplyDecoder{
		"seal":     decodeTPMSealNVSealResult,
		"unseal":   decodeTPMSealNVUnsealResult,
		"write":    decodeTPMSealNVWriteResult,
		"undefine": decodeTPMSealNVUndefineResult,
	}
	for name, decode := range decoders {
		var wrong ErrUnexpectedReplyType
		if err := decode(map[string]interface{}{}, wrongReply); !errors.As(err, &wrong) {
			t.Errorf("%s reply: got %v, want ErrUnexpectedReplyType", name, err)
		}
	}
}

func TestTPMSealNVFieldUnsupported_Message(t *testing.T) {
	err := ErrTPMSealNVFieldUnsupported{Method: "Seal", Field: "parent_handle"}
	if got, want := err.Error(), "Seal: parent_handle is not supported over MCP"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

// tpmSealNVWrapperClient builds a services/tpm Client on the test MCP
// server, so the domain wrappers send their own defaults (#2156 Codex).
func tpmSealNVWrapperClient(t *testing.T, results map[string]interface{}, calls *[]toolCall) *tpmsvc.Client {
	t.Helper()
	client, err := tpmsvc.NewClient(provisioningTLSTestServer(t, results, calls))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return client
}

func TestTPMSealNV_SealDomainSendsTheWrapperDefaults(t *testing.T) {
	var calls []toolCall
	client := tpmSealNVWrapperClient(t, map[string]interface{}{
		"platform_tpm_seal": map[string]interface{}{"sealed_data": base64.StdEncoding.EncodeToString([]byte("blob"))},
	}, &calls)

	// An empty PCRBank goes out as SHA256 and the parent handle stays unset:
	// the server seals under its configured SSRK.
	resp, err := client.SealDomain(context.Background(), &tpmsvc.SealRequest{
		CN: "disk-key", Data: []byte("secret"), Password: "pw", PCRIndices: []uint32{0, 7},
	})
	if err != nil {
		t.Fatalf("SealDomain: %v", err)
	}
	if len(calls) != 1 || calls[0].Name != "platform_tpm_seal" {
		t.Fatalf("calls = %v, want one platform_tpm_seal call", calls)
	}
	want := map[string]interface{}{
		"data":     base64.StdEncoding.EncodeToString([]byte("secret")),
		"cn":       "disk-key",
		"password": "pw",
		"pcrs":     []interface{}{float64(0), float64(7)},
	}
	if !reflect.DeepEqual(calls[0].Arguments, want) {
		t.Errorf("wire args = %v, want %v", calls[0].Arguments, want)
	}
	if resp.Status == nil || !resp.Status.Success {
		t.Errorf("status = %v, want success", resp.Status)
	}
}

func TestTPMSealNV_UnsealDomainSendsTheWrapperDefaults(t *testing.T) {
	var calls []toolCall
	client := tpmSealNVWrapperClient(t, map[string]interface{}{
		"platform_tpm_unseal": map[string]interface{}{"data": base64.StdEncoding.EncodeToString([]byte("secret"))},
	}, &calls)

	resp, err := client.UnsealDomain(context.Background(), &tpmsvc.UnsealRequest{
		CN: "disk-key", Password: "pw",
	})
	if err != nil {
		t.Fatalf("UnsealDomain: %v", err)
	}
	if len(calls) != 1 || calls[0].Name != "platform_tpm_unseal" {
		t.Fatalf("calls = %v, want one platform_tpm_unseal call", calls)
	}
	want := map[string]interface{}{"cn": "disk-key", "password": "pw"}
	if !reflect.DeepEqual(calls[0].Arguments, want) {
		t.Errorf("wire args = %v, want %v", calls[0].Arguments, want)
	}
	if string(resp.Data) != "secret" {
		t.Errorf("data = %q, want %q", resp.Data, "secret")
	}
}

func TestTPMSealNV_SealAndUnsealRefuseOtherParentChoices(t *testing.T) {
	cases := map[string]struct {
		handle uint32
		pw     string
		bank   platformv1.PCRBank
	}{
		"another bank":    {handle: 0, bank: platformv1.PCRBank_PCR_BANK_SHA384},
		"another handle":  {handle: 0x81000002, bank: platformv1.PCRBank_PCR_BANK_SHA256},
		"parent password": {handle: 0, pw: "p", bank: platformv1.PCRBank_PCR_BANK_SHA256},
	}
	for name, tc := range cases {
		t.Run("seal "+name, func(t *testing.T) {
			var calls []toolCall
			adapter := provisioningTLSTestServer(t, map[string]interface{}{}, &calls)
			err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_Seal_FullMethodName,
				&platformv1.SealRequest{Data: []byte("secret"), ParentHandle: tc.handle, ParentPassword: tc.pw, PcrBank: tc.bank},
				&platformv1.SealResponse{})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("Invoke code = %v, want InvalidArgument", status.Code(err))
			}
			if len(calls) != 0 {
				t.Errorf("calls = %v, want no tool call", calls)
			}
		})
		t.Run("unseal "+name, func(t *testing.T) {
			var calls []toolCall
			adapter := provisioningTLSTestServer(t, map[string]interface{}{}, &calls)
			err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_Unseal_FullMethodName,
				&platformv1.UnsealRequest{Cn: "k", ParentHandle: tc.handle, ParentPassword: tc.pw, PcrBank: tc.bank},
				&platformv1.UnsealResponse{})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("Invoke code = %v, want InvalidArgument", status.Code(err))
			}
			if len(calls) != 0 {
				t.Errorf("calls = %v, want no tool call", calls)
			}
		})
	}
}

// TestTPMSealNV_SealAndUnsealRefuseEveryExplicitParentHandle pins that an
// explicit parent handle is refused even when it names the default SRK
// handle: the server seals under its configured SSRK, whose handle may be
// another one, and the transport cannot verify it.
func TestTPMSealNV_SealAndUnsealRefuseEveryExplicitParentHandle(t *testing.T) {
	for _, handle := range []uint32{0x81000001, 0x81000002} {
		name := fmt.Sprintf("0x%08x", handle)
		t.Run("seal "+name, func(t *testing.T) {
			var calls []toolCall
			adapter := provisioningTLSTestServer(t, map[string]interface{}{}, &calls)
			err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_Seal_FullMethodName,
				&platformv1.SealRequest{Data: []byte("secret"), ParentHandle: handle, PcrBank: platformv1.PCRBank_PCR_BANK_SHA256},
				&platformv1.SealResponse{})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("Seal parent handle %s: Invoke code = %v, want InvalidArgument", name, status.Code(err))
			}
			if len(calls) != 0 {
				t.Errorf("calls = %v, want no tool call", calls)
			}
		})
		t.Run("unseal "+name, func(t *testing.T) {
			var calls []toolCall
			adapter := provisioningTLSTestServer(t, map[string]interface{}{}, &calls)
			err := adapter.Connection().Invoke(context.Background(), platformv1.TPMService_Unseal_FullMethodName,
				&platformv1.UnsealRequest{Cn: "k", ParentHandle: handle, PcrBank: platformv1.PCRBank_PCR_BANK_SHA256},
				&platformv1.UnsealResponse{})
			if status.Code(err) != codes.InvalidArgument {
				t.Errorf("Unseal parent handle %s: Invoke code = %v, want InvalidArgument", name, status.Code(err))
			}
			if len(calls) != 0 {
				t.Errorf("calls = %v, want no tool call", calls)
			}
		})
	}
}

func TestTPMSealNV_UndefineNVRAMDomainSendsTheOwnerAuth(t *testing.T) {
	var calls []toolCall
	client := tpmSealNVWrapperClient(t, map[string]interface{}{
		"platform_tpm_nv_delete": map[string]interface{}{"success": true, "message": "undefined"},
	}, &calls)

	if _, err := client.UndefineNVRAMDomain(context.Background(), 0x01500000, "owner"); err != nil {
		t.Fatalf("UndefineNVRAMDomain: %v", err)
	}
	if len(calls) != 1 || calls[0].Name != "platform_tpm_nv_delete" {
		t.Fatalf("calls = %v, want one platform_tpm_nv_delete call", calls)
	}
	want := map[string]interface{}{"index": float64(0x01500000), "parent_password": "owner"}
	if !reflect.DeepEqual(calls[0].Arguments, want) {
		t.Errorf("wire args = %v, want %v", calls[0].Arguments, want)
	}

	calls = nil
	if _, err := client.UndefineNVRAMDomain(context.Background(), 0x01500000, ""); err != nil {
		t.Fatalf("UndefineNVRAMDomain without owner auth: %v", err)
	}
	if len(calls) != 1 || !reflect.DeepEqual(calls[0].Arguments, map[string]interface{}{"index": float64(0x01500000)}) {
		t.Errorf("calls = %v, want one call with the index only", calls)
	}

	// A request that sets the index password itself is still refused.
	calls = nil
	err := provisioningTLSTestServer(t, map[string]interface{}{}, &calls).Connection().Invoke(context.Background(),
		platformv1.TPMService_UndefineNVRAM_FullMethodName,
		&platformv1.UndefineNVRAMRequest{Index: 0x01500000, Password: "idx"}, &platformv1.UndefineNVRAMResponse{})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("Invoke code = %v, want InvalidArgument for an index password", status.Code(err))
	}
	if len(calls) != 0 {
		t.Errorf("calls = %v, want no tool call", calls)
	}
}
