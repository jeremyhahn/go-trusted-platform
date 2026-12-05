// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.
package rest

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestKMSKeyGeneration_EnumsTravelAsNames pins the three key-generation claims
// to their routes and to bodies that carry algorithms and usages as the names
// the routes decode, never as proto enum numbers (docs/kms/api.md §2, §4).
func TestKMSKeyGeneration_EnumsTravelAsNames(t *testing.T) {
	cases := []struct {
		name       string
		grpcMethod string
		req        proto.Message
		resp       proto.Message
		wantPath   string
		wantBody   map[string]interface{}
	}{
		{
			name:       "GenerateKey",
			grpcMethod: platformv1.KeyManagementService_GenerateKey_FullMethodName,
			req: &platformv1.GenerateKeyRequest{
				Name:        "kek",
				Description: "wraps tenant keys",
				Owner:       "ops",
				Tags:        map[string]string{"env": "prod"},
				KeySpec: &platformv1.KMSKeySpec{
					Algorithm:          platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256,
					Usage:              []platformv1.KeyUsage{platformv1.KeyUsage_KEY_USAGE_ENCRYPT, platformv1.KeyUsage_KEY_USAGE_DECRYPT},
					Exportable:         true,
					DeletionProtection: true,
				},
			},
			resp:     &platformv1.GenerateKeyResponse{},
			wantPath: "/api/v1/kms/keys",
			wantBody: map[string]interface{}{
				"name": "kek", "algorithm": "AES-256-GCM", "usage": []interface{}{"ENCRYPT", "DECRYPT"},
				"description": "wraps tenant keys", "owner": "ops", "tags": map[string]interface{}{"env": "prod"},
				"exportable": true, "deletion_protection": true,
			},
		},
		{
			name:       "GenerateKeyWithoutSpec",
			grpcMethod: platformv1.KeyManagementService_GenerateKey_FullMethodName,
			req:        &platformv1.GenerateKeyRequest{Name: "kek"},
			resp:       &platformv1.GenerateKeyResponse{},
			wantPath:   "/api/v1/kms/keys",
			wantBody:   map[string]interface{}{"name": "kek"},
		},
		{
			name:       "GenerateDataKeyCLIDefault",
			grpcMethod: platformv1.KeyManagementService_GenerateDataKey_FullMethodName,
			req: &platformv1.GenerateDataKeyRequest{KeyId: "kek", KeySize: 256, Context: []byte("aad"),
				Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256},
			resp:     &platformv1.GenerateDataKeyResponse{},
			wantPath: "/api/v1/kms/data-keys",
			wantBody: map[string]interface{}{"key_id": "kek", "algorithm": "KMS_KEY_ALGORITHM_AES_256",
				"key_size": float64(256), "context": b64("aad")},
		},
		{
			name:       "GenerateDataKeyWithoutAlgorithm",
			grpcMethod: platformv1.KeyManagementService_GenerateDataKey_FullMethodName,
			req:        &platformv1.GenerateDataKeyRequest{KeyId: "kek"},
			resp:       &platformv1.GenerateDataKeyResponse{},
			wantPath:   "/api/v1/kms/data-keys",
			wantBody:   map[string]interface{}{"key_id": "kek"},
		},
		{
			name:       "GenerateWrappedDataKey",
			grpcMethod: platformv1.KeyManagementService_GenerateWrappedDataKey_FullMethodName,
			req: &platformv1.GenerateWrappedDataKeyRequest{WrappingKeyId: "kek", KeySize: 256,
				KeyAlgorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_CHACHA20_POLY1305},
			resp:     &platformv1.GenerateWrappedDataKeyResponse{},
			wantPath: "/api/v1/kms/data-keys/wrapped",
			wantBody: map[string]interface{}{"wrapping_key_id": "kek",
				"key_algorithm": "KMS_KEY_ALGORITHM_CHACHA20_POLY1305", "key_size": float64(256)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, captured := kmsAdapter(t, `{}`)
			if err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp); err != nil {
				t.Fatalf("Invoke: %v", err)
			}
			if captured.method != http.MethodPost || captured.path != tc.wantPath {
				t.Fatalf("route = %s %s, want POST %s", captured.method, captured.path, tc.wantPath)
			}
			if !reflect.DeepEqual(captured.body, tc.wantBody) {
				t.Fatalf("body = %v, want %v", captured.body, tc.wantBody)
			}
		})
	}
}

// TestKMSKeyGeneration_UnsendableEnumsRejectedBeforeTheWire: an enum the route
// cannot carry is refused as InvalidArgument with a typed cause, and nothing
// is sent.
func TestKMSKeyGeneration_UnsendableEnumsRejectedBeforeTheWire(t *testing.T) {
	outOfEnum := platformv1.KMSKeyAlgorithm(99)
	cases := []struct {
		name       string
		grpcMethod string
		req        proto.Message
		resp       proto.Message
		wantErr    interface{}
	}{
		{
			name:       "GenerateKeyAlgorithmTheRouteDoesNotMint",
			grpcMethod: platformv1.KeyManagementService_GenerateKey_FullMethodName,
			req: &platformv1.GenerateKeyRequest{Name: "k",
				KeySpec: &platformv1.KMSKeySpec{Algorithm: platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_3072}},
			resp:    &platformv1.GenerateKeyResponse{},
			wantErr: new(ErrKeyAlgorithmNotSupported),
		},
		{
			name:       "GenerateKeyUsageTheRouteDoesNotTake",
			grpcMethod: platformv1.KeyManagementService_GenerateKey_FullMethodName,
			req: &platformv1.GenerateKeyRequest{Name: "k",
				KeySpec: &platformv1.KMSKeySpec{Usage: []platformv1.KeyUsage{platformv1.KeyUsage_KEY_USAGE_DERIVE}}},
			resp:    &platformv1.GenerateKeyResponse{},
			wantErr: new(ErrKeyUsageNotSupported),
		},
		{
			name:       "GenerateDataKeyAlgorithmOutsideTheEnum",
			grpcMethod: platformv1.KeyManagementService_GenerateDataKey_FullMethodName,
			req:        &platformv1.GenerateDataKeyRequest{KeyId: "kek", Algorithm: outOfEnum},
			resp:       &platformv1.GenerateDataKeyResponse{},
			wantErr:    new(ErrKeyAlgorithmNotSupported),
		},
		{
			name:       "GenerateWrappedDataKeyAlgorithmOutsideTheEnum",
			grpcMethod: platformv1.KeyManagementService_GenerateWrappedDataKey_FullMethodName,
			req:        &platformv1.GenerateWrappedDataKeyRequest{WrappingKeyId: "kek", KeyAlgorithm: outOfEnum},
			resp:       &platformv1.GenerateWrappedDataKeyResponse{},
			wantErr:    new(ErrKeyAlgorithmNotSupported),
		},
		{
			name:       "GenerateWrappedDataKeyWrappingAlgorithm",
			grpcMethod: platformv1.KeyManagementService_GenerateWrappedDataKey_FullMethodName,
			req: &platformv1.GenerateWrappedDataKeyRequest{WrappingKeyId: "kek",
				WrappingAlgorithm: platformv1.WrappingAlgorithm_WRAPPING_ALGORITHM_AES_GCM},
			resp:    &platformv1.GenerateWrappedDataKeyResponse{},
			wantErr: new(ErrWrappingAlgorithmNotSupported),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, captured := kmsAdapter(t, `{}`)
			err := a.Connection().Invoke(context.Background(), tc.grpcMethod, tc.req, tc.resp)
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("code = %v, want InvalidArgument (err %v)", status.Code(err), err)
			}
			if captured.method != "" {
				t.Fatalf("request reached the server: %s %s", captured.method, captured.path)
			}
			_, encodeErr := restRequestEncoders[tc.grpcMethod](tc.req)
			if !errors.As(encodeErr, tc.wantErr) {
				t.Fatalf("encoder error = %T (%v), want %T", encodeErr, encodeErr, tc.wantErr)
			}
		})
	}
}

// TestKMSGenerateKey_ReplyFillsHandleAndMetadata: the route's flat reply,
// algorithm named, decodes into the key handle and metadata.
func TestKMSGenerateKey_ReplyFillsHandleAndMetadata(t *testing.T) {
	a, _ := kmsAdapter(t, `{"key_id":"k1","version":3,"algorithm":"ECDSA-P256","exportable":true,"deletion_protection":true}`)
	resp := &platformv1.GenerateKeyResponse{}
	err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_GenerateKey_FullMethodName,
		&platformv1.GenerateKeyRequest{Name: "k1"}, resp)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	key := resp.GetKey()
	if key.GetKeyId() != "k1" || key.GetVersion() != 3 ||
		key.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256 {
		t.Fatalf("key = %v", key)
	}
	meta := resp.GetMetadata()
	if !meta.GetExportable() || !meta.GetDeletionProtection() || meta.GetKeyId() != "k1" {
		t.Fatalf("metadata = %v", meta)
	}
}

func TestKMSGetKey_FlatReplyFillsHandleAndMetadata(t *testing.T) {
	a, _ := kmsAdapter(t, `{"key_id":"k1","name":"one","algorithm":"ECDSA-P256","version":3,"usage":["SIGN"],"created_at":"2026-11-01T00:00:00Z","rotated_at":"2026-11-02T00:00:00Z"}`)
	resp := &platformv1.GetKeyResponse{}
	err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_GetKey_FullMethodName,
		&platformv1.GetKeyRequest{KeyId: "k1"}, resp)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	created := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).Unix()
	rotated := time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC).Unix()
	key := resp.GetKey()
	if key.GetKeyId() != "k1" || key.GetVersion() != 3 ||
		key.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256 ||
		key.GetCreatedAt() != created {
		t.Fatalf("key = %v", key)
	}
	meta := resp.GetMetadata()
	if meta.GetKeyId() != "k1" || meta.GetName() != "one" || meta.GetVersion() != 3 ||
		meta.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256 ||
		len(meta.GetUsage()) != 1 || meta.GetUsage()[0] != platformv1.KeyUsage_KEY_USAGE_SIGN ||
		meta.GetCreatedAt() != created || meta.GetUpdatedAt() != rotated {
		t.Fatalf("metadata = %v", meta)
	}
}

// TestKMSGetKey_StoredMetadataIsKept: a protected key's stored status, flags,
// description, owner, tags and times reach the response, not the defaults;
// the stored update time wins over the last rotation.
func TestKMSGetKey_StoredMetadataIsKept(t *testing.T) {
	a, _ := kmsAdapter(t, `{"key_id":"k1","name":"one","algorithm":"ED25519","version":2,"usage":["SIGN"],`+
		`"created_at":"2026-11-01T00:00:00Z","rotated_at":"2026-11-02T00:00:00Z",`+
		`"status":"PENDING_DELETION","exportable":true,"deletion_protection":true,`+
		`"description":"payroll","owner":"alice","tags":{"team":"finance"},`+
		`"updated_at":"2026-11-03T00:00:00Z","last_used_at":"2026-11-04T00:00:00Z"}`)
	resp := &platformv1.GetKeyResponse{}
	err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_GetKey_FullMethodName,
		&platformv1.GetKeyRequest{KeyId: "k1"}, resp)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	meta := resp.GetMetadata()
	if meta.GetStatus() != platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION ||
		resp.GetKey().GetStatus() != platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION {
		t.Fatalf("status = %v / %v", meta.GetStatus(), resp.GetKey().GetStatus())
	}
	if !meta.GetExportable() || !meta.GetDeletionProtection() {
		t.Fatalf("flags = %v %v, want both true", meta.GetExportable(), meta.GetDeletionProtection())
	}
	if meta.GetDescription() != "payroll" || meta.GetOwner() != "alice" || meta.GetTags()["team"] != "finance" {
		t.Fatalf("metadata = %v", meta)
	}
	if meta.GetUpdatedAt() != time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC).Unix() ||
		meta.GetLastUsedAt() != time.Date(2026, 11, 4, 0, 0, 0, 0, time.UTC).Unix() {
		t.Fatalf("times = %d %d", meta.GetUpdatedAt(), meta.GetLastUsedAt())
	}
	for name, want := range map[string]platformv1.KeyStatus{
		"ENABLED": platformv1.KeyStatus_KEY_STATUS_ENABLED, "ROTATING": platformv1.KeyStatus_KEY_STATUS_ENABLED,
		"DISABLED": platformv1.KeyStatus_KEY_STATUS_DISABLED, "COMPROMISED": platformv1.KeyStatus_KEY_STATUS_DISABLED,
		"DELETED": platformv1.KeyStatus_KEY_STATUS_DESTROYED, "": platformv1.KeyStatus_KEY_STATUS_UNSPECIFIED,
	} {
		got, err := decodeKMSGetKey([]byte(`{"key_id":"k1","status":"` + name + `"}`))
		if err != nil || got.GetMetadata().GetStatus() != want {
			t.Fatalf("status %q = %v (err %v), want %v", name, got.GetMetadata().GetStatus(), err, want)
		}
	}
}

func TestKMSGetKey_BadReplyIsAnUnmarshalError(t *testing.T) {
	a, _ := kmsAdapter(t, `"not json"`)
	err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_GetKey_FullMethodName,
		&platformv1.GetKeyRequest{KeyId: "k1"}, &platformv1.GetKeyResponse{})
	if status.Code(err) != codes.Internal {
		t.Fatalf("Invoke err = %v, want Internal", err)
	}
	if _, err := decodeKMSGetKey([]byte(`not json`)); !errors.As(err, new(ErrUnmarshalFailed)) {
		t.Fatalf("decode err = %v, want ErrUnmarshalFailed", err)
	}
}

// The server's DeleteKey reply carries the key ID, its numeric KeyStatus and
// the deletion date and timestamp; the transport fills DeleteKeyResponse with
// them, the numeric status as key_status (#646).
func TestKMSDeleteKey_ReplyFillsTheResponse(t *testing.T) {
	a, _ := kmsAdapter(t, `{"key_id":"k1","status":4,"deletion_date":1764633600,"timestamp":1764633601}`)
	resp := &platformv1.DeleteKeyResponse{}
	err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_DeleteKey_FullMethodName,
		&platformv1.DeleteKeyRequest{KeyId: "k1"}, resp)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if resp.GetKeyId() != "k1" || resp.GetKeyStatus() != platformv1.KeyStatus_KEY_STATUS_DESTROYED ||
		resp.GetDeletionDate() != 1764633600 || resp.GetTimestamp() != 1764633601 {
		t.Fatalf("DeleteKeyResponse = %v", resp)
	}
	if _, err := decodeKMSDeleteKey([]byte(`not json`)); !errors.As(err, new(ErrUnmarshalFailed)) {
		t.Fatalf("decode err = %v, want ErrUnmarshalFailed", err)
	}
}

// TestKMSGenerateKey_UnknownAlgorithmNameAndMalformedReply: an algorithm name
// the SDK does not know decodes as UNSPECIFIED; a reply that is not JSON is an
// error, not an empty key.
func TestKMSGenerateKey_UnknownAlgorithmNameAndMalformedReply(t *testing.T) {
	resp, err := decodeKMSGenerateKey([]byte(`{"key_id":"k1","algorithm":"UNKNOWN"}`))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.GetKey().GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED {
		t.Fatalf("algorithm = %v, want UNSPECIFIED", resp.GetKey().GetAlgorithm())
	}

	_, err = decodeKMSGenerateKey([]byte(`not json`))
	var unmarshal ErrUnmarshalFailed
	if !errors.As(err, &unmarshal) {
		t.Fatalf("err = %v, want ErrUnmarshalFailed", err)
	}
}

// TestKMSListKeys_PopulatedRouterReplyDecodes pins that the KMS router's
// ListKeys reply, with a string algorithm and an RFC 3339 created_at, decodes
// into ListKeysResponse with its pagination fields.
func TestKMSListKeys_PopulatedRouterReplyDecodes(t *testing.T) {
	a, _ := kmsAdapter(t, `{"keys":[{"key_id":"k1","version":2,"algorithm":"ECDSA-P256","created_at":"2026-01-02T03:04:05Z"}],"next_cursor":"c2","has_more":true,"total_count":3}`)
	resp := &platformv1.ListKeysResponse{}
	err := a.Connection().Invoke(context.Background(), platformv1.KeyManagementService_ListKeys_FullMethodName,
		&platformv1.ListKeysRequest{}, resp)
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	keys := resp.GetKeys()
	if len(keys) != 1 {
		t.Fatalf("keys = %v", keys)
	}
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Unix()
	key := keys[0]
	if key.GetKeyId() != "k1" || key.GetVersion() != 2 ||
		key.GetAlgorithm() != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256 ||
		key.GetCreatedAt() != created {
		t.Fatalf("key = %v", key)
	}
	if resp.GetNextCursor() != "c2" || !resp.GetHasMore() || resp.GetTotalCount() != 3 {
		t.Fatalf("pagination = %q %v %d", resp.GetNextCursor(), resp.GetHasMore(), resp.GetTotalCount())
	}
}
