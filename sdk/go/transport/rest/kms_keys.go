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
	"encoding/json"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The KMS key-generation routes (docs/kms/api.md §2 and §4) read algorithms
// and usages as names. encoding/json would send the proto enums as numbers,
// which the routes refuse with 400, so these codecs write the names instead.

// kmsKeyAlgorithmNames maps the proto key algorithm onto the names
// POST /api/v1/kms/keys accepts and returns. An algorithm absent here is one
// the route does not mint.
var kmsKeyAlgorithmNames = map[platformv1.KMSKeyAlgorithm]string{
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_AES_256:           "AES-256-GCM",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_CHACHA20_POLY1305: "CHACHA20-POLY1305",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_2048:          "RSA-2048",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_RSA_4096:          "RSA-4096",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P256:        "ECDSA-P256",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ECDSA_P384:        "ECDSA-P384",
	platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_ED25519:           "ED25519",
}

// kmsKeyAlgorithmsByName is kmsKeyAlgorithmNames inverted, for replies.
var kmsKeyAlgorithmsByName = invertKMSKeyAlgorithmNames()

// kmsKeyUsageNames maps the proto key usage onto the names
// POST /api/v1/kms/keys accepts.
var kmsKeyUsageNames = map[platformv1.KeyUsage]string{
	platformv1.KeyUsage_KEY_USAGE_ENCRYPT: "ENCRYPT",
	platformv1.KeyUsage_KEY_USAGE_DECRYPT: "DECRYPT",
	platformv1.KeyUsage_KEY_USAGE_SIGN:    "SIGN",
	platformv1.KeyUsage_KEY_USAGE_VERIFY:  "VERIFY",
	platformv1.KeyUsage_KEY_USAGE_WRAP:    "WRAP",
	platformv1.KeyUsage_KEY_USAGE_UNWRAP:  "UNWRAP",
}

// kmsGeneratedKeyReply is the reply shape of POST /api/v1/kms/keys.
type kmsGeneratedKeyReply struct {
	KeyID              string `json:"key_id"`
	Version            uint64 `json:"version"`
	Algorithm          string `json:"algorithm"`
	Exportable         bool   `json:"exportable"`
	DeletionProtection bool   `json:"deletion_protection"`
}

func init() {
	restRequestEncoders[platformv1.KeyManagementService_GenerateKey_FullMethodName] =
		requestEncoder(platformv1.KeyManagementService_GenerateKey_FullMethodName, encodeKMSGenerateKey)
	restRequestEncoders[platformv1.KeyManagementService_GenerateDataKey_FullMethodName] =
		requestEncoder(platformv1.KeyManagementService_GenerateDataKey_FullMethodName, encodeKMSGenerateDataKey)
	restRequestEncoders[platformv1.KeyManagementService_GenerateWrappedDataKey_FullMethodName] =
		requestEncoder(platformv1.KeyManagementService_GenerateWrappedDataKey_FullMethodName, encodeKMSGenerateWrappedDataKey)

	restResponseDecoders[platformv1.KeyManagementService_GenerateKey_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_GenerateKey_FullMethodName, decodeKMSGenerateKey)
	restResponseDecoders[platformv1.KeyManagementService_GetKey_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_GetKey_FullMethodName, decodeKMSGetKey)
	restResponseDecoders[platformv1.KeyManagementService_ListKeys_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_ListKeys_FullMethodName, decodeKMSListKeys)
	restResponseDecoders[platformv1.KeyManagementService_DeleteKey_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_DeleteKey_FullMethodName, decodeKMSDeleteKey)
}

// kmsDeleteKeyReply is the server's DELETE /api/v1/kms/keys/{name} reply:
// status is the platform.v1 KeyStatus number, the dates Unix seconds.
type kmsDeleteKeyReply struct {
	KeyID        string `json:"key_id"`
	Status       int32  `json:"status"`
	DeletionDate int64  `json:"deletion_date"`
	Timestamp    int64  `json:"timestamp"`
}

// decodeKMSDeleteKey fills DeleteKeyResponse from the server's reply. The
// reply's numeric status is the key's status (key_status), not the
// response's Status message, which the default protojson decoding would
// refuse.
func decodeKMSDeleteKey(raw []byte) (*platformv1.DeleteKeyResponse, error) {
	var reply kmsDeleteKeyReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return &platformv1.DeleteKeyResponse{
		KeyId:        reply.KeyID,
		KeyStatus:    platformv1.KeyStatus(reply.Status),
		DeletionDate: reply.DeletionDate,
		Timestamp:    reply.Timestamp,
	}, nil
}

// encodeKMSGenerateKey flattens the key spec onto the route's top-level
// fields, with the algorithm and usages as names.
func encodeKMSGenerateKey(req *platformv1.GenerateKeyRequest) (map[string]interface{}, error) {
	body := map[string]interface{}{"name": req.GetName()}
	spec := req.GetKeySpec()
	if alg := spec.GetAlgorithm(); alg != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED {
		name, ok := kmsKeyAlgorithmNames[alg]
		if !ok {
			return nil, ErrKeyAlgorithmNotSupported{Algorithm: alg.String()}
		}
		body["algorithm"] = name
	}
	usages := make([]string, 0, len(spec.GetUsage()))
	for _, usage := range spec.GetUsage() {
		name, ok := kmsKeyUsageNames[usage]
		if !ok {
			return nil, ErrKeyUsageNotSupported{Usage: usage.String()}
		}
		usages = append(usages, name)
	}
	if len(usages) > 0 {
		body["usage"] = usages
	}
	if req.GetDescription() != "" {
		body["description"] = req.GetDescription()
	}
	if len(req.GetTags()) > 0 {
		body["tags"] = req.GetTags()
	}
	if req.GetOwner() != "" {
		body["owner"] = req.GetOwner()
	}
	if spec.GetExportable() {
		body["exportable"] = true
	}
	if spec.GetDeletionProtection() {
		body["deletion_protection"] = true
	}
	return body, nil
}

// encodeKMSGenerateDataKey sends the algorithm as its proto name.
func encodeKMSGenerateDataKey(req *platformv1.GenerateDataKeyRequest) (map[string]interface{}, error) {
	body := map[string]interface{}{"key_id": req.GetKeyId()}
	if err := putKMSDataKeyShape(body, "algorithm", req.GetAlgorithm(), req.GetKeySize(), req.GetContext()); err != nil {
		return nil, err
	}
	return body, nil
}

// encodeKMSGenerateWrappedDataKey sends the key algorithm as its proto name.
// The route takes no wrapping algorithm — the KEK's own applies — so a
// request naming one is refused rather than sent and silently ignored.
func encodeKMSGenerateWrappedDataKey(req *platformv1.GenerateWrappedDataKeyRequest) (map[string]interface{}, error) {
	if alg := req.GetWrappingAlgorithm(); alg != platformv1.WrappingAlgorithm_WRAPPING_ALGORITHM_UNSPECIFIED {
		return nil, ErrWrappingAlgorithmNotSupported{Algorithm: alg.String()}
	}
	body := map[string]interface{}{"wrapping_key_id": req.GetWrappingKeyId()}
	if err := putKMSDataKeyShape(body, "key_algorithm", req.GetKeyAlgorithm(), req.GetKeySize(), req.GetContext()); err != nil {
		return nil, err
	}
	return body, nil
}

// putKMSDataKeyShape writes the fields the two data-key routes share. An
// unspecified algorithm is omitted so the size picks it; a value outside the
// proto enum has no name to send and is refused.
func putKMSDataKeyShape(body map[string]interface{}, algorithmField string, alg platformv1.KMSKeyAlgorithm, keySize int32, keyContext []byte) error {
	if alg != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED {
		name, ok := platformv1.KMSKeyAlgorithm_name[int32(alg)]
		if !ok {
			return ErrKeyAlgorithmNotSupported{Algorithm: alg.String()}
		}
		body[algorithmField] = name
	}
	if keySize != 0 {
		body["key_size"] = keySize
	}
	if len(keyContext) > 0 {
		body["context"] = keyContext
	}
	return nil
}

// decodeKMSGenerateKey reads the route's flat reply into the key handle and
// metadata. An algorithm name the SDK does not know decodes as UNSPECIFIED.
func decodeKMSGenerateKey(raw []byte) (*platformv1.GenerateKeyResponse, error) {
	var reply kmsGeneratedKeyReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return &platformv1.GenerateKeyResponse{
		Status: &platformv1.Status{Success: true},
		Key: &platformv1.KMSKeyHandle{
			KeyId:     reply.KeyID,
			Version:   reply.Version,
			Algorithm: kmsKeyAlgorithmsByName[reply.Algorithm],
		},
		Metadata: &platformv1.KMSKeyMetadata{
			KeyId:              reply.KeyID,
			Algorithm:          kmsKeyAlgorithmsByName[reply.Algorithm],
			Version:            reply.Version,
			Exportable:         reply.Exportable,
			DeletionProtection: reply.DeletionProtection,
		},
	}, nil
}

// kmsKeyInfoReply is the KMS router's GET /api/v1/kms/keys/{name} payload,
// the webservice's KeyInfoResponse: a flat key record, not the
// {key, metadata} shape of GetKeyResponse.
type kmsKeyInfoReply struct {
	KeyID     string    `json:"key_id"`
	Name      string    `json:"name"`
	Algorithm string    `json:"algorithm"`
	Version   uint64    `json:"version"`
	Usage     []string  `json:"usage"`
	CreatedAt time.Time `json:"created_at"`
	RotatedAt time.Time `json:"rotated_at"`

	// The stored metadata GetKey carries; ListKeys leaves them zero.
	Status             string            `json:"status,omitempty"`
	Exportable         bool              `json:"exportable,omitempty"`
	DeletionProtection bool              `json:"deletion_protection,omitempty"`
	Description        string            `json:"description,omitempty"`
	Owner              string            `json:"owner,omitempty"`
	Tags               map[string]string `json:"tags,omitempty"`
	UpdatedAt          time.Time         `json:"updated_at,omitempty"`
	LastUsedAt         time.Time         `json:"last_used_at,omitempty"`
}

// kmsKeyStatusesByName maps the router's key status names onto the platform
// enum the way the daemon's own KMS service does: a rotating key is enabled,
// a compromised one disabled, a deleted one destroyed.
var kmsKeyStatusesByName = map[string]platformv1.KeyStatus{
	"ENABLED":          platformv1.KeyStatus_KEY_STATUS_ENABLED,
	"ROTATING":         platformv1.KeyStatus_KEY_STATUS_ENABLED,
	"DISABLED":         platformv1.KeyStatus_KEY_STATUS_DISABLED,
	"COMPROMISED":      platformv1.KeyStatus_KEY_STATUS_DISABLED,
	"PENDING_DELETION": platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION,
	"DELETED":          platformv1.KeyStatus_KEY_STATUS_DESTROYED,
}

// kmsKeyUsagesByName is kmsKeyUsageNames inverted.
var kmsKeyUsagesByName = func() map[string]platformv1.KeyUsage {
	out := make(map[string]platformv1.KeyUsage, len(kmsKeyUsageNames))
	for usage, name := range kmsKeyUsageNames {
		out[name] = usage
	}
	return out
}()

// kmsUnixSeconds is t in unix seconds, 0 for the zero time.
func kmsUnixSeconds(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// decodeKMSGetKey fills GetKeyResponse's key handle and metadata from the
// router's key record, stored status, flags, description, owner and tags
// included; with no stored update time the last rotation stands in for it.
func decodeKMSGetKey(raw []byte) (*platformv1.GetKeyResponse, error) {
	var reply kmsKeyInfoReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	algorithm := kmsKeyAlgorithmsByName[reply.Algorithm]
	created := kmsUnixSeconds(reply.CreatedAt)
	usage := make([]platformv1.KeyUsage, 0, len(reply.Usage))
	for _, name := range reply.Usage {
		if u, ok := kmsKeyUsagesByName[name]; ok {
			usage = append(usage, u)
		}
	}
	status := kmsKeyStatusesByName[reply.Status]
	updated := reply.UpdatedAt
	if updated.IsZero() {
		updated = reply.RotatedAt
	}
	return &platformv1.GetKeyResponse{
		Key: &platformv1.KMSKeyHandle{
			KeyId:     reply.KeyID,
			Version:   reply.Version,
			Algorithm: algorithm,
			Status:    status,
			CreatedAt: created,
		},
		Metadata: &platformv1.KMSKeyMetadata{
			KeyId:              reply.KeyID,
			Name:               reply.Name,
			Description:        reply.Description,
			Algorithm:          algorithm,
			Status:             status,
			Usage:              usage,
			Version:            reply.Version,
			Exportable:         reply.Exportable,
			DeletionProtection: reply.DeletionProtection,
			CreatedAt:          created,
			UpdatedAt:          kmsUnixSeconds(updated),
			LastUsedAt:         kmsUnixSeconds(reply.LastUsedAt),
			Tags:               reply.Tags,
			Owner:              reply.Owner,
		},
	}, nil
}

// kmsListKeysReply is the KMS router's ListKeys reply: each key as the flat
// key-info object GetKey answers, plus the pagination fields.
type kmsListKeysReply struct {
	Keys       []kmsKeyInfoReply `json:"keys"`
	NextCursor string            `json:"next_cursor"`
	HasMore    bool              `json:"has_more"`
	TotalCount int32             `json:"total_count"`
}

// decodeKMSListKeys maps the router's ListKeys reply, whose algorithm is a
// name and created_at an RFC 3339 time, onto ListKeysResponse.
func decodeKMSListKeys(raw []byte) (*platformv1.ListKeysResponse, error) {
	var reply kmsListKeysReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	keys := make([]*platformv1.KMSKeyHandle, 0, len(reply.Keys))
	for _, k := range reply.Keys {
		keys = append(keys, &platformv1.KMSKeyHandle{
			KeyId:     k.KeyID,
			Version:   k.Version,
			Algorithm: kmsKeyAlgorithmsByName[k.Algorithm],
			CreatedAt: kmsUnixSeconds(k.CreatedAt),
		})
	}
	return &platformv1.ListKeysResponse{
		Keys:       keys,
		NextCursor: reply.NextCursor,
		HasMore:    reply.HasMore,
		TotalCount: reply.TotalCount,
	}, nil
}

func invertKMSKeyAlgorithmNames() map[string]platformv1.KMSKeyAlgorithm {
	byName := make(map[string]platformv1.KMSKeyAlgorithm, len(kmsKeyAlgorithmNames))
	for alg, name := range kmsKeyAlgorithmNames {
		byName[name] = alg
	}
	return byName
}
