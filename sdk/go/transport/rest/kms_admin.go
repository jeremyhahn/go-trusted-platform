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
	"fmt"
	"net/http"
	"time"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// The KMS key-admin routes of the webservice KMS router
// (pkg/webservice/v1/rest/kms/router.go): ImportKey, UpdateKeyStatus,
// GetKeyVersions and BackendStatus (#1948, #452). The server names
// algorithms, usages and statuses as strings; the codecs here translate
// them to and from the proto enums.

// kmsKeyStatusNames is the server's name for each proto KeyStatus a client
// may set. DESTROYED is the server's DELETED; PENDING_IMPORT has no server
// name and is refused before the wire.
var kmsKeyStatusNames = map[platformv1.KeyStatus]string{
	platformv1.KeyStatus_KEY_STATUS_ENABLED:          "ENABLED",
	platformv1.KeyStatus_KEY_STATUS_DISABLED:         "DISABLED",
	platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION: "PENDING_DELETION",
	platformv1.KeyStatus_KEY_STATUS_DESTROYED:        "DELETED",
}

// kmsKeyStatusesByName reads a server status back as the proto KeyStatus,
// the way the gRPC daemon does (pkg/api/daemon/kms_platform_service.go):
// ROTATING reads as ENABLED and COMPROMISED as DISABLED. An unknown name
// reads as UNSPECIFIED.
var kmsKeyStatusesByName = map[string]platformv1.KeyStatus{
	"ENABLED":          platformv1.KeyStatus_KEY_STATUS_ENABLED,
	"DISABLED":         platformv1.KeyStatus_KEY_STATUS_DISABLED,
	"PENDING_DELETION": platformv1.KeyStatus_KEY_STATUS_PENDING_DELETION,
	"DELETED":          platformv1.KeyStatus_KEY_STATUS_DESTROYED,
	"ROTATING":         platformv1.KeyStatus_KEY_STATUS_ENABLED,
	"COMPROMISED":      platformv1.KeyStatus_KEY_STATUS_DISABLED,
}

func init() {
	templatedRouteTable[platformv1.KeyManagementService_ImportKey_FullMethodName] = templatedRoute{
		path:   "/api/v1/kms/keys/import",
		method: http.MethodPost,
	}
	templatedRouteTable[platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName] =
		itemRoute("/api/v1/kms/keys/{name}/status", http.MethodPut, "{name}", "key_id")
	keyVersions := itemRoute("/api/v1/kms/keys/{name}/versions", http.MethodGet, "{name}", "key_id")
	// The daemon listener pages by limit and cursor; the webservice
	// returns every version and ignores both.
	keyVersions.queryParams = []queryParam{{name: "limit", field: "limit"}, {name: "cursor", field: "cursor"}}
	templatedRouteTable[platformv1.KeyManagementService_GetKeyVersions_FullMethodName] = keyVersions
	templatedRouteTable[platformv1.KeyManagementService_BackendStatus_FullMethodName] = templatedRoute{
		path:   "/api/v1/kms/backend/status",
		method: http.MethodGet,
	}

	restRequestEncoders[platformv1.KeyManagementService_ImportKey_FullMethodName] =
		requestEncoder(platformv1.KeyManagementService_ImportKey_FullMethodName, encodeKMSImportKey)
	restRequestEncoders[platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName] =
		requestEncoder(platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName, encodeKMSUpdateKeyStatus)
	restRequestEncoders[platformv1.KeyManagementService_GetKeyVersions_FullMethodName] = encodeKMSGetKeyVersions
	restRequestEncoders[platformv1.KeyManagementService_BackendStatus_FullMethodName] =
		requestEncoder(platformv1.KeyManagementService_BackendStatus_FullMethodName,
			func(*platformv1.BackendStatusRequest) (map[string]interface{}, error) { return nil, nil })

	restResponseDecoders[platformv1.KeyManagementService_ImportKey_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_ImportKey_FullMethodName, decodeKMSImportKey)
	restResponseDecoders[platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_UpdateKeyStatus_FullMethodName, decodeKMSUpdateKeyStatus)
	restResponseDecoders[platformv1.KeyManagementService_GetKeyVersions_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_GetKeyVersions_FullMethodName, decodeKMSGetKeyVersions)
	restResponseDecoders[platformv1.KeyManagementService_BackendStatus_FullMethodName] =
		wireDecoder(platformv1.KeyManagementService_BackendStatus_FullMethodName, decodeKMSBackendStatus)

	// The versions route answers only the list; the key it lists is the
	// request's.
	restReplyCompleters[platformv1.KeyManagementService_GetKeyVersions_FullMethodName] = func(args, reply interface{}) {
		req, okReq := args.(*platformv1.GetKeyVersionsRequest)
		resp, okResp := reply.(*platformv1.GetKeyVersionsResponse)
		if okReq && okResp && req != nil && resp != nil && resp.GetKeyId() == "" {
			resp.KeyId = req.GetKeyId()
		}
	}
}

// encodeKMSImportKey builds the server's ImportKeyRequest: the algorithm
// and usages by the server's names.
func encodeKMSImportKey(req *platformv1.ImportKeyRequest) (map[string]interface{}, error) {
	body := map[string]interface{}{"name": req.GetName()}
	spec := req.GetKeySpec()
	// The import route has no field for these: refuse them rather than
	// import a key without the requested protection or size.
	switch {
	case spec.GetDeletionProtection():
		return nil, fmt.Errorf("REST ImportKey request cannot carry key_spec.deletion_protection; import the key over gRPC, which sets it at import")
	case spec.GetExportable():
		return nil, fmt.Errorf("REST ImportKey request cannot carry key_spec.exportable; use gRPC")
	case spec.GetKeySize() != 0:
		return nil, fmt.Errorf("REST ImportKey request cannot carry key_spec.key_size (%d); the algorithm fixes the size, or use gRPC", spec.GetKeySize())
	}
	// The webservice reads algorithm and usage at the top level
	// (pkg/webservice/v1/rest/kms ImportKeyRequest); the daemon listener
	// reads them from key_spec (pkg/api/rest KMSImportKeyRequest). Each
	// ignores the other's fields, so both are sent.
	keySpec := map[string]interface{}{}
	if alg := spec.GetAlgorithm(); alg != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED {
		name, ok := kmsKeyAlgorithmNames[alg]
		if !ok {
			return nil, ErrKeyAlgorithmNotSupported{Algorithm: alg.String()}
		}
		body["algorithm"] = name
		keySpec["algorithm"] = name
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
		keySpec["usage"] = usages
	}
	if len(keySpec) > 0 {
		body["key_spec"] = keySpec
	}
	if len(req.GetKeyMaterial()) > 0 {
		body["key_material"] = req.GetKeyMaterial()
	}
	if req.GetWrappingKeyId() != "" {
		body["wrapping_key_id"] = req.GetWrappingKeyId()
	}
	if req.GetDescription() != "" {
		body["description"] = req.GetDescription()
	}
	if len(req.GetTags()) > 0 {
		body["tags"] = req.GetTags()
	}
	return body, nil
}

// encodeKMSUpdateKeyStatus builds the server's UpdateKeyStatusRequest. A
// status the server has no name for (PENDING_IMPORT, UNSPECIFIED) is
// refused.
func encodeKMSUpdateKeyStatus(req *platformv1.UpdateKeyStatusRequest) (map[string]interface{}, error) {
	name, ok := kmsKeyStatusNames[req.GetStatus()]
	if !ok {
		return nil, fmt.Errorf("key status %s has no REST name", req.GetStatus())
	}
	body := map[string]interface{}{"status": name}
	if req.GetVersion() != 0 {
		body["version"] = req.GetVersion()
	}
	return body, nil
}

// encodeKMSGetKeyVersions sends no body: the key is in the path and the
// limit and cursor are in the query.
func encodeKMSGetKeyVersions(body interface{}) (interface{}, error) {
	if req, ok := body.(*platformv1.GetKeyVersionsRequest); !ok || req == nil {
		return nil, ErrUnexpectedRequestType{Method: platformv1.KeyManagementService_GetKeyVersions_FullMethodName}
	}
	return nil, nil
}

// kmsWireEnum is an algorithm or status as either server sends it: the
// webservice by name ("AES-256-GCM", "ENABLED"), the daemon listener by
// its platform.v1 number.
type kmsWireEnum struct {
	name   string
	number int32
	isNum  bool
}

func (e *kmsWireEnum) UnmarshalJSON(raw []byte) error {
	if string(raw) == "null" {
		return nil
	}
	if len(raw) > 0 && raw[0] == '"' {
		return json.Unmarshal(raw, &e.name)
	}
	e.isNum = true
	return json.Unmarshal(raw, &e.number)
}

func (e kmsWireEnum) algorithm() platformv1.KMSKeyAlgorithm {
	if e.isNum {
		return platformv1.KMSKeyAlgorithm(e.number)
	}
	return kmsKeyAlgorithmsByName[e.name]
}

func (e kmsWireEnum) status() platformv1.KeyStatus {
	if e.isNum {
		return platformv1.KeyStatus(e.number)
	}
	return kmsKeyStatusesByName[e.name]
}

// usage reads a key usage by number (daemon) or by the server's name.
func (e kmsWireEnum) usage() platformv1.KeyUsage {
	if e.isNum {
		return platformv1.KeyUsage(e.number)
	}
	for usage, name := range kmsKeyUsageNames {
		if name == e.name {
			return usage
		}
	}
	return platformv1.KeyUsage_KEY_USAGE_UNSPECIFIED
}

// kmsWireTime is a timestamp as either server sends it: the webservice
// as RFC 3339 text, the daemon listener as unix seconds.
type kmsWireTime int64

func (t *kmsWireTime) UnmarshalJSON(raw []byte) error {
	if string(raw) == "null" {
		return nil
	}
	if len(raw) > 0 && raw[0] == '"' {
		var ts time.Time
		if err := json.Unmarshal(raw, &ts); err != nil {
			return err
		}
		if !ts.IsZero() {
			*t = kmsWireTime(ts.Unix())
		}
		return nil
	}
	var secs int64
	if err := json.Unmarshal(raw, &secs); err != nil {
		return err
	}
	*t = kmsWireTime(secs)
	return nil
}

type kmsWireKeyHandle struct {
	KeyID     string      `json:"key_id"`
	Version   uint64      `json:"version"`
	Algorithm kmsWireEnum `json:"algorithm"`
	Status    kmsWireEnum `json:"status"`
	CreatedAt kmsWireTime `json:"created_at"`
}

// kmsImportKeyReply reads both import replies: the webservice's flat
// {key_id, version, algorithm} and the daemon's {key, metadata, timestamp}.
type kmsImportKeyReply struct {
	kmsWireKeyHandle
	Key      *kmsWireKeyHandle `json:"key"`
	Metadata *struct {
		kmsWireKeyHandle
		Name        string            `json:"name"`
		Description string            `json:"description"`
		Tags        map[string]string `json:"tags"`
		Usage       []kmsWireEnum     `json:"usage"`
		UpdatedAt   kmsWireTime       `json:"updated_at"`
	} `json:"metadata"`
	Timestamp int64 `json:"timestamp"`
}

func decodeKMSImportKey(raw []byte) (*platformv1.ImportKeyResponse, error) {
	var reply kmsImportKeyReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	handle := reply.kmsWireKeyHandle
	if reply.Key != nil {
		handle = *reply.Key
	}
	out := &platformv1.ImportKeyResponse{
		Status: &platformv1.Status{Success: true},
		Key: &platformv1.KMSKeyHandle{
			KeyId:     handle.KeyID,
			Version:   handle.Version,
			Algorithm: handle.Algorithm.algorithm(),
			Status:    handle.Status.status(),
			CreatedAt: int64(handle.CreatedAt),
		},
		Metadata: &platformv1.KMSKeyMetadata{
			KeyId:     handle.KeyID,
			Version:   handle.Version,
			Algorithm: handle.Algorithm.algorithm(),
			Status:    handle.Status.status(),
			CreatedAt: int64(handle.CreatedAt),
		},
		Timestamp: reply.Timestamp,
	}
	if m := reply.Metadata; m != nil {
		md := out.Metadata
		if m.KeyID != "" {
			md.KeyId = m.KeyID
		}
		if m.Version != 0 {
			md.Version = m.Version
		}
		if a := m.Algorithm.algorithm(); a != platformv1.KMSKeyAlgorithm_KMS_KEY_ALGORITHM_UNSPECIFIED {
			md.Algorithm = a
		}
		if s := m.Status.status(); s != platformv1.KeyStatus_KEY_STATUS_UNSPECIFIED {
			md.Status = s
		}
		if m.CreatedAt != 0 {
			md.CreatedAt = int64(m.CreatedAt)
		}
		md.Name, md.Description, md.Tags = m.Name, m.Description, m.Tags
		md.UpdatedAt = int64(m.UpdatedAt)
		for _, u := range m.Usage {
			if usage := u.usage(); usage != platformv1.KeyUsage_KEY_USAGE_UNSPECIFIED {
				md.Usage = append(md.Usage, usage)
			}
		}
	}
	return out, nil
}

type kmsUpdateKeyStatusReply struct {
	KeyID   string `json:"key_id"`
	Version uint64 `json:"version"`
	Status  string `json:"status"`
}

func decodeKMSUpdateKeyStatus(raw []byte) (*platformv1.UpdateKeyStatusResponse, error) {
	var reply kmsUpdateKeyStatusReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return &platformv1.UpdateKeyStatusResponse{
		Status:    &platformv1.Status{Success: true},
		KeyId:     reply.KeyID,
		Version:   reply.Version,
		KeyStatus: kmsKeyStatusesByName[reply.Status],
	}, nil
}

// kmsKeyVersionsReply reads both version listings: the webservice's
// names and RFC 3339 times, and the daemon's numbers, unix seconds and
// next-page cursor.
type kmsKeyVersionsReply struct {
	KeyID    string `json:"key_id"`
	Versions []struct {
		Version    uint64      `json:"version"`
		Status     kmsWireEnum `json:"status"`
		Algorithm  kmsWireEnum `json:"algorithm"`
		CreatedAt  kmsWireTime `json:"created_at"`
		DisabledAt kmsWireTime `json:"disabled_at"`
	} `json:"versions"`
	NextCursor string `json:"next_cursor"`
	HasMore    bool   `json:"has_more"`
	Timestamp  int64  `json:"timestamp"`
}

func decodeKMSGetKeyVersions(raw []byte) (*platformv1.GetKeyVersionsResponse, error) {
	var reply kmsKeyVersionsReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	out := &platformv1.GetKeyVersionsResponse{
		KeyId:      reply.KeyID,
		Versions:   make([]*platformv1.KMSKeyVersionInfo, 0, len(reply.Versions)),
		NextCursor: reply.NextCursor,
		HasMore:    reply.HasMore,
		Timestamp:  reply.Timestamp,
	}
	for _, v := range reply.Versions {
		out.Versions = append(out.Versions, &platformv1.KMSKeyVersionInfo{
			Version:    v.Version,
			Status:     v.Status.status(),
			Algorithm:  v.Algorithm.algorithm(),
			CreatedAt:  int64(v.CreatedAt),
			DisabledAt: int64(v.DisabledAt),
		})
	}
	return out, nil
}

type kmsBackendStatusReply struct {
	BackendType  string          `json:"backend_type"`
	Status       string          `json:"status"`
	Device       string          `json:"device"`
	Region       string          `json:"region"`
	KeyID        string          `json:"key_id"`
	PCRBanks     []string        `json:"pcr_banks"`
	PCRRegisters []int32         `json:"pcr_registers"`
	Capabilities map[string]bool `json:"capabilities"`
}

func decodeKMSBackendStatus(raw []byte) (*platformv1.BackendStatusResponse, error) {
	var reply kmsBackendStatusReply
	if err := json.Unmarshal(raw, &reply); err != nil {
		return nil, ErrUnmarshalFailed{Err: err}
	}
	return &platformv1.BackendStatusResponse{
		Status:        &platformv1.Status{Success: true},
		BackendType:   reply.BackendType,
		BackendStatus: reply.Status,
		Device:        reply.Device,
		Region:        reply.Region,
		KeyId:         reply.KeyID,
		PcrBanks:      reply.PCRBanks,
		PcrRegisters:  reply.PCRRegisters,
		Capabilities:  reply.Capabilities,
	}, nil
}
