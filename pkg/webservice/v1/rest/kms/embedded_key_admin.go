package kms

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-quicbaas/pkg/service"
	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/transport"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
)

// kmsServiceName is the service name the go-quicbaas SDK KMS client uses
// on its transport (unexported serviceName in sdk/go/client/kms).
const kmsServiceName = "quicbaas.KMS"

// serviceKeyAdmin sends the key-admin calls that the go-quicbaas embedded
// transport dispatches only for pkg/service request types (ImportKey,
// UpdateKeyStatus, ListKeyVersions) as those types; every other call goes
// through the wrapped SDK client.
type serviceKeyAdmin struct {
	kmsclient.Client
	tr transport.Transport
}

// WithServiceKeyAdmin wraps c so that ImportKey, UpdateKeyStatus and
// ListKeyVersions send pkg/service request types over tr. Use it only on
// the embedded transport: the remote transport serves the SDK types.
func WithServiceKeyAdmin(c kmsclient.Client, tr transport.Transport) kmsclient.Client {
	if c == nil || tr == nil {
		return c
	}
	return &serviceKeyAdmin{Client: c, tr: tr}
}

// ImportKey imports key material through a service.ImportKeyRequest.
func (s *serviceKeyAdmin) ImportKey(ctx context.Context, req *kmsclient.ImportKeyRequest) (*kmsclient.ImportKeyResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("kms: import key: nil request")
	}
	attrs, err := keyAttributesFor(req.Algorithm)
	if err != nil {
		return nil, err
	}
	usage := make([]service.KeyUsage, 0, len(req.Usage))
	for _, u := range req.Usage {
		usage = append(usage, serviceKeyUsage(u))
	}
	resp, err := s.tr.Request(ctx, kmsServiceName, "ImportKey", &service.ImportKeyRequest{
		KeyMaterial:   req.KeyMaterial,
		WrappingKeyID: req.WrappingKeyID,
		Name:          req.Name,
		Description:   req.Description,
		Usage:         usage,
		Tags:          req.Tags,
		KeyAttributes: attrs,
	})
	if err != nil {
		return nil, err
	}
	switch r := resp.(type) {
	case *kmsclient.ImportKeyResponse:
		return r, nil
	case *service.ImportKeyResponse:
		if r == nil {
			return nil, fmt.Errorf("kms: import key: empty response")
		}
		out := &kmsclient.ImportKeyResponse{Algorithm: req.Algorithm}
		if r.Key != nil {
			out.KeyID = r.Key.KeyID
			out.Version = int(r.Key.Version)
			if a, ok := sdkAlgorithm(r.Key.Algorithm); ok {
				out.Algorithm = a
			}
		}
		if out.KeyID == "" && r.Metadata != nil {
			out.KeyID = r.Metadata.KeyID
		}
		return out, nil
	}
	return nil, fmt.Errorf("kms: import key: unexpected response type %T", resp)
}

// UpdateKeyStatus changes a key's status through a service.UpdateKeyStatusRequest.
func (s *serviceKeyAdmin) UpdateKeyStatus(ctx context.Context, req *kmsclient.UpdateKeyStatusRequest) (*kmsclient.UpdateKeyStatusResponse, error) {
	if req == nil {
		return nil, fmt.Errorf("kms: update key status: nil request")
	}
	status, ok := serviceKeyStatus(req.Status)
	if !ok {
		return nil, fmt.Errorf("kms: update key status: unknown status %d", req.Status)
	}
	if req.Version < 0 {
		return nil, fmt.Errorf("kms: update key status: negative version %d", req.Version)
	}
	resp, err := s.tr.Request(ctx, kmsServiceName, "UpdateKeyStatus", &service.UpdateKeyStatusRequest{
		KeyID:   req.KeyID,
		Version: uint64(req.Version),
		Status:  status,
	})
	if err != nil {
		return nil, err
	}
	switch r := resp.(type) {
	case *kmsclient.UpdateKeyStatusResponse:
		return r, nil
	case *service.UpdateKeyStatusResponse:
		if r == nil {
			return nil, fmt.Errorf("kms: update key status: empty response")
		}
		newStatus := r.NewStatus
		if newStatus == "" {
			newStatus = r.Status
		}
		out := &kmsclient.UpdateKeyStatusResponse{KeyID: r.KeyID, Version: int(r.Version), Status: req.Status}
		if st, ok := sdkKeyStatus(newStatus); ok {
			out.Status = st
		}
		return out, nil
	}
	return nil, fmt.Errorf("kms: update key status: unexpected response type %T", resp)
}

// ListKeyVersions lists a key's versions through a service.ListKeyVersionsRequest,
// keeping each version's DisabledAt.
func (s *serviceKeyAdmin) ListKeyVersions(ctx context.Context, keyID string) (*kmsclient.ListKeyVersionsResponse, error) {
	resp, err := s.tr.Request(ctx, kmsServiceName, "ListKeyVersions", &service.ListKeyVersionsRequest{KeyID: keyID})
	if err != nil {
		return nil, err
	}
	switch r := resp.(type) {
	case *kmsclient.ListKeyVersionsResponse:
		return r, nil
	case *service.ListKeyVersionsResponse:
		if r == nil {
			return nil, fmt.Errorf("kms: list key versions: empty response")
		}
		out := &kmsclient.ListKeyVersionsResponse{KeyID: r.KeyID, Versions: make([]kmsclient.KeyVersionInfo, 0, len(r.Versions))}
		if out.KeyID == "" {
			out.KeyID = keyID
		}
		for _, v := range r.Versions {
			if v == nil {
				continue
			}
			info := kmsclient.KeyVersionInfo{Version: int(v.Version), CreatedAt: v.CreatedAt}
			if st, ok := sdkKeyStatus(v.Status); ok {
				info.Status = st
			}
			if a, ok := sdkAlgorithm(v.Algorithm); ok {
				info.Algorithm = a
			}
			if v.DisabledAt != nil {
				info.DisabledAt = *v.DisabledAt
			} else {
				info.DisabledAt = time.Time{}
			}
			out.Versions = append(out.Versions, info)
		}
		return out, nil
	}
	return nil, fmt.Errorf("kms: list key versions: unexpected response type %T", resp)
}

// keyAttributesFor mirrors sdkAlgToKeyAttributes in go-quicbaas
// sdk/go/transport/embedded/handlers_kms.go: the service validates an
// explicit algorithm on import.
func keyAttributesFor(alg kmsclient.KeyAlgorithm) (*xkms.KeyAttributes, error) {
	switch alg {
	case kmsclient.AlgorithmAES256GCM:
		return &xkms.KeyAttributes{SymmetricAlgorithm: xkms.SymmetricAES256GCM}, nil
	case kmsclient.AlgorithmChaCha20Poly1305:
		return &xkms.KeyAttributes{SymmetricAlgorithm: xkms.SymmetricChaCha20Poly1305}, nil
	case kmsclient.AlgorithmRSA2048:
		return &xkms.KeyAttributes{KeyAlgorithm: x509.RSA, RSAAttributes: &xkms.RSAAttributes{KeySize: 2048}}, nil
	case kmsclient.AlgorithmRSA4096:
		return &xkms.KeyAttributes{KeyAlgorithm: x509.RSA, RSAAttributes: &xkms.RSAAttributes{KeySize: 4096}}, nil
	case kmsclient.AlgorithmECDSAP256:
		return &xkms.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &xkms.ECCAttributes{Curve: elliptic.P256()}}, nil
	case kmsclient.AlgorithmECDSAP384:
		return &xkms.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &xkms.ECCAttributes{Curve: elliptic.P384()}}, nil
	case kmsclient.AlgorithmED25519:
		return &xkms.KeyAttributes{KeyAlgorithm: x509.Ed25519}, nil
	}
	return nil, fmt.Errorf("kms: import key: unsupported algorithm %d", alg)
}

// The SDK's enum converters are unexported, so the tables are copied here.

var sdkToServiceAlgorithm = map[kmsclient.KeyAlgorithm]service.KeyAlgorithm{
	kmsclient.AlgorithmAES256GCM:        service.KeyAlgAES256GCM,
	kmsclient.AlgorithmChaCha20Poly1305: service.KeyAlgChaCha20Poly1305,
	kmsclient.AlgorithmRSA2048:          service.KeyAlgRSA2048,
	kmsclient.AlgorithmRSA4096:          service.KeyAlgRSA4096,
	kmsclient.AlgorithmECDSAP256:        service.KeyAlgECDSAP256,
	kmsclient.AlgorithmECDSAP384:        service.KeyAlgECDSAP384,
	kmsclient.AlgorithmED25519:          service.KeyAlgEd25519,
}

var sdkToServiceStatus = map[kmsclient.KeyStatus]service.KeyStatus{
	kmsclient.KeyStatusEnabled:         service.KeyStatusEnabled,
	kmsclient.KeyStatusDisabled:        service.KeyStatusDisabled,
	kmsclient.KeyStatusPendingDeletion: service.KeyStatusPendingDeletion,
	kmsclient.KeyStatusDeleted:         service.KeyStatusDeleted,
	kmsclient.KeyStatusRotating:        service.KeyStatusRotating,
	kmsclient.KeyStatusCompromised:     service.KeyStatusCompromised,
}

func sdkAlgorithm(a service.KeyAlgorithm) (kmsclient.KeyAlgorithm, bool) {
	for k, v := range sdkToServiceAlgorithm {
		if v == a {
			return k, true
		}
	}
	return 0, false
}

func serviceKeyStatus(s kmsclient.KeyStatus) (service.KeyStatus, bool) {
	v, ok := sdkToServiceStatus[s]
	return v, ok
}

func sdkKeyStatus(s service.KeyStatus) (kmsclient.KeyStatus, bool) {
	for k, v := range sdkToServiceStatus {
		if v == s {
			return k, true
		}
	}
	return 0, false
}

func serviceKeyUsage(u kmsclient.KeyUsage) service.KeyUsage {
	switch u {
	case kmsclient.KeyUsageEncrypt:
		return service.KeyUsageEncrypt
	case kmsclient.KeyUsageDecrypt:
		return service.KeyUsageDecrypt
	case kmsclient.KeyUsageSign:
		return service.KeyUsageSign
	case kmsclient.KeyUsageVerify:
		return service.KeyUsageVerify
	case kmsclient.KeyUsageWrap, kmsclient.KeyUsageUnwrap:
		return service.KeyUsageWrapKey
	}
	return service.KeyUsage(u.String())
}
