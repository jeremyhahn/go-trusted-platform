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

package quic

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	tpmgo "github.com/google/go-tpm/tpm2"
	"google.golang.org/grpc/status"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/tpmattrs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/tpmcertify"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/tpmclear"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/tpmek"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/tpmlock"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/tpmnv"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/tpmpcr"
	"github.com/jeremyhahn/go-trusted-platform/pkg/api/tpmsrk"
	"github.com/jeremyhahn/go-trusted-platform/pkg/attestation/channelbind"
	attestvm "github.com/jeremyhahn/go-trusted-platform/pkg/attestation/vm"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// TPM2 sentinel errors
var (
	// ErrTPM2ServiceNotAvailable is returned when the TPM2 service is not configured or unavailable.
	ErrTPM2ServiceNotAvailable = errors.New("TPM2 service not available")

	// ErrTPM2MissingSubOpcode is returned when a TPM2 category request has no sub-opcode.
	ErrTPM2MissingSubOpcode = errors.New("TPM2 sub-opcode is required")

	// ErrTPM2MissingData is returned when data is required but not provided.
	ErrTPM2MissingData = errors.New("data is required")

	// ErrTPM2MissingCN is returned when a common name is required but not provided.
	ErrTPM2MissingCN = errors.New("common name (cn) is required")

	// ErrTPM2MissingCertificate is returned when a certificate is required but not provided.
	ErrTPM2MissingCertificate = errors.New("certificate is required")

	// ErrTPM2MissingCredentialBlob is returned when ActivateCredential has no credential blob.
	ErrTPM2MissingCredentialBlob = errors.New("credential_blob is required")

	// ErrTPM2MissingEncryptedSecret is returned when ActivateCredential has no encrypted secret.
	ErrTPM2MissingEncryptedSecret = errors.New("encrypted_secret is required")

	// ErrTPM2InvalidNumBytes is returned when the requested random byte count is invalid.
	ErrTPM2InvalidNumBytes = errors.New("invalid number of bytes (maximum 1024)")

	// ErrTPM2MakeCredentialUnpaired is returned when MakeCredential has only one of ek_cert and iak_pub.
	ErrTPM2MakeCredentialUnpaired = errors.New("ek_cert and iak_pub must be sent together")

	// ErrTPM2MissingAKName is returned when a local-EK MakeCredential has no AK name.
	ErrTPM2MissingAKName = errors.New("ak_name is required")
)

// TPM2HandlerFunc is the function signature for TPM2 sub-opcode handlers.
type TPM2HandlerFunc func(ctx context.Context, payload []byte) *quicwire.Response

// TPM2Handler handles physical TPM2 operations over QUIC using a category
// opcode with sub-opcode dispatch. The first byte of the payload is the
// sub-opcode that selects the TPM2 operation; remaining bytes are the
// operation-specific request payload.
type TPM2Handler struct {
	tpm      xkmssdk.TrustedPlatformModule
	logger   *logging.Logger
	handlers map[byte]TPM2HandlerFunc
}

// NewTPM2Handler creates a new TPM2 handler with map-based dispatch.
func NewTPM2Handler(logger *logging.Logger) *TPM2Handler {
	h := &TPM2Handler{
		logger: logger,
	}
	h.handlers = map[byte]TPM2HandlerFunc{
		quicwire.SubOpTPM2Info:         h.handleInfo,
		quicwire.SubOpTPM2Provision:    h.handleProvision,
		quicwire.SubOpTPM2Clear:        h.handleClear,
		quicwire.SubOpTPM2GetEK:        h.handleGetEK,
		quicwire.SubOpTPM2CreateEK:     h.handleCreateEK,
		quicwire.SubOpTPM2DeleteEK:     h.handleDeleteEK,
		quicwire.SubOpTPM2GetEKCert:    h.handleGetEKCertificate,
		quicwire.SubOpTPM2ImportEKCert: h.handleImportEKCertificate,
		quicwire.SubOpTPM2GetSRK:       h.handleGetSRK,
		quicwire.SubOpTPM2CreateSRK:    h.handleCreateSRK,
		quicwire.SubOpTPM2DeleteSRK:    h.handleDeleteSRK,
		quicwire.SubOpTPM2GetIAK:       h.handleGetIAK,
		quicwire.SubOpTPM2CreateIAK:    h.handleCreateIAK,
		// SubOpTPM2DeleteIAK has no handler here: the daemon dispatcher
		// refuses it like OpIAKDelete, because the IAK is not evicted.
		quicwire.SubOpTPM2Quote:         h.handleQuote,
		quicwire.SubOpTPM2VerifyQuote:   h.handleVerifyQuote,
		quicwire.SubOpTPM2ReadPCRs:      h.handleReadPCRs,
		quicwire.SubOpTPM2ExtendPCR:     h.handleExtendPCR,
		quicwire.SubOpTPM2EventLog:      h.handleEventLog,
		quicwire.SubOpTPM2Random:        h.handleRandom,
		quicwire.SubOpTPM2Seal:          h.handleSeal,
		quicwire.SubOpTPM2Unseal:        h.handleUnseal,
		quicwire.SubOpTPM2Capabilities:  h.handleCapabilities,
		quicwire.SubOpTPM2NVRead:        h.handleNVRead,
		quicwire.SubOpTPM2NVWrite:       h.handleNVWrite,
		quicwire.SubOpTPM2NVDelete:      h.handleNVDelete,
		quicwire.SubOpTPM2NVList:        h.handleNVList,
		quicwire.SubOpTPM2IDevIDCSR:     h.handleCreateIDevIDCSR,
		quicwire.SubOpTPM2LDevIDCSR:     h.handleCreateLDevIDCSR,
		quicwire.SubOpTPM2PlatformAttrs: h.handlePlatformAttributes,
		quicwire.SubOpTPM2GetIDevID:     h.handleGetIDevID,
		quicwire.SubOpTPM2MakeCred:      h.handleMakeCredential,
		quicwire.SubOpTPM2ActivateCred:  h.handleActivateCredential,
		quicwire.SubOpTPM2Certify:       h.handleCertify,
	}
	return h
}

// SetTPM2Service sets the TPM2 service for this handler.
func (h *TPM2Handler) SetTPM2Service(tpm xkmssdk.TrustedPlatformModule) {
	h.tpm = tpm
}

// HandleMessage dispatches a TPM2 category request to the appropriate
// sub-opcode handler. The first byte of the payload is consumed as the
// sub-opcode; remaining bytes are forwarded to the handler.
func (h *TPM2Handler) HandleMessage(ctx context.Context, req *quicwire.Request) *quicwire.Response {
	if req == nil {
		return &quicwire.Response{
			Status:  quicwire.StatusInvalidRequest,
			Payload: []byte(quicwire.ErrNilRequest.Error()),
		}
	}

	if h.tpm == nil {
		return h.errorResponse(quicwire.StatusUnavailable, ErrTPM2ServiceNotAvailable)
	}

	if len(req.Payload) == 0 {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2MissingSubOpcode)
	}

	subOpcode := req.Payload[0]
	payload := req.Payload[1:]

	handler, ok := h.handlers[subOpcode]
	if !ok {
		return h.errorResponse(quicwire.StatusNotImplemented,
			ErrTPM2UnknownSubOpcode{SubOpcode: subOpcode})
	}

	// One command at a time on the device: the lock is shared with the
	// gRPC services and MCP tools that hold the same TPM.
	release, err := tpmlock.For(h.tpm).Acquire(ctx)
	if err != nil {
		return h.errorResponse(tpmLockStatus[errors.Is(err, context.DeadlineExceeded)], err)
	}
	defer release()

	return handler(ctx, payload)
}

// tpmLockStatus maps a failed TPM lock wait to its wire status: a deadline
// is a timeout, a canceled request is unavailable.
var tpmLockStatus = map[bool]byte{
	true:  quicwire.StatusTimeout,
	false: quicwire.StatusUnavailable,
}

// =============================================================================
// Request/Response Types
// =============================================================================

// TPM2InfoResponse represents TPM information in API responses.
type TPM2InfoResponse struct {
	Info         string            `codec:"info"`
	Version      string            `codec:"version"`
	Manufacturer string            `codec:"manufacturer"`
	Model        string            `codec:"model"`
	FWVersion    string            `codec:"fw_version"`
	IsSimulator  bool              `codec:"is_simulator"`
	FIPSMode     bool              `codec:"fips_mode"`
	MaxNVRAMSize uint32            `codec:"max_nvram_size"`
	PCRBanks     []string          `codec:"pcr_banks"`
	Properties   map[string]string `codec:"properties"`
	Timestamp    int64             `codec:"timestamp"`
}

// TPM2ProvisionRequest represents a TPM provision request.
type TPM2ProvisionRequest struct {
	OwnerPassword string `codec:"owner_password" secret:"true"`
}

// TPM2StatusResponse represents a generic status response.
type TPM2StatusResponse = quicwire.TPM2StatusResponse

// TPM2ClearRequest represents a TPM clear request.
type TPM2ClearRequest struct {
	OwnerPassword string `codec:"owner_password" secret:"true"`
}

// TPM2KeyResponse represents a TPM key response. It lives in quicwire so
// the SDK QUIC transport decodes the same type the server encodes (#2069).
type TPM2KeyResponse = quicwire.TPM2KeyResponse

// TPM2CertificateResponse represents a TPM certificate response.
type TPM2CertificateResponse struct {
	Certificate []byte `codec:"certificate"`
	Timestamp   int64  `codec:"timestamp"`
}

// TPM2GetSRKRequest names which storage root key a GetSRK call wants.
// Handle 0 means the SSRK, which is what an empty payload has always
// meant on this opcode.
type TPM2GetSRKRequest struct {
	Handle uint32 `codec:"handle"`
}

// TPM2DeleteEKRequest names the EK handle to evict. Only the configured EK
// handle is accepted; an absent payload is handle 0 and is refused, never
// read as "the configured EK". The MessagePack wire key is `handle`.
type TPM2DeleteEKRequest struct {
	Handle uint32 `codec:"handle" msgpack:"handle"`
}

// TPM2DeleteSRKRequest names the SRK handle to evict. Only the configured
// Shared SRK handle is accepted; an absent payload is handle 0 and is
// refused, never read as "the SSRK". The MessagePack wire key is `handle`.
type TPM2DeleteSRKRequest struct {
	Handle uint32 `codec:"handle" msgpack:"handle"`
}

// TPM2MakeCredentialRequest represents a TPM2_MakeCredential request. When
// EKCert and IAKPub are both present the verifier path is used; otherwise
// the local EK is used together with AKName.
type TPM2MakeCredentialRequest = quicwire.TPM2MakeCredentialRequest

// TPM2MakeCredentialResponse represents a TPM2_MakeCredential response.
type TPM2MakeCredentialResponse = quicwire.TPM2MakeCredentialResponse

// TPM2ActivateCredentialRequest represents a TPM2_ActivateCredential request.
type TPM2ActivateCredentialRequest = quicwire.TPM2ActivateCredentialRequest

// TPM2ActivateCredentialResponse represents a TPM2_ActivateCredential response.
type TPM2ActivateCredentialResponse = quicwire.TPM2ActivateCredentialResponse

// TPM2ImportEKCertRequest represents an EK certificate import request.
type TPM2ImportEKCertRequest struct {
	Certificate []byte `codec:"certificate"`
}

// TPM2ReadPCRsRequest represents a PCR read request.
type TPM2ReadPCRsRequest struct {
	Indices []uint32 `codec:"indices"`
}

// TPM2PCRValue represents a single PCR value.
type TPM2PCRValue struct {
	Index     uint32 `codec:"index"`
	Bank      string `codec:"bank"`
	Value     []byte `codec:"value"`
	Timestamp int64  `codec:"timestamp"`
}

// TPM2ReadPCRsResponse represents a PCR read response.
type TPM2ReadPCRsResponse struct {
	PCRValues []*TPM2PCRValue `codec:"pcr_values"`
	Timestamp int64           `codec:"timestamp"`
}

// TPM2ExtendPCRRequest represents a PCR extend request.
type TPM2ExtendPCRRequest = quicwire.TPM2ExtendPCRRequest

// TPM2EventLogResponse represents an event log response.
type TPM2EventLogResponse = quicwire.TPM2EventLogResponse

// TPM2RandomRequest represents a random bytes request.
type TPM2RandomRequest = quicwire.TPM2RandomRequest

// TPM2RandomResponse represents a random bytes response.
type TPM2RandomResponse = quicwire.TPM2RandomResponse

// TPM2SealRequest represents a TPM seal request.
type TPM2SealRequest struct {
	Data     []byte `codec:"data"`
	CN       string `codec:"cn"`
	Password string `codec:"password"`
}

// TPM2SealResponse represents a TPM seal response.
type TPM2SealResponse struct {
	SealedData []byte `codec:"sealed_data"`
	Timestamp  int64  `codec:"timestamp"`
}

// TPM2UnsealRequest represents a TPM unseal request.
type TPM2UnsealRequest struct {
	CN       string `codec:"cn"`
	Password string `codec:"password"`
}

// TPM2UnsealResponse represents a TPM unseal response.
type TPM2UnsealResponse struct {
	Data      []byte `codec:"data"`
	Timestamp int64  `codec:"timestamp"`
}

// TPM2CapabilitiesResponse represents TPM capabilities.
type TPM2CapabilitiesResponse = quicwire.TPM2CapabilitiesResponse

// TPM2NVReadRequest represents an NV read request. Field names mirror
// the gRPC ReadNVRAMRequest proto (index / size / offset / password).
type TPM2NVReadRequest struct {
	Index    uint32 `codec:"index"`
	Size     uint16 `codec:"size"`
	Offset   uint16 `codec:"offset"`
	Password string `codec:"password" secret:"true"`
}

// TPM2NVReadResponse represents an NV read response.
type TPM2NVReadResponse struct {
	Index     uint32 `codec:"index"`
	Data      []byte `codec:"data"`
	Timestamp int64  `codec:"timestamp"`
}

// TPM2NVWriteRequest represents an NV write request. Field names mirror
// the gRPC WriteNVRAMRequest proto (index / data / offset / password).
type TPM2NVWriteRequest struct {
	Index    uint32 `codec:"index"`
	Data     []byte `codec:"data"`
	Offset   uint16 `codec:"offset"`
	Password string `codec:"password" secret:"true"`
}

// TPM2NVDeleteRequest represents an NV delete request. parent_password
// authorizes the owner hierarchy, mirroring UndefineNVRAMRequest.
type TPM2NVDeleteRequest struct {
	Index          uint32 `codec:"index"`
	ParentPassword string `codec:"parent_password" secret:"true"`
}

// TPM2NVIndex describes a single defined NV index, mirroring the gRPC
// NVIndex proto shape.
type TPM2NVIndex struct {
	Handle    uint32 `codec:"handle"`
	Type      string `codec:"type"`
	Size      uint32 `codec:"size"`
	AuthRead  bool   `codec:"auth_read"`
	AuthWrite bool   `codec:"auth_write"`
}

// TPM2NVListResponse lists the NV indices defined on the device.
type TPM2NVListResponse struct {
	Indexes   []*TPM2NVIndex `codec:"indexes"`
	Timestamp int64          `codec:"timestamp"`
}

// TPM2PlatformAttributesResponse represents platform attributes.
type TPM2PlatformAttributesResponse = quicwire.TPM2PlatformAttributesResponse

// TPM2KeyRef names a provisioned key by its persistent handle and
// algorithm.
type TPM2KeyRef = quicwire.TPM2KeyRef

// TPM2IDevIDCSRRequest represents an IDevID CSR creation request.
type TPM2IDevIDCSRRequest struct {
	CommonName string `codec:"common_name"`
}

// TPM2CSRResponse represents a CSR response.
type TPM2CSRResponse struct {
	CSR       []byte `codec:"csr"`
	Timestamp int64  `codec:"timestamp"`
}

// TPM2IDevIDResponse represents an IDevID key response.
type TPM2IDevIDResponse struct {
	Handle    uint32 `codec:"handle"`
	PublicKey []byte `codec:"public_key"`
	Algorithm string `codec:"algorithm"`
	Timestamp int64  `codec:"timestamp"`
}

// =============================================================================
// Handler Methods
// =============================================================================

// handleInfo returns TPM capabilities and information.
func (h *TPM2Handler) handleInfo(ctx context.Context, payload []byte) *quicwire.Response {
	info, err := h.tpm.Info()
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	props, propsErr := h.tpm.FixedProperties()

	resp := &TPM2InfoResponse{
		Info:       info,
		Version:    tpmattrs.Version,
		PCRBanks:   tpmattrs.ActivePCRBanks(h.tpm),
		Properties: tpmsrk.InfoProperties(h.tpm),
		Timestamp:  time.Now().Unix(),
	}
	resp.Properties["info"] = info

	if propsErr == nil && props != nil {
		resp.Manufacturer = props.Manufacturer
		resp.Model = props.Model
		resp.FWVersion = fmt.Sprintf("%d.%d", props.FwMajor, props.FwMinor)
		resp.FIPSMode = props.Fips1402
		resp.MaxNVRAMSize = props.NVBufferMax
		resp.Properties["family"] = props.Family
		resp.Properties["revision"] = props.Revision
		resp.Properties["vendor_id"] = props.VendorID
	}

	cfg := h.tpm.Config()
	if cfg != nil {
		resp.IsSimulator = cfg.UseSimulator
	}

	return h.encodeResponse(resp)
}

// handleProvision provisions the TPM with required keys.
func (h *TPM2Handler) handleProvision(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2ProvisionRequest
	if len(payload) > 0 {
		if err := quicwire.DecodePayload(payload, &req); err != nil {
			return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
		}
	}

	var ownerPwd xkmssdk.Password
	if req.OwnerPassword != "" {
		held, err := xkmssdk.NewPasswordFromString(req.OwnerPassword)
		if err != nil {
			return h.errorResponse(quicwire.StatusInternalError, err)
		}
		defer held.Clear()
		ownerPwd = held
	}

	if _, err := h.tpm.ProvisionOwner(ownerPwd); err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2StatusResponse{
		Success:   true,
		Message:   "TPM provisioned successfully",
		Timestamp: time.Now().Unix(),
	})
}

// handleClear clears the TPM (requires owner authorization).
func (h *TPM2Handler) handleClear(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2ClearRequest
	if len(payload) > 0 {
		if err := quicwire.DecodePayload(payload, &req); err != nil {
			return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
		}
	}

	var lockoutAuth []byte
	if req.OwnerPassword != "" {
		lockoutAuth = []byte(req.OwnerPassword)
	}

	if err := tpmclear.Clear(h.tpm, lockoutAuth); err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2StatusResponse{
		Success:   true,
		Message:   "TPM cleared successfully",
		Timestamp: time.Now().Unix(),
	})
}

// handleGetEK retrieves the Endorsement Key public key.
func (h *TPM2Handler) handleGetEK(ctx context.Context, payload []byte) *quicwire.Response {
	ekAttrs, err := h.tpm.EKAttributes()
	if err != nil {
		return h.tpmErrorResponse(err)
	}
	// A TPM2_Clear leaves the SDK's cached EK: check it is still resident.
	if err := tpmattrs.ResidentKey(h.tpm, "EK", ekAttrs); err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2KeyResponse{
		Handle:    uint32(ekAttrs.TPMAttributes.Handle),
		PublicKey: ekAttrs.TPMAttributes.PublicKeyBytes,
		Algorithm: ekAttrs.KeyAlgorithm.String(),
		Timestamp: time.Now().Unix(),
	})
}

// handleMakeCredential wraps TPM2_MakeCredential. With both EKCert and
// IAKPub present the verifier path (MakeCredentialWithExternalEK) is used;
// otherwise the local TPM EK is used with the supplied AKName. Only one of
// EKCert and IAKPub, or a local-EK request without AKName, is refused with
// StatusInvalidArgument before the TPM is called.
func (h *TPM2Handler) handleMakeCredential(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2MakeCredentialRequest
	if len(payload) > 0 {
		if err := quicwire.DecodePayload(payload, &req); err != nil {
			return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
		}
	}

	hasEKCert, hasIAKPub := len(req.EKCert) > 0, len(req.IAKPub) > 0
	if hasEKCert != hasIAKPub {
		return h.errorResponse(quicwire.StatusInvalidArgument, ErrTPM2MakeCredentialUnpaired)
	}
	if !hasEKCert && len(req.AKName) == 0 {
		return h.errorResponse(quicwire.StatusInvalidArgument, ErrTPM2MissingAKName)
	}

	var (
		credentialBlob, encryptedSecret, secret []byte
		err                                     error
	)
	if hasEKCert {
		ekCert, parseErr := x509.ParseCertificate(req.EKCert)
		if parseErr != nil {
			return h.errorResponse(quicwire.StatusInvalidArgument, ErrTPM2DecodingFailed{Cause: parseErr})
		}
		credentialBlob, encryptedSecret, secret, err = h.tpm.MakeCredentialWithExternalEK(ekCert, req.IAKPub, req.Secret)
	} else {
		credentialBlob, encryptedSecret, secret, err = h.tpm.MakeCredential(tpmgo.TPM2BName{Buffer: req.AKName}, req.Secret)
	}
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2MakeCredentialResponse{
		CredentialBlob:  credentialBlob,
		EncryptedSecret: encryptedSecret,
		Secret:          secret,
		Timestamp:       time.Now().Unix(),
	})
}

// handleActivateCredential wraps TPM2_ActivateCredential.
func (h *TPM2Handler) handleActivateCredential(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2ActivateCredentialRequest
	if err := quicwire.DecodePayload(payload, &req); err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
	}

	if len(req.CredentialBlob) == 0 {
		return h.errorResponse(quicwire.StatusInvalidArgument, ErrTPM2MissingCredentialBlob)
	}
	if len(req.EncryptedSecret) == 0 {
		return h.errorResponse(quicwire.StatusInvalidArgument, ErrTPM2MissingEncryptedSecret)
	}

	secret, err := h.tpm.ActivateCredential(req.CredentialBlob, req.EncryptedSecret)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2ActivateCredentialResponse{
		Secret:    secret,
		Timestamp: time.Now().Unix(),
	})
}

// handleCreateEK creates an Endorsement Key.
func (h *TPM2Handler) handleCreateEK(ctx context.Context, payload []byte) *quicwire.Response {
	ekAttrs, err := tpmek.Create(h.tpm)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2KeyResponse{
		Handle:    uint32(ekAttrs.TPMAttributes.Handle),
		PublicKey: ekAttrs.TPMAttributes.PublicKeyBytes,
		Algorithm: ekAttrs.KeyAlgorithm.String(),
		Timestamp: time.Now().Unix(),
	})
}

// handleDeleteEK evicts the persisted Endorsement Key (tpmek.Delete). The
// payload's handle must name the configured EK; any other handle, or none,
// is InvalidArgument and evicts nothing.
func (h *TPM2Handler) handleDeleteEK(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2DeleteEKRequest
	if len(payload) > 0 {
		if err := quicwire.DecodePayload(payload, &req); err != nil {
			return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2OperationFailed{
				Operation: "DeleteEK",
				Cause:     err,
			})
		}
	}

	if _, err := tpmek.Delete(h.tpm, req.Handle); err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2StatusResponse{
		Success:   true,
		Message:   "EK evicted",
		Timestamp: time.Now().Unix(),
	})
}

// handleGetEKCertificate retrieves the EK certificate.
func (h *TPM2Handler) handleGetEKCertificate(ctx context.Context, payload []byte) *quicwire.Response {
	cert, err := h.tpm.EKCertificate()
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2CertificateResponse{
		Certificate: cert.Raw,
		Timestamp:   time.Now().Unix(),
	})
}

// handleImportEKCertificate imports an EK certificate into the TPM.
func (h *TPM2Handler) handleImportEKCertificate(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2ImportEKCertRequest
	if err := quicwire.DecodePayload(payload, &req); err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
	}

	if len(req.Certificate) == 0 {
		return h.errorResponse(quicwire.StatusInvalidArgument, ErrTPM2MissingCertificate)
	}

	if err := h.tpm.ProvisionEKCert(nil, req.Certificate); err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2StatusResponse{
		Success:   true,
		Message:   "EK certificate imported successfully",
		Timestamp: time.Now().Unix(),
	})
}

// handleGetSRK retrieves the Storage Root Key.
func (h *TPM2Handler) handleGetSRK(ctx context.Context, payload []byte) *quicwire.Response {
	// The payload names which storage root key is wanted. It was
	// previously discarded, so a request for the PlatformSRK was
	// answered with the SSRK and a success status (#475). An absent or
	// empty payload still means the SSRK, as it always did.
	var req TPM2GetSRKRequest
	if len(payload) > 0 {
		if err := quicwire.DecodePayload(payload, &req); err != nil {
			return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2OperationFailed{
				Operation: "GetSRK",
				Cause:     err,
			})
		}
	}

	srkAttrs, err := tpmsrk.Resolve(h.tpm, req.Handle)
	if err != nil {
		if tpmsrk.IsUnknownHandle(err) {
			return h.errorResponse(quicwire.StatusNotFound, ErrTPM2OperationFailed{
				Operation: "GetSRK",
				Cause:     err,
			})
		}
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2KeyResponse{
		Handle:    uint32(srkAttrs.TPMAttributes.Handle),
		PublicKey: srkAttrs.TPMAttributes.PublicKeyBytes,
		Algorithm: srkAttrs.KeyAlgorithm.String(),
		Timestamp: time.Now().Unix(),
	})
}

// handleCreateSRK creates a Storage Root Key.
func (h *TPM2Handler) handleCreateSRK(ctx context.Context, payload []byte) *quicwire.Response {
	srkAttrs, err := tpmsrk.Create(h.tpm)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2KeyResponse{
		Handle:    uint32(srkAttrs.TPMAttributes.Handle),
		PublicKey: srkAttrs.TPMAttributes.PublicKeyBytes,
		Algorithm: srkAttrs.KeyAlgorithm.String(),
		Timestamp: time.Now().Unix(),
	})
}

// handleDeleteSRK evicts the persisted Shared SRK (tpmsrk.Delete). The
// payload's handle must name the configured SSRK; any other handle, or none,
// is InvalidArgument and evicts nothing.
func (h *TPM2Handler) handleDeleteSRK(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2DeleteSRKRequest
	if len(payload) > 0 {
		if err := quicwire.DecodePayload(payload, &req); err != nil {
			return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2OperationFailed{
				Operation: "DeleteSRK",
				Cause:     err,
			})
		}
	}

	if _, err := tpmsrk.Delete(h.tpm, req.Handle); err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2StatusResponse{
		Success:   true,
		Message:   "SRK evicted",
		Timestamp: time.Now().Unix(),
	})
}

// handleGetIAK retrieves the Initial Attestation Key.
func (h *TPM2Handler) handleGetIAK(ctx context.Context, payload []byte) *quicwire.Response {
	iakAttrs, err := h.tpm.IAKAttributes()
	if err != nil {
		return h.tpmErrorResponse(err)
	}
	// A TPM2_Clear leaves the SDK's cached IAK: check it is still resident.
	if err := tpmattrs.ResidentKey(h.tpm, "IAK", iakAttrs); err != nil {
		return h.tpmErrorResponse(err)
	}

	pubKey, iakErr := h.tpm.IAK()
	if iakErr != nil {
		return h.tpmErrorResponse(iakErr)
	}
	if pubKey == nil {
		return h.errorResponse(quicwire.StatusNotFound, ErrTPM2OperationFailed{
			Operation: "GetIAK",
			Cause:     errors.New("IAK not found"),
		})
	}

	return h.encodeResponse(&TPM2KeyResponse{
		Handle:    uint32(iakAttrs.TPMAttributes.Handle),
		PublicKey: iakAttrs.TPMAttributes.PublicKeyBytes,
		Algorithm: iakAttrs.KeyAlgorithm.String(),
		Timestamp: time.Now().Unix(),
		Name:      iakAttrs.TPMAttributes.Name.Buffer,
	})
}

// handleCreateIAK creates an Initial Attestation Key.
func (h *TPM2Handler) handleCreateIAK(ctx context.Context, payload []byte) *quicwire.Response {
	ekAttrs, err := h.tpm.EKAttributes()
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	iakAttrs, err := h.tpm.CreateIAK(ekAttrs, nil)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2StatusResponse{
		Success:   true,
		Message:   fmt.Sprintf("IAK created at handle 0x%08X", iakAttrs.TPMAttributes.Handle),
		Timestamp: time.Now().Unix(),
	})
}

// handleQuote creates a TPM quote over selected PCRs.
func (h *TPM2Handler) handleQuote(ctx context.Context, payload []byte) *quicwire.Response {
	var req quicwire.TPM2QuoteRequest
	if err := quicwire.DecodePayload(payload, &req); err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
	}

	pcrs := make([]uint, len(req.PCRIndices))
	for i, pcr := range req.PCRIndices {
		pcrs[i] = uint(pcr)
	}

	// Quote the nonce bound to this connection, never the nonce as sent
	// (#482): a relay forwarding a caller's nonce over a second connection
	// gets a quote the caller refuses.
	bound, err := channelbind.Bind(ConnectionTLS(ctx), channelbind.TransportQUIC, req.Nonce)
	if err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, err)
	}

	sigAlg, err := attestvm.QuoteSignatureAlgorithm(h.tpm)
	if err != nil {
		return h.tpmErrorResponse(err)
	}
	quote, err := h.tpm.Quote(pcrs, bound.QualifyingData)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&quicwire.TPM2QuoteResponse{
		Quote:              quote.Quoted,
		Signature:          quote.Signature,
		EventLog:           quote.EventLog,
		ChannelBinding:     bound.Binding,
		Timestamp:          time.Now().Unix(),
		SignatureAlgorithm: sigAlg,
	})
}

// handleCertify has the IAK certify that the key at a persistent handle is
// resident in this TPM, over the shared tpmcertify path.
func (h *TPM2Handler) handleCertify(_ context.Context, payload []byte) *quicwire.Response {
	var req quicwire.TPM2CertifyRequest
	if err := quicwire.DecodePayload(payload, &req); err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
	}

	res, err := tpmcertify.Certify(h.tpm, req.KeyHandle, req.KeyPassword, req.Nonce)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&quicwire.TPM2CertifyResponse{
		CertifyInfo:            res.CertifyInfo,
		Signature:              res.Signature,
		SignatureAlgorithm:     res.SignatureAlgorithm,
		CertifyInfoSignature:   res.CertifyInfoSignature,
		AttestingKeyPublic:     res.AttestingKeyPublic,
		AttestedKeyPublic:      res.AttestedKeyPublic,
		AttestingKeyPublicArea: res.AttestingKeyPublicArea,
		AttestedKeyPublicArea:  res.AttestedKeyPublicArea,
		Nonce:                  res.Nonce,
	})
}

// handleVerifyQuote verifies a TPM 2.0 quote for parity with the gRPC
// TPMService.VerifyQuote RPC. The attestation-key public half is taken
// from the request (PKIX/PEM DER in ak_public) when supplied, otherwise
// it falls back to this platform's provisioned IAK. Verification reuses
// the canonical pkg/attestation/vm helpers: the anti-replay nonce
// (TPMS_ATTEST extraData) must match, and the signature over the quote
// must validate against the AK public key under the scheme
// signature_algorithm declares (no scheme fails).
func (h *TPM2Handler) handleVerifyQuote(ctx context.Context, payload []byte) *quicwire.Response {
	var req quicwire.TPM2VerifyQuoteRequest
	if err := quicwire.DecodePayload(payload, &req); err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
	}
	if len(req.Quote) == 0 {
		return h.errorResponse(quicwire.StatusInvalidArgument, errors.New("quote is required"))
	}
	if len(req.Signature) == 0 {
		return h.errorResponse(quicwire.StatusInvalidArgument, errors.New("signature is required"))
	}

	akPublic, err := h.resolveVerifyAKPublic(req.AKPublic)
	if err != nil {
		return h.encodeResponse(&quicwire.TPM2VerifyQuoteResponse{
			Verified:  false,
			Message:   "ak_public_resolution_failed: " + err.Error(),
			Timestamp: time.Now().Unix(),
		})
	}

	// A quote the node produced over a bound connection carries
	// SHA-256(nonce || binding), not the nonce itself.
	expectedNonce, err := channelbind.ExpectedQualifyingData(req.Nonce, req.ChannelBinding)
	if err != nil {
		return h.errorResponse(quicwire.StatusInvalidArgument, err)
	}
	if len(expectedNonce) > 0 {
		if err := attestvm.VerifyQuoteNonce(req.Quote, expectedNonce); err != nil {
			return h.encodeResponse(&quicwire.TPM2VerifyQuoteResponse{
				Verified:  false,
				Message:   "nonce_verification_failed: " + err.Error(),
				Timestamp: time.Now().Unix(),
			})
		}
	}

	if err := attestvm.VerifyQuoteSignatureWithAlgorithm(akPublic, req.Quote, req.Signature, req.SignatureAlgorithm); err != nil {
		return h.encodeResponse(&quicwire.TPM2VerifyQuoteResponse{
			Verified:  false,
			Message:   "signature_verification_failed: " + err.Error(),
			Timestamp: time.Now().Unix(),
		})
	}

	return h.encodeResponse(&quicwire.TPM2VerifyQuoteResponse{
		Verified:  true,
		Message:   "quote verified: nonce matches, signature valid",
		Timestamp: time.Now().Unix(),
	})
}

// resolveVerifyAKPublic returns the PKIX-DER attestation-key public key
// used to verify a quote. A caller-supplied key (already PKIX/PEM DER)
// wins; otherwise the platform's provisioned IAK is marshaled to PKIX.
func (h *TPM2Handler) resolveVerifyAKPublic(akPublic []byte) ([]byte, error) {
	if len(akPublic) > 0 {
		return akPublic, nil
	}
	pub, err := h.tpm.IAK()
	if err != nil {
		return nil, err
	}
	if pub == nil {
		return nil, errors.New("IAK not found")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return der, nil
}

// handleReadPCRs reads PCR values from the TPM.
func (h *TPM2Handler) handleReadPCRs(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2ReadPCRsRequest
	if len(payload) > 0 {
		if err := quicwire.DecodePayload(payload, &req); err != nil {
			return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
		}
	}

	pcrs := make([]uint, len(req.Indices))
	for i, idx := range req.Indices {
		pcrs[i] = uint(idx)
	}

	// Default to all standard PCRs (0-23) when none specified
	if len(pcrs) == 0 {
		pcrs = make([]uint, 24)
		for i := range pcrs {
			pcrs[i] = uint(i)
		}
	}

	pcrBanks, err := h.tpm.ReadPCRs(pcrs)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	pcrValues := make([]*TPM2PCRValue, 0, len(pcrs))
	for _, bank := range pcrBanks {
		for _, pcr := range bank.PCRs {
			pcrValues = append(pcrValues, &TPM2PCRValue{
				Index: uint32(pcr.ID),
				Bank:  bank.Algorithm,
				Value: pcr.Value,
			})
		}
	}

	return h.encodeResponse(&TPM2ReadPCRsResponse{
		PCRValues: pcrValues,
		Timestamp: time.Now().Unix(),
	})
}

// handleExtendPCR extends a PCR with the given data.
func (h *TPM2Handler) handleExtendPCR(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2ExtendPCRRequest
	if err := quicwire.DecodePayload(payload, &req); err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
	}

	if err := tpmpcr.Extend(h.tpm, req.PCRIndex, req.HashAlg, req.Data); err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2StatusResponse{
		Success:   true,
		Message:   tpmpcr.ExtendedMessage(req.PCRIndex),
		Timestamp: time.Now().Unix(),
	})
}

// handleEventLog retrieves the TPM event log.
func (h *TPM2Handler) handleEventLog(ctx context.Context, payload []byte) *quicwire.Response {
	rawLog, err := h.tpm.EventLog()
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	events, parseErr := h.tpm.ParsedEventLog()
	var eventCount uint64
	var entries []quicwire.TPM2EventLogEntry
	if parseErr == nil {
		eventCount = uint64(len(events))
		entries = make([]quicwire.TPM2EventLogEntry, 0, len(events))
		for _, ev := range events {
			digests := make([]quicwire.TPM2EventDigest, 0, len(ev.Digests))
			for _, d := range ev.Digests {
				digests = append(digests, quicwire.TPM2EventDigest{
					AlgorithmID: d.AlgorithmId,
					Digest:      d.Digest,
				})
			}
			entries = append(entries, quicwire.TPM2EventLogEntry{
				EventNum:    uint32(ev.EventNum),
				PCRIndex:    uint32(ev.PCRIndex),
				EventType:   ev.EventType,
				DigestCount: uint32(ev.DigestCount),
				Digests:     digests,
				EventSize:   uint32(ev.EventSize),
				EventString: ev.EventString,
			})
		}
	}

	return h.encodeResponse(&TPM2EventLogResponse{
		EventLog:   rawLog,
		Format:     "tcg2",
		EventCount: eventCount,
		Timestamp:  time.Now().Unix(),
		Entries:    entries,
	})
}

// handleRandom returns random bytes from the TPM.
func (h *TPM2Handler) handleRandom(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2RandomRequest
	if len(payload) > 0 {
		if err := quicwire.DecodePayload(payload, &req); err != nil {
			return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
		}
	}

	numBytes := req.NumBytes
	if numBytes == 0 {
		numBytes = 32
	}
	if numBytes > 1024 {
		return h.errorResponse(quicwire.StatusInvalidArgument, ErrTPM2InvalidNumBytes)
	}

	random, err := h.tpm.RandomBytes(int(numBytes))
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2RandomResponse{
		RandomBytes: random,
		Timestamp:   time.Now().Unix(),
	})
}

// handleSeal seals data to the TPM.
func (h *TPM2Handler) handleSeal(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2SealRequest
	if err := quicwire.DecodePayload(payload, &req); err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
	}

	if len(req.Data) == 0 {
		return h.errorResponse(quicwire.StatusInvalidArgument, ErrTPM2MissingData)
	}

	held, err := holdTPMPassword(req.Password)
	if err != nil {
		return h.tpmErrorResponse(err)
	}
	if held != nil {
		defer held.Clear()
	}

	opts, err := tpmSealOptions(h.tpm, req.CN, held)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	sealed, err := h.tpm.Seal(ctx, req.Data, opts)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2SealResponse{
		SealedData: sealed.Ciphertext,
		Timestamp:  time.Now().Unix(),
	})
}

// handleUnseal unseals data from the TPM by common name.
func (h *TPM2Handler) handleUnseal(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2UnsealRequest
	if err := quicwire.DecodePayload(payload, &req); err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
	}

	if req.CN == "" {
		return h.errorResponse(quicwire.StatusInvalidArgument, ErrTPM2MissingCN)
	}

	sealed := &xkmssdk.SealedData{
		Backend: xkmssdk.BackendTypeTPM2,
		KeyID:   req.CN,
	}

	held, err := holdTPMPassword(req.Password)
	if err != nil {
		return h.tpmErrorResponse(err)
	}
	if held != nil {
		defer held.Clear()
	}

	opts, err := tpmUnsealOptions(h.tpm, req.CN, held)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	data, err := h.tpm.Unseal(ctx, sealed, opts)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2UnsealResponse{
		Data:      data,
		Timestamp: time.Now().Unix(),
	})
}

// tpmSealOptions builds the seal options as the gRPC path's
// buildSealOptions does: the key named cn (default
// "platform-sealing-key") under the SSRK, the password held when given.
// No PCR policy: the QUIC seal request carries none.
func tpmSealOptions(tpm xkmssdk.TrustedPlatformModule, cn string, held xkmssdk.Password) (*xkmssdk.SealOptions, error) {
	if cn == "" {
		cn = "platform-sealing-key"
	}
	keyAttrs, err := tpmSealingKeyAttributes(tpm, cn, held)
	if err != nil {
		return nil, err
	}
	return &xkmssdk.SealOptions{KeyAttributes: keyAttrs}, nil
}

// tpmUnsealOptions builds the unseal options as the gRPC path's
// buildUnsealOptions does.
func tpmUnsealOptions(tpm xkmssdk.TrustedPlatformModule, cn string, held xkmssdk.Password) (*xkmssdk.UnsealOptions, error) {
	keyAttrs, err := tpmSealingKeyAttributes(tpm, cn, held)
	if err != nil {
		return nil, err
	}
	opts := &xkmssdk.UnsealOptions{KeyAttributes: keyAttrs}
	if held != nil {
		opts.Password = held
	}
	return opts, nil
}

// tpmSealingKeyAttributes names the sealing key cn and holds its password
// when one is given. It parents the key on the SSRK, as buildSealOptions and
// buildUnsealOptions in pkg/api/daemon/tpm_grpc_service.go do for operator
// seals, so an object sealed over QUIC unseals over gRPC or REST and the
// reverse, and objects already stored under the SSRK still load.
func tpmSealingKeyAttributes(tpm xkmssdk.TrustedPlatformModule, cn string, held xkmssdk.Password) (*xkmssdk.KeyAttributes, error) {
	parent, err := tpm.SSRKAttributes()
	if err != nil {
		return nil, fmt.Errorf("read SSRK attributes: %w", err)
	}
	keyAttrs := &xkmssdk.KeyAttributes{
		CN:     cn,
		Parent: parent,
	}
	if held != nil {
		keyAttrs.Password = held
	}
	return keyAttrs, nil
}

// holdTPMPassword moves a request password into locked memory. It returns
// nil for an empty password; the caller MUST Clear a non-nil result.
func holdTPMPassword(password string) (xkmssdk.Password, error) {
	if password == "" {
		return nil, nil
	}
	held, err := xkmssdk.NewPassword([]byte(password))
	if err != nil {
		return nil, fmt.Errorf("hold the TPM password: %w", err)
	}
	return held, nil
}

// handleCapabilities returns TPM supported algorithms, commands, and ECC curves.
func (h *TPM2Handler) handleCapabilities(ctx context.Context, payload []byte) *quicwire.Response {
	caps, err := tpmattrs.ReadCapabilities(h.tpm)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	return h.encodeResponse(&TPM2CapabilitiesResponse{
		Algorithms: caps.Algorithms,
		Commands:   caps.Commands,
		ECCCurves:  caps.ECCCurves,
		Timestamp:  time.Now().Unix(),
	})
}

// handleNVRead reads data from a TPM NVRAM index. It delegates to the
// shared tpmnv package so the QUIC path issues exactly the same
// TPM2_NVRead command sequence (and auth-hierarchy dispatch) as the
// gRPC TPMService.ReadNVRAM RPC. Device-agnostic: works identically for
// a hardware TPM and swtpm through the module transport.
func (h *TPM2Handler) handleNVRead(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2NVReadRequest
	if err := quicwire.DecodePayload(payload, &req); err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
	}
	data, err := tpmnv.Read(h.tpm.Transport(), req.Index, req.Size, req.Offset, tpmnv.Password(req.Password))
	if err != nil {
		return h.tpmErrorResponse(ErrTPM2OperationFailed{Operation: "NVRead", Cause: err})
	}

	return h.encodeResponse(&TPM2NVReadResponse{
		Index:     req.Index,
		Data:      data,
		Timestamp: time.Now().Unix(),
	})
}

// handleNVWrite writes data to a TPM NVRAM index, delegating to the
// shared tpmnv package (same TPM2_NVWrite sequence as gRPC WriteNVRAM).
func (h *TPM2Handler) handleNVWrite(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2NVWriteRequest
	if err := quicwire.DecodePayload(payload, &req); err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
	}
	if err := tpmnv.Write(h.tpm.Transport(), req.Index, req.Data, req.Offset, tpmnv.Password(req.Password)); err != nil {
		return h.tpmErrorResponse(ErrTPM2OperationFailed{Operation: "NVWrite", Cause: err})
	}

	return h.encodeResponse(&TPM2StatusResponse{
		Success:   true,
		Message:   fmt.Sprintf("wrote %d bytes to NV index 0x%08X", len(req.Data), req.Index),
		Timestamp: time.Now().Unix(),
	})
}

// handleNVDelete removes a TPM NVRAM index (TPM2_NVUndefineSpace),
// delegating to the shared tpmnv package.
func (h *TPM2Handler) handleNVDelete(ctx context.Context, payload []byte) *quicwire.Response {
	var req TPM2NVDeleteRequest
	if err := quicwire.DecodePayload(payload, &req); err != nil {
		return h.errorResponse(quicwire.StatusInvalidRequest, ErrTPM2DecodingFailed{Cause: err})
	}
	if err := tpmnv.Undefine(h.tpm.Transport(), req.Index, tpmnv.Password(req.ParentPassword)); err != nil {
		return h.tpmErrorResponse(ErrTPM2OperationFailed{Operation: "NVDelete", Cause: err})
	}

	return h.encodeResponse(&TPM2StatusResponse{
		Success:   true,
		Message:   fmt.Sprintf("NV index 0x%08X undefined", req.Index),
		Timestamp: time.Now().Unix(),
	})
}

// handleNVList lists the NV indices defined on the device. It reuses the
// module's FixedProperties() view (which walks TPM_CAP_HANDLES at
// 0x01000000), giving the same NVIndex inventory the gRPC Info RPC
// surfaces — no separate raw command construction required.
func (h *TPM2Handler) handleNVList(ctx context.Context, payload []byte) *quicwire.Response {
	props, err := h.tpm.FixedProperties()
	if err != nil {
		return h.tpmErrorResponse(ErrTPM2OperationFailed{Operation: "NVList", Cause: err})
	}

	indexes := make([]*TPM2NVIndex, 0, len(props.NVIndexes))
	for _, ix := range props.NVIndexes {
		indexes = append(indexes, &TPM2NVIndex{
			Handle:    uint32(ix.Handle),
			Type:      ix.Type,
			Size:      uint32(ix.Size),
			AuthRead:  ix.AuthRead,
			AuthWrite: ix.AuthWrite,
		})
	}

	return h.encodeResponse(&TPM2NVListResponse{
		Indexes:   indexes,
		Timestamp: time.Now().Unix(),
	})
}

// handleCreateIDevIDCSR creates an IDevID Certificate Signing Request.
func (h *TPM2Handler) handleCreateIDevIDCSR(ctx context.Context, payload []byte) *quicwire.Response {
	ekCert, err := h.tpm.EKCertificate()
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	iakAttrs, err := h.tpm.IAKAttributes()
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	idevidAttrs, err := h.tpm.IDevIDAttributes()
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	csr, err := h.tpm.CreateTCG_CSR_IDEVID(ekCert, iakAttrs, idevidAttrs)
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	// Encode the CSR structure to bytes
	csrBytes, err := quicwire.EncodePayload(csr)
	if err != nil {
		return h.errorResponse(quicwire.StatusInternalError, ErrTPM2EncodingFailed{Cause: err})
	}

	return h.encodeResponse(&TPM2CSRResponse{
		CSR:       csrBytes,
		Timestamp: time.Now().Unix(),
	})
}

// handleCreateLDevIDCSR creates an LDevID Certificate Signing Request.
func (h *TPM2Handler) handleCreateLDevIDCSR(ctx context.Context, payload []byte) *quicwire.Response {
	// LDevID uses the same CSR flow as IDevID but for local device identity
	return h.handleCreateIDevIDCSR(ctx, payload)
}

// handlePlatformAttributes returns platform-level TPM attributes.
func (h *TPM2Handler) handlePlatformAttributes(ctx context.Context, payload []byte) *quicwire.Response {
	platform, err := tpmattrs.ReadPlatform(h.tpm)
	if err != nil {
		return h.tpmErrorResponse(err)
	}
	return h.encodeResponse(&TPM2PlatformAttributesResponse{
		Device:       platform.Device,
		IsFIPS:       platform.IsFIPS,
		PCRExtended:  platform.PCRExtended,
		CanSeal:      platform.CanSeal,
		IsSimulator:  platform.IsSimulator,
		Manufacturer: platform.Manufacturer,
		EK:           tpm2KeyRef(platform.EK),
		SRK:          tpm2KeyRef(platform.SRK),
		IAK:          tpm2KeyRef(platform.IAK),
		Timestamp:    time.Now().Unix(),
	})
}

// tpm2KeyRef converts a provisioned key reference; an absent key stays
// absent.
func tpm2KeyRef(ref *tpmattrs.KeyRef) *TPM2KeyRef {
	if ref == nil {
		return nil
	}
	return &TPM2KeyRef{Handle: ref.Handle, Algorithm: ref.Algorithm}
}

// handleGetIDevID retrieves the IDevID public key.
func (h *TPM2Handler) handleGetIDevID(ctx context.Context, payload []byte) *quicwire.Response {
	idevidAttrs, err := h.tpm.IDevIDAttributes()
	if err != nil {
		return h.tpmErrorResponse(err)
	}

	pubKey, idevidErr := h.tpm.IDevID()
	if idevidErr != nil {
		return h.tpmErrorResponse(idevidErr)
	}
	if pubKey == nil {
		return h.errorResponse(quicwire.StatusNotFound, ErrTPM2OperationFailed{
			Operation: "GetIDevID",
			Cause:     errors.New("IDevID not found"),
		})
	}

	return h.encodeResponse(&TPM2IDevIDResponse{
		Handle:    uint32(idevidAttrs.TPMAttributes.Handle),
		PublicKey: idevidAttrs.TPMAttributes.PublicKeyBytes,
		Algorithm: idevidAttrs.KeyAlgorithm.String(),
		Timestamp: time.Now().Unix(),
	})
}

// =============================================================================
// Helper Methods
// =============================================================================

// encodeResponse encodes a response struct and returns a QUIC Response.
func (h *TPM2Handler) encodeResponse(resp interface{}) *quicwire.Response {
	encoded, err := quicwire.EncodePayload(resp)
	if err != nil {
		return h.errorResponse(quicwire.StatusInternalError, ErrTPM2EncodingFailed{Cause: err})
	}
	return &quicwire.Response{
		Status:  quicwire.StatusOK,
		Payload: encoded,
	}
}

// errorResponse creates an error response with the given status and error.
func (h *TPM2Handler) errorResponse(status byte, err error) *quicwire.Response {
	return &quicwire.Response{
		Status:  status,
		Payload: []byte(err.Error()),
	}
}

// tpmErrorResponse maps TPM errors to appropriate QUIC status codes.
func (h *TPM2Handler) tpmErrorResponse(err error) *quicwire.Response {
	// The shared TPM layer (tpmnv, tpmpcr) classifies its own errors.
	if mapped, ok := grpcCodeToQUICStatus[status.Code(err)]; ok {
		return h.errorResponse(mapped, err)
	}

	errMsg := err.Error()

	var status byte
	switch {
	case containsAnyTPM(errMsg, "not found", "does not exist", "no such"):
		status = quicwire.StatusNotFound
	case containsAnyTPM(errMsg, "already exists", "duplicate"):
		status = quicwire.StatusAlreadyExists
	case containsAnyTPM(errMsg, "invalid", "required", "must be", "cannot be"):
		status = quicwire.StatusInvalidArgument
	case containsAnyTPM(errMsg, "permission", "denied", "unauthorized", "forbidden", "authorization"):
		status = quicwire.StatusPermissionDenied
	case containsAnyTPM(errMsg, "not implemented", "unimplemented", "not supported"):
		status = quicwire.StatusNotImplemented
	case containsAnyTPM(errMsg, "unavailable", "not available"):
		status = quicwire.StatusUnavailable
	default:
		status = quicwire.StatusInternalError
	}

	return h.errorResponse(status, err)
}

// containsAnyTPM checks if the string contains any of the given substrings.
func containsAnyTPM(s string, substrings ...string) bool {
	lower := strings.ToLower(s)
	for _, sub := range substrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// =============================================================================
// TPM2 Error Types
// =============================================================================

// ErrTPM2EncodingFailed represents an encoding failure error.
type ErrTPM2EncodingFailed struct {
	Cause error
}

// Error returns the error message.
func (e ErrTPM2EncodingFailed) Error() string {
	return "failed to encode TPM2 payload: " + e.Cause.Error()
}

// Unwrap returns the underlying error.
func (e ErrTPM2EncodingFailed) Unwrap() error {
	return e.Cause
}

// ErrTPM2DecodingFailed represents a decoding failure error.
type ErrTPM2DecodingFailed struct {
	Cause error
}

// Error returns the error message.
func (e ErrTPM2DecodingFailed) Error() string {
	return "failed to decode TPM2 payload: " + e.Cause.Error()
}

// Unwrap returns the underlying error.
func (e ErrTPM2DecodingFailed) Unwrap() error {
	return e.Cause
}

// ErrTPM2OperationFailed represents a TPM2 operation failure.
type ErrTPM2OperationFailed struct {
	Operation string
	Cause     error
}

// Error returns the error message.
func (e ErrTPM2OperationFailed) Error() string {
	return "TPM2 operation " + e.Operation + " failed: " + e.Cause.Error()
}

// Unwrap returns the underlying error.
func (e ErrTPM2OperationFailed) Unwrap() error {
	return e.Cause
}

// ErrTPM2UnknownSubOpcode represents an unknown TPM2 sub-opcode.
type ErrTPM2UnknownSubOpcode struct {
	SubOpcode byte
}

// Error returns the error message.
func (e ErrTPM2UnknownSubOpcode) Error() string {
	return fmt.Sprintf("unknown TPM2 sub-opcode: 0x%02X", e.SubOpcode)
}
