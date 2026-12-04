/**
 * TPM (Trusted Platform Module) Service
 *
 * Provides operations for TPM key management, sealing/unsealing, quotes, and NVRAM.
 */

import type { ApiClient, RequestOptions } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse } from '../types/api.js';
import { BaseService } from './base-service.js';
import type {
  TPMProvisionRequest,
  TPMClearRequest,
  CreateEKRequest,
  GetEKRequest,
  GetEKCertificateRequest,
  ImportEKCertificateRequest,
  DeleteEKRequest,
  CreateSRKRequest,
  GetSRKRequest,
  DeleteSRKRequest,
  CreateAKRequest,
  GetAKRequest,
  DeleteAKRequest,
  SealRequest,
  UnsealRequest,
  QuoteRequest,
  VerifyQuoteRequest,
  GetEventLogRequest,
  GetPCRsRequest,
  DefineNVRAMRequest,
  WriteNVRAMRequest,
  ReadNVRAMRequest,
  UndefineNVRAMRequest,
  GetRandomRequest,
  TPMInfoResponse,
  TPMCapabilitiesResponse,
  TPMPlatformAttributesResponse,
  TPMProvisionResponse,
  TPMClearResponse,
  CreateEKResponse,
  GetEKResponse,
  GetEKCertificateResponse,
  ImportEKCertificateResponse,
  DeleteEKResponse,
  CreateSRKResponse,
  GetSRKResponse,
  DeleteSRKResponse,
  CreateAKResponse,
  GetAKResponse,
  DeleteAKResponse,
  SealResponse,
  UnsealResponse,
  QuoteResponse,
  VerifyQuoteResponse,
  GetEventLogResponse,
  GetPCRsResponse,
  DefineNVRAMResponse,
  WriteNVRAMResponse,
  ReadNVRAMResponse,
  UndefineNVRAMResponse,
  GetRandomResponse,
  ExtendPCRRequest,
  ExtendPCRResponse,
  TPMMakeCredentialRequest,
  TPMMakeCredentialResponse,
  TPMActivateCredentialRequest,
  TPMActivateCredentialResponse,
  TPMCertifyRequest,
  TPMCertifyResponse,
  KeyAttributes,
  PCRBank,
  PCRBankName,
} from '../types/tpm.js';
import { PCR_BANK_PROTO_NAMES } from '../types/tpm.js';
import { encodeEnum, encodeOptionalEnum } from './wire-enum.js';
import { KEY_ALGORITHM_PROTO_NAMES } from '../types/ca.js';
import type { KeyAlgorithmProtoName } from '../types/ca.js';

/**
 * Key attributes as the protojson REST decoder reads them: the algorithm is
 * its full enum name, since protojson discards the short one.
 */
type WireKeyAttributes = Omit<KeyAttributes, 'algorithm'> & { algorithm: KeyAlgorithmProtoName };

function toWireKeyAttributes(attributes: KeyAttributes): WireKeyAttributes {
  return { ...attributes, algorithm: encodeEnum('algorithm', KEY_ALGORITHM_PROTO_NAMES, attributes.algorithm) };
}

/** Replaces a request's attributes with their wire form. */
function withWireAttributes<T extends { attributes?: KeyAttributes }>(
  request: T,
): Omit<T, 'attributes'> & { attributes?: WireKeyAttributes } {
  const { attributes, ...rest } = request;
  if (attributes === undefined) {
    return rest;
  }
  return { ...rest, attributes: toWireKeyAttributes(attributes) };
}

/** Replaces a request's short PCR bank with its proto name. */
function withWirePCRBank<T extends { pcrBank?: PCRBank }>(
  request: T,
): Omit<T, 'pcrBank'> & { pcrBank?: PCRBankName } {
  const { pcrBank, ...rest } = request;
  if (pcrBank === undefined) {
    return rest;
  }
  return { ...rest, pcrBank: encodeEnum('pcrBank', PCR_BANK_PROTO_NAMES, pcrBank) };
}

/**
 * The DELETE body for the EK, SRK and AK routes. The router serves bare
 * DELETE /ek, /srk and /ak and decodes handle, algorithm and password from
 * the body (tpm.proto Delete*Request), so the handle is not a path segment.
 */
function toWireDeleteKey(request: DeleteEKRequest | DeleteSRKRequest | DeleteAKRequest): Record<string, unknown> {
  return {
    handle: request.handle,
    algorithm: encodeOptionalEnum('algorithm', KEY_ALGORITHM_PROTO_NAMES, request.algorithm),
    password: request.password,
  };
}

/** Base path of the TPM REST API, under the client's `/api` base URL. */
export const TPM_BASE_PATH = '/v1/tpm';

/**
 * TPM Service class
 *
 * @example
 * ```typescript
 * const client = new PlatformClient({ baseUrl: 'https://api.example.com' });
 *
 * // Get TPM info
 * const info = await client.tpm.getInfo();
 *
 * // Seal data to PCRs
 * const sealed = await client.tpm.seal({
 *   data: btoa('secret data'),
 *   cn: 'my-sealed-secret',
 *   pcrIndices: [0, 1, 7],
 * });
 * ```
 */
export class TPMService extends BaseService {
  /**
   * Creates a new TPM service instance
   *
   * @param client - The API client to use for requests
   */
  constructor(client: Transport | ApiClient) {
    super(client, TPM_BASE_PATH);
  }

  // =========================================================================
  // TPM Information
  // =========================================================================

  /**
   * Get TPM information
   *
   * @returns TPM information
   */
  async getInfo(): Promise<ApiResponse<TPMInfoResponse>> {
    return this.client.get<TPMInfoResponse>(this.buildUrl('/info'));
  }

  /**
   * Get the TPM's algorithm, command and ECC-curve names (TPM2_GetCapability).
   *
   * @returns The capability lists
   */
  async getCapabilities(options?: RequestOptions): Promise<ApiResponse<TPMCapabilitiesResponse>> {
    return this.client.get<TPMCapabilitiesResponse>(this.buildUrl('/capabilities'), options);
  }

  /**
   * Get the TPM's platform attributes and the provisioned EK, SRK and IAK.
   *
   * @returns The platform attributes
   */
  async getPlatformAttributes(): Promise<ApiResponse<TPMPlatformAttributesResponse>> {
    return this.client.get<TPMPlatformAttributesResponse>(this.buildUrl('/platform'));
  }

  /**
   * Provision the TPM
   *
   * The request is never retried: a replay after a lost response can fail on
   * a handle the first attempt already filled.
   *
   * @param request - Provisioning request
   * @returns Provisioning result
   */
  async provision(request: TPMProvisionRequest): Promise<ApiResponse<TPMProvisionResponse>> {
    const { ekAttributes, srkAttributes, akAttributes, ...rest } = request;
    return this.client.post<TPMProvisionResponse>(
      this.buildUrl('/provision'),
      {
        ...rest,
        ...(ekAttributes !== undefined && { ekAttributes: toWireKeyAttributes(ekAttributes) }),
        ...(srkAttributes !== undefined && { srkAttributes: toWireKeyAttributes(srkAttributes) }),
        ...(akAttributes !== undefined && { akAttributes: toWireKeyAttributes(akAttributes) }),
      },
      { retry: { enabled: false } }
    );
  }

  /**
   * Clear the TPM (WARNING: destroys all keys)
   *
   * The request is never retried: a replay after a lost response would run
   * Clear again and erase keys created during the retry delay.
   *
   * @param request - Clear request with confirmation
   * @returns Clear result
   */
  async clear(request: TPMClearRequest): Promise<ApiResponse<TPMClearResponse>> {
    return this.client.post<TPMClearResponse>(this.buildUrl('/clear'), request, { retry: { enabled: false } });
  }

  // =========================================================================
  // Endorsement Key (EK) Operations
  // =========================================================================

  /**
   * Create Endorsement Key
   *
   * @param request - EK creation request
   * @returns Created EK
   */
  async createEK(request?: CreateEKRequest): Promise<ApiResponse<CreateEKResponse>> {
    return this.client.post<CreateEKResponse>(this.buildUrl('/ek'), withWireAttributes(request ?? {}));
  }

  /**
   * Get Endorsement Key
   *
   * @param request - Optional filter parameters
   * @returns EK information
   */
  async getEK(request?: GetEKRequest): Promise<ApiResponse<GetEKResponse>> {
    return this.client.get<GetEKResponse>(this.buildUrl('/ek', {
      filters: { algorithm: request?.algorithm, handle: request?.handle?.toString() },
    }));
  }

  /**
   * Get EK certificate
   *
   * @param request - Optional filter parameters
   * @returns EK certificate
   */
  async getEKCertificate(request?: GetEKCertificateRequest): Promise<ApiResponse<GetEKCertificateResponse>> {
    return this.client.get<GetEKCertificateResponse>(this.buildUrl('/ek/certificate', {
      filters: { algorithm: request?.algorithm, handle: request?.handle?.toString() },
    }));
  }

  /**
   * Import EK certificate
   *
   * @param request - Import request
   * @returns Import result
   */
  async importEKCertificate(request: ImportEKCertificateRequest): Promise<ApiResponse<ImportEKCertificateResponse>> {
    return this.client.post<ImportEKCertificateResponse>(this.buildUrl('/ek/certificate'), request);
  }

  /**
   * Delete EK
   *
   * @param request - Delete request
   * @returns Delete result
   */
  async deleteEK(request: DeleteEKRequest): Promise<ApiResponse<DeleteEKResponse>> {
    return this.client.delete<DeleteEKResponse>(this.buildUrl('/ek'), undefined, toWireDeleteKey(request));
  }

  // =========================================================================
  // Storage Root Key (SRK) Operations
  // =========================================================================

  /**
   * Create Storage Root Key
   *
   * @param request - SRK creation request
   * @returns Created SRK
   */
  async createSRK(request?: CreateSRKRequest): Promise<ApiResponse<CreateSRKResponse>> {
    return this.client.post<CreateSRKResponse>(this.buildUrl('/srk'), withWireAttributes(request ?? {}));
  }

  /**
   * Get Storage Root Key
   *
   * @param request - Optional filter parameters
   * @returns SRK information
   */
  async getSRK(request?: GetSRKRequest): Promise<ApiResponse<GetSRKResponse>> {
    return this.client.get<GetSRKResponse>(this.buildUrl('/srk', {
      filters: { algorithm: request?.algorithm, handle: request?.handle?.toString() },
    }));
  }

  /**
   * Delete SRK
   *
   * @param request - Delete request
   * @returns Delete result
   */
  async deleteSRK(request: DeleteSRKRequest): Promise<ApiResponse<DeleteSRKResponse>> {
    return this.client.delete<DeleteSRKResponse>(this.buildUrl('/srk'), undefined, toWireDeleteKey(request));
  }

  // =========================================================================
  // Attestation Key (AK) Operations
  // =========================================================================

  /**
   * Create Attestation Key
   *
   * The request is never retried: a replay after a lost response can fail on
   * a handle the first attempt already filled.
   *
   * @param request - AK creation request
   * @returns Created AK
   */
  async createAK(request?: CreateAKRequest): Promise<ApiResponse<CreateAKResponse>> {
    return this.client.post<CreateAKResponse>(this.buildUrl('/ak'), withWireAttributes(request ?? {}), {
      retry: { enabled: false },
    });
  }

  /**
   * Get Attestation Key
   *
   * @param request - Optional filter parameters
   * @returns AK information
   */
  async getAK(request?: GetAKRequest): Promise<ApiResponse<GetAKResponse>> {
    return this.client.get<GetAKResponse>(this.buildUrl('/ak', {
      filters: { algorithm: request?.algorithm, handle: request?.handle?.toString() },
    }));
  }

  /**
   * Delete AK
   *
   * Never retried, because a replayed delete after a lost response could
   * evict whatever key was persisted at the handle since the first delete.
   *
   * @param request - Delete request
   * @returns Delete result
   */
  async deleteAK(request: DeleteAKRequest): Promise<ApiResponse<DeleteAKResponse>> {
    return this.client.delete<DeleteAKResponse>(
      this.buildUrl('/ak'),
      { retry: { enabled: false } },
      toWireDeleteKey(request)
    );
  }

  // =========================================================================
  // Seal/Unseal Operations
  // =========================================================================

  /**
   * Seal data to TPM
   *
   * @param request - Seal request
   * @returns Sealed data
   */
  async seal(request: SealRequest): Promise<ApiResponse<SealResponse>> {
    return this.client.post<SealResponse>(this.buildUrl('/seal'), withWirePCRBank(request));
  }

  /**
   * Unseal data from TPM
   *
   * @param request - Unseal request
   * @returns Unsealed data
   */
  async unseal(request: UnsealRequest): Promise<ApiResponse<UnsealResponse>> {
    return this.client.post<UnsealResponse>(this.buildUrl('/unseal'), withWirePCRBank(request));
  }

  // =========================================================================
  // Quote Operations
  // =========================================================================

  /**
   * Generate TPM quote
   *
   * @param request - Quote request
   * @returns Quote and signature
   */
  async quote(request: QuoteRequest): Promise<ApiResponse<QuoteResponse>> {
    return this.client.post<QuoteResponse>(this.buildUrl('/quote'), withWirePCRBank(request));
  }

  /**
   * Verify TPM quote
   *
   * @param request - Verification request
   * @returns Verification result
   */
  async verifyQuote(request: VerifyQuoteRequest): Promise<ApiResponse<VerifyQuoteResponse>> {
    return this.client.post<VerifyQuoteResponse>(this.buildUrl('/quote/verify'), request);
  }

  // =========================================================================
  // Event Log and PCR Operations
  // =========================================================================

  /**
   * Get TPM event log
   *
   * The server's uint64 event_count arrives as a protojson decimal string
   * and is returned as a number.
   *
   * @param request - Optional format specification
   * @returns Event log
   */
  async getEventLog(request?: GetEventLogRequest): Promise<ApiResponse<GetEventLogResponse>> {
    const res = await this.client.get<GetEventLogResponse>(this.buildUrl('/eventlog', {
      filters: { format: request?.format },
    }));
    const raw: unknown = res.success ? res.data?.eventCount : undefined;
    if (res.success && res.data && typeof raw === 'string' && /^\d+$/.test(raw)) {
      const eventCount = Number(raw);
      if (Number.isSafeInteger(eventCount)) {
        return { ...res, data: { ...res.data, eventCount } };
      }
    }
    return res;
  }

  /**
   * Get PCR values
   *
   * @param request - PCR indices and bank
   * @returns PCR values
   */
  async getPCRs(request: GetPCRsRequest): Promise<ApiResponse<GetPCRsResponse>> {
    // The server's GetPCRs handler decodes the JSON body via
    // protojson, which requires the proto-canonical enum form for
    // the `bank` field (e.g. "PCR_BANK_SHA256"). The SDK exposes a
    // friendlier short form via the `PCRBank` type ("SHA256") so
    // callers don't have to spell out the full enum name. Translate
    // here so the request reaches the server in a form it accepts.
    // Without this translation the server reads the bank as
    // UNSPECIFIED and returns *every* bank's PCRs concatenated,
    // which surfaced as SHA-1 values rendered under a "SHA-256"
    // label on the PCR Banks dashboard.
    // `Omit` rather than an intersection: `GetPCRsRequest & { bank?: string }`
    // leaves `bank` as `PCRBank & string`, which is still `PCRBank`, so the
    // prefixed value only assigned under an `as any`. Widening the field
    // properly types the wire shape for what it is — the proto-canonical
    // string — and removes the cast rather than hiding behind it.
    const wireRequest: Omit<GetPCRsRequest, 'bank'> & { bank?: string } = { ...request };
    if (wireRequest.bank !== undefined && !wireRequest.bank.startsWith('PCR_BANK_')) {
      wireRequest.bank = `PCR_BANK_${wireRequest.bank}`;
    }
    return this.client.post<GetPCRsResponse>(this.buildUrl('/pcrs'), wireRequest);
  }

  // =========================================================================
  // NVRAM Operations
  // =========================================================================

  /**
   * Define NVRAM index
   *
   * @param request - NVRAM definition request
   * @returns Definition result
   */
  async defineNVRAM(request: DefineNVRAMRequest): Promise<ApiResponse<DefineNVRAMResponse>> {
    return this.client.post<DefineNVRAMResponse>(this.buildUrl('/nvram'), request);
  }

  /**
   * Write to NVRAM
   *
   * @param request - Write request
   * @returns Write result
   */
  async writeNVRAM(request: WriteNVRAMRequest): Promise<ApiResponse<WriteNVRAMResponse>> {
    return this.client.put<WriteNVRAMResponse>(this.buildUrl(`/nvram/${request.index}`), {
      data: request.data,
      password: request.password,
      offset: request.offset,
    });
  }

  /**
   * Read from NVRAM
   *
   * @param request - Read request
   * @returns Read data
   */
  async readNVRAM(request: ReadNVRAMRequest): Promise<ApiResponse<ReadNVRAMResponse>> {
    return this.client.get<ReadNVRAMResponse>(this.buildUrl(`/nvram/${request.index}`, {
      filters: {
        offset: request.offset?.toString(),
        size: request.size?.toString(),
      },
    }));
  }

  /**
   * Undefine NVRAM index
   *
   * @param request - Undefine request
   * @returns Undefine result
   */
  async undefineNVRAM(request: UndefineNVRAMRequest): Promise<ApiResponse<UndefineNVRAMResponse>> {
    return this.client.delete<UndefineNVRAMResponse>(this.buildUrl(`/nvram/${request.index}`));
  }

  // =========================================================================
  // Random Number Generation
  // =========================================================================

  /**
   * Get random bytes from TPM
   *
   * The server caps a draw at 1024 bytes and reads 0 as 32, so the SDK
   * refuses a count outside 1-1024 and sends nothing.
   *
   * @param request - Number of bytes, an integer from 1 to 1024
   * @returns Random bytes
   * @throws RangeError when numBytes is not an integer from 1 to 1024
   */
  async getRandom(request: GetRandomRequest): Promise<ApiResponse<GetRandomResponse>> {
    if (!Number.isInteger(request.numBytes) || request.numBytes < 1 || request.numBytes > 1024) {
      throw new RangeError(`numBytes must be an integer from 1 to 1024, got ${request.numBytes}`);
    }
    return this.client.post<GetRandomResponse>(this.buildUrl('/random'), request);
  }

  /**
   * Extend a PCR with data
   *
   * The bank name is sent lowercase: the TPM accepts sha1, sha256, sha384
   * and sha512 only. The request is never retried, because a replayed
   * extend changes the PCR again.
   *
   * @param request - PCR index, bank and data (base64)
   * @returns Extend result
   */
  async extendPCR(request: ExtendPCRRequest): Promise<ApiResponse<ExtendPCRResponse>> {
    return this.client.post<ExtendPCRResponse>(
      this.buildUrl('/pcrs/extend'),
      { ...request, hashAlg: request.hashAlg?.toLowerCase() },
      { retry: { enabled: false } }
    );
  }

  // =========================================================================
  // Credential Operations
  // =========================================================================

  /**
   * Wrap a secret to an attestation key (TPM2_MakeCredential)
   *
   * @param request - AK name and optional secret
   * @returns Credential blob and encrypted secret
   */
  async makeCredential(request: TPMMakeCredentialRequest): Promise<ApiResponse<TPMMakeCredentialResponse>> {
    return this.client.post<TPMMakeCredentialResponse>(this.buildUrl('/make-credential'), request);
  }

  /**
   * Recover the secret MakeCredential wrapped (TPM2_ActivateCredential)
   *
   * @param request - Credential blob and encrypted secret
   * @returns The recovered secret
   */
  async activateCredential(request: TPMActivateCredentialRequest): Promise<ApiResponse<TPMActivateCredentialResponse>> {
    return this.client.post<TPMActivateCredentialResponse>(this.buildUrl('/activate-credential'), request);
  }

  // ===========================================================================
  // Certify
  // ===========================================================================

  /**
   * Certify a key (TPM2_Certify): the IAK signs that the key at keyHandle is
   * loaded in this TPM. A refusal comes back as the error response.
   *
   * @param request - Persistent handle of the key, its password and a nonce
   * @returns The signed attestation and both keys' public areas
   */
  async certify(request: TPMCertifyRequest): Promise<ApiResponse<TPMCertifyResponse>> {
    return this.client.post<TPMCertifyResponse>(this.buildUrl('/certify'), request);
  }
}
