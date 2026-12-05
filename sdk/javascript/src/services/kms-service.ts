/**
 * Key Management Service
 *
 * Provides operations for key management and cryptographic operations
 * including key generation, encryption, signing, and HMAC.
 */

import type { ApiClient } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse } from '../types/api.js';
import { BaseService } from './base-service.js';
import type {
  GenerateKeyRequest,
  ImportKeyRequest,
  ListKeysRequest,
  DeleteKeyRequest,
  RotateKeyRequest,
  UpdateKeyStatusRequest,
  ExportKeyRequest,
  EncryptRequest,
  DecryptRequest,
  SignRequest,
  VerifyRequest,
  HashRequest,
  HMACRequest,
  VerifyHMACRequest,
  GenerateRandomRequest,
  GenerateDataKeyRequest,
  GenerateWrappedDataKeyRequest,
  GetKeyVersionsRequest,
  GenerateKeyResponse,
  ImportKeyResponse,
  GetKeyResponse,
  ListKeysResponse,
  DeleteKeyResponse,
  RotateKeyResponse,
  UpdateKeyStatusResponse,
  ExportKeyResponse,
  GetKeyVersionsResponse,
  EncryptResponse,
  DecryptResponse,
  SignResponse,
  VerifyResponse,
  HashResponse,
  HMACResponse,
  VerifyHMACResponse,
  GenerateRandomResponse,
  GenerateDataKeyResponse,
  GenerateWrappedDataKeyResponse,
  BackendStatusResponse,
  RewrapRequest,
  RewrapResponse,
  BatchEncryptRequest,
  BatchDecryptRequest,
  BatchResponse,
  GetKeyMetadataResponse,
} from '../types/kms.js';

/**
 * Key Management Service class
 *
 * @example
 * ```typescript
 * const client = new PlatformClient({ baseUrl: 'https://api.example.com' });
 *
 * // Generate a key
 * const key = await client.kms.generateKey({
 *   keySpec: { algorithm: 'AES_256', usage: ['ENCRYPT', 'DECRYPT'] },
 *   name: 'my-encryption-key',
 * });
 *
 * // Encrypt data
 * const encrypted = await client.kms.encrypt({
 *   keyId: key.data.key.keyId,
 *   plaintext: btoa('Hello, World!'),
 * });
 *
 * // Decrypt data
 * const decrypted = await client.kms.decrypt({
 *   keyId: key.data.key.keyId,
 *   ciphertext: encrypted.data.ciphertext,
 * });
 * ```
 */
/**
 * The KMS backend does not bind an encryption context to a data key yet,
 * so a key generated with one would unwrap without it. Same text as the
 * web console's refusal.
 */
const CONTEXT_UNSUPPORTED =
  'An encryption context is not supported: the KMS backend does not bind it to the key yet';

function contextUnsupported<T>(): ApiResponse<T> {
  return {
    success: false,
    error: { code: 'CONTEXT_UNSUPPORTED', status: 400, message: CONTEXT_UNSUPPORTED },
  } as unknown as ApiResponse<T>;
}

function hmacUnavailable<T>(): ApiResponse<T> {
  return {
    success: false,
    error: {
      code: 'HMAC_UNAVAILABLE',
      status: 501,
      message: 'HMAC is not available until the backend uses a stable MAC key',
    },
  } as unknown as ApiResponse<T>;
}

export class KMSService extends BaseService {
  /**
   * Creates a new KMS service instance
   *
   * @param client - The API client to use for requests
   */
  constructor(client: Transport | ApiClient) {
    super(client, '/v1/kms');
  }

  // =========================================================================
  // Key Management
  // =========================================================================

  /**
   * Generate a new key
   *
   * @param request - Key generation request
   * @returns Generated key handle and metadata
   */
  async generateKey(request: GenerateKeyRequest): Promise<ApiResponse<GenerateKeyResponse>> {
    return this.client.post<GenerateKeyResponse>(this.buildUrl('/keys'), request);
  }

  /**
   * Import an existing key
   *
   * @param request - Key import request with key material
   * @returns Imported key handle and metadata
   */
  async importKey(request: ImportKeyRequest): Promise<ApiResponse<ImportKeyResponse>> {
    return this.client.post<ImportKeyResponse>(this.buildUrl('/keys/import'), request);
  }

  /**
   * Get key by ID
   *
   * @param keyId - Key identifier
   * @param version - Optional specific version
   * @returns Key handle and metadata
   */
  async getKey(keyId: string, version?: number): Promise<ApiResponse<GetKeyResponse>> {
    const url = version !== undefined
      ? this.buildUrl(`/keys/${this.encodePathSegment(keyId)}?version=${version}`)
      : this.buildUrl(`/keys/${this.encodePathSegment(keyId)}`);
    return this.client.get<GetKeyResponse>(url);
  }

  /**
   * Get a key's metadata, including its whole-key status
   * (GET /api/v1/kms/keys/{name}/metadata). GetKey carries no status.
   */
  async getKeyMetadata(keyId: string): Promise<ApiResponse<GetKeyMetadataResponse>> {
    return this.client.get<GetKeyMetadataResponse>(
      this.buildUrl(`/keys/${this.encodePathSegment(keyId)}/metadata`)
    );
  }

  /**
   * List all keys
   *
   * @param options - List options with filtering
   * @returns List of key handles
   */
  async listKeys(options?: ListKeysRequest): Promise<ApiResponse<ListKeysResponse>> {
    return this.client.get<ListKeysResponse>(this.buildUrl('/keys', {
      limit: options?.limit,
      filters: options?.filter,
    }));
  }

  /**
   * Delete a key
   *
   * @param request - Delete request with key ID
   * @returns Deletion result
   */
  async deleteKey(request: DeleteKeyRequest): Promise<ApiResponse<DeleteKeyResponse>> {
    const url = this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}`, {
      filters: {
        pendingWindowDays: request.pendingWindowDays?.toString(),
        force: request.force?.toString(),
      },
    });
    return this.client.delete<DeleteKeyResponse>(url);
  }

  /**
   * Rotate a key (create new version)
   *
   * @param request - Rotation request
   * @returns New key version
   */
  async rotateKey(request: RotateKeyRequest): Promise<ApiResponse<RotateKeyResponse>> {
    return this.client.post<RotateKeyResponse>(
      this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}/rotate`),
      { retainOldVersion: request.retainOldVersion }
    );
  }

  /**
   * Update key status through the served route PUT /v1/kms/keys/{name}/status.
   *
   * The body carries `status` and, only when the caller sets one, `version`;
   * without a version the server changes the current one.
   *
   * @param request - Status update request
   * @returns Updated key status
   */
  async updateKeyStatus(request: UpdateKeyStatusRequest): Promise<ApiResponse<UpdateKeyStatusResponse>> {
    const body: { status: UpdateKeyStatusRequest['status']; version?: number } = { status: request.status };
    if (request.version !== undefined) {
      body.version = request.version;
    }
    const res = await this.client.put<{ key_id: string; version: number; status: string }>(
      this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}/status`),
      body
    );
    if (!res?.success || !res.data) {
      return res as ApiResponse<never>;
    }
    return {
      success: true,
      data: { keyId: res.data.key_id, version: res.data.version, status: res.data.status },
    };
  }

  /**
   * Export a key (if exportable)
   *
   * @param request - Export request with wrapping options
   * @returns Wrapped key material
   */
  async exportKey(request: ExportKeyRequest): Promise<ApiResponse<ExportKeyResponse>> {
    return this.client.post<ExportKeyResponse>(
      this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}/export`),
      {
        wrappingKeyId: request.wrappingKeyId,
        wrappingAlgorithm: request.wrappingAlgorithm,
        format: request.format,
        version: request.version,
      }
    );
  }

  /**
   * Get key versions
   *
   * @param request - Request with key ID and pagination
   * @returns List of key versions
   */
  async getKeyVersions(request: GetKeyVersionsRequest): Promise<ApiResponse<GetKeyVersionsResponse>> {
    return this.client.get<GetKeyVersionsResponse>(
      this.buildUrl(`/keys/${this.encodePathSegment(request.keyId)}/versions`, {
        limit: request.limit,
      })
    );
  }

  // =========================================================================
  // Cryptographic Operations
  // =========================================================================

  /**
   * Encrypt plaintext
   *
   * Calls the served route POST /v1/kms/encrypt/{name}; the key name is the
   * path segment and the request body is sent unchanged.
   *
   * @param request - Encryption request
   * @returns Ciphertext
   */
  async encrypt(request: EncryptRequest): Promise<ApiResponse<EncryptResponse>> {
    const body = {
      plaintext: request.plaintext,
      ...(request.context !== undefined ? { context: request.context } : {}),
    };
    const res = await this.client.post<{ key_id: string; version: number; ciphertext: string }>(
      this.buildUrl(`/encrypt/${this.encodePathSegment(request.keyId)}`),
      body
    );
    if (!res?.success || !res.data) {
      return res as ApiResponse<never>;
    }
    return {
      success: true,
      data: { keyId: res.data.key_id, keyVersion: res.data.version, ciphertext: res.data.ciphertext },
    };
  }

  /**
   * Decrypt ciphertext
   *
   * Calls the served route POST /v1/kms/decrypt/{name}; the key name is the
   * path segment. The body carries only the fields the server's
   * DecryptRequest reads: ciphertext, context and version (keyVersion is
   * sent as version; keyId is never sent in the body).
   *
   * @param request - Decryption request
   * @returns Plaintext
   */
  async decrypt(request: DecryptRequest): Promise<ApiResponse<DecryptResponse>> {
    const body = {
      ciphertext: request.ciphertext,
      ...(request.context !== undefined ? { context: request.context } : {}),
      ...(request.keyVersion !== undefined ? { version: request.keyVersion } : {}),
    };
    return this.client.post<DecryptResponse>(
      this.buildUrl(`/decrypt/${this.encodePathSegment(request.keyId)}`),
      body
    );
  }

  /**
   * Sign a message
   *
   * @param request - Signing request
   * @returns Signature
   */
  async sign(request: SignRequest): Promise<ApiResponse<SignResponse>> {
    return this.client.post<SignResponse>(this.buildUrl('/sign'), request);
  }

  /**
   * Verify a signature
   *
   * @param request - Verification request
   * @returns Verification result
   */
  async verify(request: VerifyRequest): Promise<ApiResponse<VerifyResponse>> {
    return this.client.post<VerifyResponse>(this.buildUrl('/verify'), request);
  }

  /**
   * Compute hash
   *
   * @param request - Hash request
   * @returns Hash value
   */
  async hash(request: HashRequest): Promise<ApiResponse<HashResponse>> {
    return this.client.post<HashResponse>(this.buildUrl('/hash'), request);
  }

  /**
   * Compute HMAC
   *
   * Reaches the served route POST /api/v1/kms/hmac/{name}: the key name is
   * the path segment, and the REST body is `{ data, hash }` (data is the
   * base64 message; hash is sent only when hashAlgorithm is given).
   *
   * @param request - HMAC request
   * @returns HMAC value
   */
  hmac(_request: HMACRequest): Promise<ApiResponse<HMACResponse>> {
    // The backend makes a fresh MAC key per call, so a tag never verifies:
    // withheld until it uses a stable MAC key.
    return Promise.resolve(hmacUnavailable<HMACResponse>());
  }

  /**
   * Verify HMAC
   *
   * Reaches the served route POST /api/v1/kms/hmac/{name}/verify: the key
   * name is the path segment, and the REST body is `{ data, hmac, hash }`
   * (data and hmac base64; hash only when hashAlgorithm is given).
   * keyVersion is not sent: the served request has no version field.
   *
   * @param request - HMAC verification request
   * @returns Verification result
   */
  verifyHMAC(_request: VerifyHMACRequest): Promise<ApiResponse<VerifyHMACResponse>> {
    return Promise.resolve(hmacUnavailable<VerifyHMACResponse>());
  }

  /**
   * Rewrap a ciphertext under the key's current version
   *
   * Reaches the served route POST /api/v1/kms/rewrap: the REST body is
   * `{ source_key_id, destination_key_id, ciphertext, source_context?,
   * source_nonce? }` (base64 strings; the key ids go in the body, not the
   * path). The handler (pkg/api/rest/kms_handlers.go handleRewrap) refuses a
   * body without destination_key_id, so the SDK sends the source key there:
   * the rewrap re-encrypts under that key's current version. dest_context and
   * a pinned source_key_version are not sent.
   *
   * @param request - Rewrap request
   * @returns The new key version, ciphertext and nonce
   */
  async rewrap(request: RewrapRequest): Promise<ApiResponse<RewrapResponse>> {
    const body: {
      source_key_id: string;
      destination_key_id: string;
      ciphertext: string;
      source_context?: string;
      source_nonce?: string;
    } = {
      source_key_id: request.sourceKeyId,
      destination_key_id: request.sourceKeyId,
      ciphertext: request.ciphertext,
    };
    if (request.sourceContext !== undefined) {
      body.source_context = request.sourceContext;
    }
    if (request.sourceNonce !== undefined) {
      body.source_nonce = request.sourceNonce;
    }
    return this.client.post<RewrapResponse>(this.buildUrl('/rewrap'), body);
  }

  /**
   * Encrypt several plaintexts under one key
   * (POST /api/v1/kms/batch-encrypt). Items carry no context: the server
   * refuses one, because the crypto service does not bind a batch context.
   */
  async batchEncrypt(request: BatchEncryptRequest): Promise<ApiResponse<BatchResponse>> {
    const body = {
      key_id: request.keyId,
      items: request.items.map((item) => ({ item_id: item.itemId, plaintext: item.plaintext })),
    };
    return this.client.post<BatchResponse>(this.buildUrl('/batch-encrypt'), body);
  }

  /**
   * Decrypt several ciphertexts of one key
   * (POST /api/v1/kms/batch-decrypt). The nonce is sent only when given.
   */
  async batchDecrypt(request: BatchDecryptRequest): Promise<ApiResponse<BatchResponse>> {
    const body = {
      key_id: request.keyId,
      items: request.items.map((item) => {
        const out: { item_id: string; ciphertext: string; nonce?: string } = {
          item_id: item.itemId,
          ciphertext: item.ciphertext,
        };
        if (item.nonce !== undefined) {
          out.nonce = item.nonce;
        }
        return out;
      }),
    };
    return this.client.post<BatchResponse>(this.buildUrl('/batch-decrypt'), body);
  }

  // =========================================================================
  // Key Generation Helpers
  // =========================================================================

  /**
   * Generate random bytes
   *
   * @param request - Random generation request
   * @returns Random bytes
   */
  async generateRandom(request: GenerateRandomRequest): Promise<ApiResponse<GenerateRandomResponse>> {
    return this.client.post<GenerateRandomResponse>(this.buildUrl('/random'), request);
  }

  /**
   * Generate a data key (plaintext + encrypted)
   *
   * Calls the served route POST /v1/kms/data-keys.
   *
   * @param request - Data key generation request
   * @returns Plaintext and encrypted data key
   */
  async generateDataKey(request: GenerateDataKeyRequest): Promise<ApiResponse<GenerateDataKeyResponse>> {
    if (request.context !== undefined && request.context !== '') {
      return contextUnsupported<GenerateDataKeyResponse>();
    }
    const body: { key_id: string; algorithm?: string; key_size?: number } = {
      key_id: request.keyId,
    };
    if (request.algorithm !== undefined) {
      body.algorithm = request.algorithm;
    }
    if (request.keySize !== undefined) {
      body.key_size = request.keySize;
    }
    const res = await this.client.post<{ key_id?: string; plaintext_key?: string; encrypted_key?: string }>(
      this.buildUrl('/data-keys'),
      body
    );
    if (!res.success || !res.data) {
      return res as unknown as ApiResponse<GenerateDataKeyResponse>;
    }
    return {
      ...res,
      data: {
        keyId: res.data.key_id,
        plaintextKey: res.data.plaintext_key,
        encryptedKey: res.data.encrypted_key,
      },
    } as unknown as ApiResponse<GenerateDataKeyResponse>;
  }

  /**
   * Generate a wrapped data key (encrypted only)
   *
   * Calls the served route POST /v1/kms/data-keys/wrapped.
   *
   * @param request - Wrapped data key generation request
   * @returns Wrapped data key
   */
  async generateWrappedDataKey(request: GenerateWrappedDataKeyRequest): Promise<ApiResponse<GenerateWrappedDataKeyResponse>> {
    // The server's request has no wrapping algorithm, so wrappingAlgorithm is
    // not sent.
    if (request.context !== undefined && request.context !== '') {
      return contextUnsupported<GenerateWrappedDataKeyResponse>();
    }
    const body: { wrapping_key_id: string; key_algorithm?: string; key_size?: number } = {
      wrapping_key_id: request.wrappingKeyId,
    };
    if (request.keyAlgorithm !== undefined) {
      body.key_algorithm = request.keyAlgorithm;
    }
    if (request.keySize !== undefined) {
      body.key_size = request.keySize;
    }
    const res = await this.client.post<{ wrapping_key_id?: string; wrapped_key?: string }>(
      this.buildUrl('/data-keys/wrapped'),
      body
    );
    if (!res.success || !res.data) {
      return res as unknown as ApiResponse<GenerateWrappedDataKeyResponse>;
    }
    return {
      ...res,
      data: {
        wrappingKeyId: res.data.wrapping_key_id,
        wrappedKey: res.data.wrapped_key,
      },
    } as unknown as ApiResponse<GenerateWrappedDataKeyResponse>;
  }

  // =========================================================================
  // Backend Operations
  // =========================================================================

  /**
   * Get backend status
   *
   * @returns Backend status and capabilities
   */
  async getBackendStatus(): Promise<ApiResponse<BackendStatusResponse>> {
    return this.client.get<BackendStatusResponse>(this.buildUrl('/backend/status'));
  }
}
