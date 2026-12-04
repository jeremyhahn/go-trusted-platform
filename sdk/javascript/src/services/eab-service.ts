/**
 * EAB (External Account Binding) Service
 *
 * Provides operations for EAB credential management including creating,
 * listing, revoking, and validating EAB credentials for ACME enrollment.
 */

import type { ApiClient } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse } from '../types/api.js';
import { BaseService } from './base-service.js';
import type {
  CreateEABCredentialRequest,
  CreateEABCredentialResponse,
  GetEABCredentialResponse,
  GetEABCredentialByKeyIdResponse,
  ListEABCredentialsRequest,
  ListEABCredentialsResponse,
  RevokeEABCredentialResponse,
  ValidateEABCredentialRequest,
  ValidateEABCredentialResponse,
  DeleteEABCredentialResponse,
  GetEABQRCodeResponse,
  GetEnrollmentURLResponse,
  MarkEABCredentialUsedResponse,
  CleanupExpiredEABCredentialsRequest,
  CleanupExpiredEABCredentialsResponse,
  EABCredentialStatus,
} from '../types/eab.js';

/** Thrown when an EAB profile ID is not a uint64 the server can read. */
export class InvalidEABProfileIdError extends Error {
  /** The rejected ID. */
  public readonly profileId: string;

  constructor(profileId: string) {
    super(`eab profile id ${JSON.stringify(profileId)} is not an unsigned 64-bit integer`);
    this.name = 'InvalidEABProfileIdError';
    this.profileId = profileId;
  }
}

/** The largest uint64, the server's profile ID type, in decimal. */
const MAX_UINT64_DECIMAL = '18446744073709551615';

/**
 * Validates a uint64 profile ID and returns its canonical decimal digits.
 * The ID stays a digit string, never a JS number, which holds integers
 * exactly only up to 2^53 - 1; protojson reads a quoted uint64.
 */
function toEABProfileIdDigits(id: string): string {
  if (typeof id !== 'string' || !/^\d+$/.test(id)) {
    throw new InvalidEABProfileIdError(String(id));
  }
  const digits = id.replace(/^0+(?=\d)/, '');
  const fits =
    digits.length < MAX_UINT64_DECIMAL.length ||
    (digits.length === MAX_UINT64_DECIMAL.length && digits <= MAX_UINT64_DECIMAL);
  if (!fits) {
    throw new InvalidEABProfileIdError(id);
  }
  return digits;
}

/** The prefix protojson puts on every EABCredentialStatus enum name. */
const WIRE_STATUS_PREFIX = 'EAB_CREDENTIAL_STATUS_';

/** A credential as it may arrive: its status in the full protojson name. */
type WithStatus = { status: EABCredentialStatus };

/**
 * Rewrites a credential's protojson status (EAB_CREDENTIAL_STATUS_ACTIVE)
 * to the short name EABCredentialStatus declares (ACTIVE).
 */
function decodeCredential<T extends WithStatus>(credential: T | undefined): T | undefined {
  if (!credential || typeof credential.status !== 'string') {
    return credential;
  }
  const status = credential.status as string;
  if (!status.startsWith(WIRE_STATUS_PREFIX)) {
    return credential;
  }
  return { ...credential, status: status.slice(WIRE_STATUS_PREFIX.length) as EABCredentialStatus };
}

/**
 * Decodes the status of the credential (or credentials) in a response,
 * returning the response unchanged when it or its data is missing.
 */
function fromWireStatus<D extends { credential?: WithStatus; credentials?: WithStatus[] }>(
  response: ApiResponse<D>
): ApiResponse<D> {
  const data = response?.data;
  if (!data) {
    return response;
  }
  const decoded: { credential?: WithStatus; credentials?: WithStatus[] } = { ...data };
  if (data.credential !== undefined) {
    decoded.credential = decodeCredential(data.credential) as WithStatus;
  }
  if (Array.isArray(data.credentials)) {
    decoded.credentials = data.credentials.map((c) => decodeCredential(c) as WithStatus);
  }
  return { ...response, data: decoded as D };
}

/**
 * EAB Service class
 *
 * @example
 * ```typescript
 * const client = new PlatformClient({ baseUrl: 'https://api.example.com' });
 *
 * // Create an EAB credential
 * const credential = await client.eab.create({
 *   profileId: '1',
 *   tenantId: 'tenant-123',
 *   expiresInSeconds: 86400, // 24 hours
 * });
 *
 * // Validate a credential
 * const validation = await client.eab.validate({
 *   keyId: credential.data.credential?.keyId ?? '',
 *   hmacKey: credential.data.credential?.hmacKey ?? '',
 * });
 *
 * // List credentials for a tenant
 * const credentials = await client.eab.list({
 *   tenantId: 'tenant-123',
 *   status: 'ACTIVE',
 * });
 * ```
 */
export class EABService extends BaseService {
  /**
   * Creates a new EAB service instance
   *
   * @param client - The API client to use for requests
   */
  constructor(client: Transport | ApiClient) {
    super(client, '/v1/eab');
  }

  // =========================================================================
  // EAB CRUD Operations
  // =========================================================================

  /**
   * Create an EAB credential
   *
   * @param request - Credential creation request
   * @returns Created credential with HMAC key
   */
  async create(request: CreateEABCredentialRequest): Promise<ApiResponse<CreateEABCredentialResponse>> {
    const body: CreateEABCredentialRequest = { ...request, profileId: toEABProfileIdDigits(request.profileId) };
    return fromWireStatus(
      await this.client.post<CreateEABCredentialResponse>(this.buildUrl('/credentials'), body)
    );
  }

  /**
   * Get an EAB credential by ID
   *
   * @param id - Credential ID
   * @returns Credential information (without HMAC key)
   */
  async get(id: number): Promise<ApiResponse<GetEABCredentialResponse>> {
    return fromWireStatus(
      await this.client.get<GetEABCredentialResponse>(this.buildUrl(`/credentials/${id}`))
    );
  }

  /**
   * Get an EAB credential by key ID
   *
   * @param keyId - Key identifier
   * @returns Credential information (without HMAC key)
   */
  async getByKeyId(keyId: string): Promise<ApiResponse<GetEABCredentialByKeyIdResponse>> {
    return fromWireStatus(
      await this.client.get<GetEABCredentialByKeyIdResponse>(
        this.buildUrl(`/credentials/key/${this.encodePathSegment(keyId)}`)
      )
    );
  }

  /**
   * List EAB credentials
   *
   * @param request - List request with filters
   * @returns List of credentials
   */
  async list(request?: ListEABCredentialsRequest): Promise<ApiResponse<ListEABCredentialsResponse>> {
    // The list handler reads snake_case query keys (#2050); any other
    // spelling is ignored and the list comes back unfiltered.
    const filters: Record<string, string | number | boolean | undefined> = {
      // A uint64 profile ID travels as its exact decimal string.
      profile_id: request?.profileId === undefined ? undefined : toEABProfileIdDigits(request.profileId),
      tenant_id: request?.tenantId,
      // eabStatusFilterFromQuery accepts the lowercase names (and the full
      // enum names); ACTIVE is a 400 "unknown status filter".
      status: request?.status?.toLowerCase(),
      page: request?.page,
      page_size: request?.pageSize,
    };
    return fromWireStatus(
      await this.client.get<ListEABCredentialsResponse>(this.buildUrl('/credentials', { filters }))
    );
  }

  /**
   * Revoke an EAB credential
   *
   * @param id - Credential ID
   * @returns Revocation result
   */
  async revoke(id: number): Promise<ApiResponse<RevokeEABCredentialResponse>> {
    return this.client.post<RevokeEABCredentialResponse>(
      this.buildUrl(`/credentials/${id}/revoke`),
      {}
    );
  }

  /**
   * Validate an EAB credential
   *
   * @param request - Validation request with keyId and hmacKey
   * @returns Validation result
   */
  async validate(request: ValidateEABCredentialRequest): Promise<ApiResponse<ValidateEABCredentialResponse>> {
    return fromWireStatus(
      await this.client.post<ValidateEABCredentialResponse>(this.buildUrl('/credentials/validate'), request)
    );
  }

  /**
   * Delete an EAB credential
   *
   * @param id - Credential ID
   * @returns Deletion result
   */
  async delete(id: number): Promise<ApiResponse<DeleteEABCredentialResponse>> {
    return this.client.delete<DeleteEABCredentialResponse>(
      this.buildUrl(`/credentials/${id}`)
    );
  }

  // =========================================================================
  // Enrollment Operations
  // =========================================================================

  /**
   * Get QR code for an EAB credential
   *
   * @param id - Credential ID
   * @param size - QR code size in pixels (optional)
   * @returns Base64-encoded QR code image
   */
  async getQRCode(id: number, size?: number): Promise<ApiResponse<GetEABQRCodeResponse>> {
    const filters: Record<string, string | number | boolean | undefined> = {};
    if (size !== undefined) {
      filters.size = size;
    }
    return this.client.get<GetEABQRCodeResponse>(
      this.buildUrl(`/credentials/${id}/qrcode`, { filters })
    );
  }

  /**
   * Get enrollment URL for an EAB credential
   *
   * @param id - Credential ID
   * @returns Enrollment URL
   */
  async getEnrollmentURL(id: number): Promise<ApiResponse<GetEnrollmentURLResponse>> {
    // The route is /credentials/{id}/url (#2050).
    return this.client.get<GetEnrollmentURLResponse>(
      this.buildUrl(`/credentials/${id}/url`)
    );
  }

  /**
   * Mark an EAB credential used
   *
   * @param id - Credential ID
   * @returns Operation status
   */
  async markUsed(id: number): Promise<ApiResponse<MarkEABCredentialUsedResponse>> {
    return this.client.post<MarkEABCredentialUsedResponse>(
      this.buildUrl(`/credentials/${id}/used`),
      {}
    );
  }

  /**
   * Delete expired EAB credentials
   *
   * @param request - Optional tenant to restrict the cleanup to
   * @returns Number of credentials removed
   */
  async cleanupExpired(
    request?: CleanupExpiredEABCredentialsRequest
  ): Promise<ApiResponse<CleanupExpiredEABCredentialsResponse>> {
    return this.client.post<CleanupExpiredEABCredentialsResponse>(
      this.buildUrl('/credentials/cleanup'),
      request?.tenantId ? { tenantId: request.tenantId } : {}
    );
  }
}
