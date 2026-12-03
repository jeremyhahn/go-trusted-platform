/**
 * EAB (External Account Binding) Types
 *
 * Types for EAB credential management operations.
 * EAB credentials are used for ACME certificate enrollment.
 */

// =============================================================================
// Enums
// =============================================================================

/**
 * EAB credential status
 */
export type EABCredentialStatus = 'ACTIVE' | 'REVOKED' | 'EXPIRED' | 'USED';

// =============================================================================
// Data Types
// =============================================================================

/**
 * EAB credential
 */
export interface EABCredential {
  /** Unique identifier */
  id: number;
  /** Key identifier for ACME binding */
  keyId: string;
  /** HMAC key for signing */
  hmacKey: string;
  /** Associated profile ID: a uint64 as a decimal string (protojson's encoding) */
  profileId: string;
  /** Tenant identifier */
  tenantId: string;
  /** Expiration timestamp */
  expiresAt: string;
  /** Credential status */
  status: EABCredentialStatus;
  /** Creation timestamp */
  createdAt: string;
  /** Last update timestamp */
  updatedAt: string;
}

/**
 * EAB credential summary (without sensitive HMAC key)
 */
export interface EABCredentialSummary {
  /** Unique identifier */
  id: number;
  /** Key identifier for ACME binding */
  keyId: string;
  /** Associated profile ID: a uint64 as a decimal string (protojson's encoding) */
  profileId: string;
  /** Tenant identifier */
  tenantId: string;
  /** Expiration timestamp */
  expiresAt: string;
  /** Credential status */
  status: EABCredentialStatus;
  /** Creation timestamp */
  createdAt: string;
  /** Last update timestamp */
  updatedAt: string;
}

// =============================================================================
// Request Types
// =============================================================================

/**
 * Create EAB credential request
 */
export interface CreateEABCredentialRequest {
  /**
   * Profile ID to associate with: a uint64 as a decimal string, so an ID
   * above 2^53 - 1 is never rounded (docs/eab/engineering.md)
   */
  profileId: string;
  /** Tenant identifier */
  tenantId: string;
  /** Expiration time in seconds (optional) */
  expiresInSeconds?: number;
}

/**
 * Get EAB credential request
 */
export interface GetEABCredentialRequest {
  /** Credential ID */
  id: number;
}

/**
 * Get EAB credential by key ID request
 */
export interface GetEABCredentialByKeyIdRequest {
  /** Key identifier */
  keyId: string;
}

/**
 * List EAB credentials request
 */
export interface ListEABCredentialsRequest {
  /**
   * Filter by profile ID, as the decimal string of a uint64: a JavaScript
   * number cannot hold every uint64 exactly. A value outside the uint64
   * range, or not all digits, is refused before any request is sent.
   */
  profileId?: string;
  /** Filter by tenant ID */
  tenantId?: string;
  /** Filter by status */
  status?: EABCredentialStatus;
  /** Page number (1-indexed) */
  page?: number;
  /** Items per page */
  pageSize?: number;
}

/**
 * Revoke EAB credential request
 */
export interface RevokeEABCredentialRequest {
  /** Credential ID */
  id: number;
}

/**
 * Validate EAB credential request
 */
export interface ValidateEABCredentialRequest {
  /** Key identifier */
  keyId: string;
  /** HMAC key */
  hmacKey: string;
}

/**
 * Delete EAB credential request
 */
export interface DeleteEABCredentialRequest {
  /** Credential ID */
  id: number;
}

/**
 * Get EAB QR code request
 */
export interface GetEABQRCodeRequest {
  /** Credential ID */
  id: number;
  /** QR code size in pixels (optional) */
  size?: number;
}

/**
 * Get enrollment URL request
 */
export interface GetEnrollmentURLRequest {
  /** Credential ID */
  id: number;
}

/**
 * Cleanup expired EAB credentials request
 */
export interface CleanupExpiredEABCredentialsRequest {
  /** Only clean up this tenant's credentials; every tenant when omitted */
  tenantId?: string;
}

// =============================================================================
// Response Types
// =============================================================================

/**
 * Operation status
 */
export interface EABStatus {
  /** Whether operation succeeded */
  success: boolean;
  /** Status message */
  message: string;
  /** Error details */
  error?: {
    code: string;
    message: string;
    metadata?: Record<string, string>;
  };
}

/**
 * Pagination info
 */
export interface EABPaginationInfo {
  /** Current page */
  page: number;
  /** Items per page */
  pageSize: number;
  /** Total items */
  totalItems: number;
  /** Total pages */
  totalPages: number;
}

/**
 * Create EAB credential response
 */
export interface CreateEABCredentialResponse {
  /** Operation status */
  status: EABStatus;
  /** Created credential (includes HMAC key only on creation) */
  credential?: EABCredential;
}

/**
 * Get EAB credential response
 */
export interface GetEABCredentialResponse {
  /** Credential (without HMAC key for security) */
  credential: EABCredentialSummary;
}

/**
 * Get EAB credential by key ID response
 */
export interface GetEABCredentialByKeyIdResponse {
  /** Credential (without HMAC key for security) */
  credential: EABCredentialSummary;
}

/**
 * List EAB credentials response
 */
export interface ListEABCredentialsResponse {
  /** Credentials (without HMAC keys) */
  credentials: EABCredentialSummary[];
  /** Pagination info */
  pagination: EABPaginationInfo;
}

/**
 * Revoke EAB credential response
 */
export interface RevokeEABCredentialResponse {
  /** Operation status */
  status: EABStatus;
}

/**
 * Validate EAB credential response
 */
export interface ValidateEABCredentialResponse {
  /** Whether the key ID and HMAC key match a usable credential */
  valid: boolean;
  /** The matched credential (without HMAC key) when valid */
  credential?: EABCredentialSummary;
  /** Why validation failed; empty when valid */
  errorMessage?: string;
  /** Server timestamp of the check */
  timestamp?: string;
}

/**
 * Delete EAB credential response
 */
export interface DeleteEABCredentialResponse {
  /** Operation status */
  status: EABStatus;
}

/**
 * Get EAB QR code response
 */
export interface GetEABQRCodeResponse {
  /** Base64-encoded QR code image */
  qrCode: string;
  /** Image MIME type (e.g., "image/png") */
  contentType: string;
  /** Server timestamp */
  timestamp?: string;
}

/**
 * Get enrollment URL response
 */
export interface GetEnrollmentURLResponse {
  /** Enrollment URL */
  url: string;
  /** Server timestamp */
  timestamp?: string;
}

/**
 * Mark EAB credential used response
 */
export interface MarkEABCredentialUsedResponse {
  /** Operation status */
  status?: EABStatus;
  /** Server timestamp */
  timestamp?: string;
}

/**
 * Cleanup expired EAB credentials response
 */
export interface CleanupExpiredEABCredentialsResponse {
  /** Number of credentials removed (protojson omits zero) */
  deletedCount?: number;
  /** Operation status */
  status?: EABStatus;
  /** Server timestamp */
  timestamp?: string;
}
