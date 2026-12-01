/**
 * Container registry service: tag listing and manifest deletion over the
 * OCI distribution surface (/v2), and the registry status endpoint.
 */

import type { ApiClient } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse } from '../types/api.js';
import { BaseService } from './base-service.js';

/** Registry health, as the daemon's RegistryHealthStatus enum. */
export enum RegistryHealth {
  Unspecified = 0,
  Healthy = 1,
  Degraded = 2,
  Unhealthy = 3,
}

/** One component's health inside a registry status response. */
export interface RegistryComponentHealth {
  Name?: string;
  Status?: RegistryHealth;
  Message?: string;
}

/** Response of GET /v1/compute/images/status. */
export interface RegistryStatus {
  Health: RegistryHealth;
  Version?: string;
  Storage?: Record<string, unknown> | null;
  ReadOnly?: boolean;
  Components?: RegistryComponentHealth[] | null;
  StartedAt?: string;
  Timestamp?: string;
}

/** Response of GET /v2/{name}/tags/list. */
export interface RegistryTagList {
  name: string;
  tags: string[];
}

/** One image of GET /v1/compute/images (snake_case, as the REST handler writes it). */
export interface RegistryImageSummary {
  repository: string;
  tag: string;
  digest?: string;
  media_type?: string;
  size: number;
  layers: number;
  annotations?: Record<string, string> | null;
  created_at?: string;
  updated_at?: string;
}

/** Response of GET /v1/compute/images. */
export interface RegistryImageList {
  images: RegistryImageSummary[];
  total: number;
}

/** Query of GET /v1/compute/images; the server defaults limit to 200. */
export interface ListImagesOptions {
  repository?: string;
  limit?: number;
  offset?: number;
}

/** The artifact inside an inspect response (the Go struct, no json tags). */
export interface RegistryArtifact {
  ID?: string;
  Repository: string;
  Tag: string;
  Digest?: string;
  Size?: number;
  Labels?: Record<string, string> | null;
  Annotations?: Record<string, string> | null;
  OS?: string;
  Architecture?: string;
  Author?: string;
  [key: string]: unknown;
}

/** One signature of an inspected artifact. */
export interface RegistryArtifactSignature {
  KeyID?: string;
  Algorithm?: string;
  /** Base64 signature bytes. */
  Signature?: string;
  SignedAt?: string;
  Signer?: string;
}

/** The vulnerability scan of an inspected artifact. */
export interface RegistryScanResult {
  Scanner?: string;
  ScannedAt?: string;
  Vulnerabilities?: Array<Record<string, unknown>> | null;
  LowCount?: number;
  MediumCount?: number;
  HighCount?: number;
  CriticalCount?: number;
}

/** Response of GET /v1/compute/images/{repository}:{tag} (the Go struct, no json tags). */
export interface RegistryArtifactDetail {
  Artifact?: RegistryArtifact | null;
  Signatures?: RegistryArtifactSignature[] | null;
  ScanResult?: RegistryScanResult | null;
  Tags?: string[] | null;
}

/** OCI distribution base path. */
const OCI_BASE = '/v2';

/**
 * Service for the container registry.
 */
export class RegistryService extends BaseService {
  constructor(client: Transport | ApiClient) {
    super(client, '/v1/compute/images');
  }

  /**
   * Encode a repository name. Names may hold slashes (`team/app`): each
   * segment is encoded on its own and the slashes are kept.
   */
  private encodeRepository(name: string): string {
    return name
      .split('/')
      .map((segment) => this.encodePathSegment(segment))
      .join('/');
  }

  /**
   * List the tags of a repository.
   *
   * @param name - Repository name
   */
  async listTags(name: string): Promise<ApiResponse<RegistryTagList>> {
    return this.client.get<RegistryTagList>(
      `${OCI_BASE}/${this.encodeRepository(name)}/tags/list`,
      { rootRelative: true }
    );
  }

  /**
   * Delete a manifest by tag or digest.
   *
   * @param name - Repository name
   * @param reference - Tag or digest
   */
  async deleteManifest(name: string, reference: string): Promise<ApiResponse<undefined>> {
    return this.client.delete<undefined>(
      `${OCI_BASE}/${this.encodeRepository(name)}/manifests/${this.encodePathSegment(reference)}`,
      { rootRelative: true }
    );
  }

  /**
   * Get the registry status.
   */
  async getStatus(): Promise<ApiResponse<RegistryStatus>> {
    return this.client.get<RegistryStatus>(this.buildUrl('/status'));
  }

  /**
   * List the stored images, optionally of one repository.
   *
   * @param options - repository, limit and offset query keys
   */
  async listImages(options: ListImagesOptions = {}): Promise<ApiResponse<RegistryImageList>> {
    const filters: Record<string, string | number> = {};
    if (options.repository) {
      filters.repository = options.repository;
    }
    if (options.limit !== undefined) {
      filters.limit = options.limit;
    }
    if (options.offset !== undefined) {
      filters.offset = options.offset;
    }
    return this.client.get<RegistryImageList>(this.buildUrl('', { filters }));
  }

  /**
   * Inspect one image: its artifact, signatures, scan result and tags.
   *
   * @param repository - Repository name
   * @param tag - Tag
   */
  async inspectImage(repository: string, tag: string): Promise<ApiResponse<RegistryArtifactDetail>> {
    return this.client.get<RegistryArtifactDetail>(
      this.buildUrl(`/${this.encodeRepository(repository)}:${this.encodePathSegment(tag)}`)
    );
  }
}
