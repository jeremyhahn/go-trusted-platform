'use client';

import * as React from 'react';
import {
  RegistryService,
  usePlatformClient,
  type RegistryArtifactDetail,
  type RegistryImageSummary,
} from 'trusted-platform-sdk';

export type { RegistryArtifactDetail, RegistryImageSummary };

/** Which reads useRegistry may send; a read whose op is off is never fetched. */
export interface UseRegistryOptions {
  /** Read GET /compute/images/status on mount (default true). */
  statusEnabled?: boolean;
  /** Read GET /compute/images on mount (default false). */
  imagesEnabled?: boolean;
}

/** One page of the image list; the server defaults limit to 200. */
/** REGISTRY_IMAGE_PAGE is the Images card page size, for the mount read and the page controls. */
export const REGISTRY_IMAGE_PAGE = 50;

export interface RegistryImageRange {
  limit?: number;
  offset?: number;
}

/** The inspected image: its reference and detail or the refusal. */
export interface RegistryInspection {
  repository: string;
  tag: string;
  detail: RegistryArtifactDetail | null;
  error: string | null;
  isLoading: boolean;
}

/** Registry health, as the daemon's RegistryHealthStatus enum. */
export type RegistryHealthCode = 0 | 1 | 2 | 3;

export interface RegistryComponent {
  Name?: string;
  Status?: RegistryHealthCode;
  Message?: string;
}

/** GET /api/v1/compute/images/status (the Go struct, no json tags). */
export interface RegistryStatus {
  Health: RegistryHealthCode;
  Version?: string;
  ReadOnly?: boolean;
  Components?: RegistryComponent[] | null;
  StartedAt?: string;
  Timestamp?: string;
}

export interface RegistryTags {
  name: string;
  tags: string[];
}

/**
 * GET /api/v1/compute/images/{repository}:{tag}: the Go struct
 * RegistryArtifactDetail, which has no json tags (capitalized keys).
 */
export interface RegistryImageDetail {
  Artifact?: {
    ID?: string;
    Repository?: string;
    Tag?: string;
    Digest?: string;
    Size?: number;
    Manifest?: {
      Digest?: string;
      MediaType?: string;
      Size?: number;
      ConfigDigest?: string;
      Layers?: Array<{
        Digest?: string;
        Size?: number;
        MediaType?: string;
        Annotations?: Record<string, string>;
      }> | null;
      Annotations?: Record<string, string>;
    } | null;
    Labels?: Record<string, string>;
    OS?: string;
    Architecture?: string;
    Author?: string;
    CreatedAt?: string;
    PushedAt?: string;
    PullCount?: number;
  } | null;
  Signatures?: Array<{
    KeyID?: string;
    Algorithm?: string;
    Signer?: string;
    SignedAt?: string;
  }> | null;
  ScanResult?: {
    Scanner?: string;
    ScannedAt?: string;
    LowCount?: number;
    MediumCount?: number;
    HighCount?: number;
    CriticalCount?: number;
  } | null;
  Tags?: string[] | null;
}

export interface UseRegistryResult {
  status: RegistryStatus | null;
  statusError: string | null;
  isStatusLoading: boolean;
  refetchStatus: () => Promise<void>;
  /** Tags of the last listed repository, null before the first list. */
  tags: RegistryTags | null;
  tagsError: string | null;
  isTagsLoading: boolean;
  listTags: (name: string) => Promise<void>;
  /** Delete a manifest by tag or digest; resolves once the tag list is reloaded. */
  deleteManifest: (name: string, reference: string) => Promise<void>;
  /** Inspect a tag; rejects with the server's refusal. Holds no state. */
  inspect: (name: string, tag: string) => Promise<RegistryImageDetail>;
  /** Images of the last list, null before the first list. */
  images: RegistryImageSummary[] | null;
  imagesError: string | null;
  isImagesLoading: boolean;
  /** List images, of one repository when given, one page when range is given. */
  listImages: (repository?: string, range?: RegistryImageRange) => Promise<void>;
  /** The last inspected image, null before the first inspect. */
  inspection: RegistryInspection | null;
  inspectImage: (repository: string, tag: string) => Promise<void>;
}

/** Encode a repository name segment by segment, keeping its slashes. */
export function encodeRepository(name: string): string {
  return name.split('/').map(encodeURIComponent).join('/');
}

/** apiFailure turns an SDK refusal into the hook's Error, keeping the HTTP status. */
function apiFailure(error: { status?: number; message: string }): Error {
  return new Error(error.status !== undefined ? `HTTP ${error.status}: ${error.message}` : error.message);
}

/**
 * useRegistry reads the container registry through the SDK RegistryService:
 * its status and image inspection from the daemon's REST surface, and tags and manifest deletes
 * from the OCI distribution surface (/v2) at the host root (rootRelative).
 */
export function useRegistry(options: UseRegistryOptions = {}): UseRegistryResult {
  const { statusEnabled = true, imagesEnabled = false } = options;
  const client = usePlatformClient();
  const registry = React.useMemo(() => new RegistryService(client.getApiClient()), [client]);

  const [status, setStatus] = React.useState<RegistryStatus | null>(null);
  const [statusError, setStatusError] = React.useState<string | null>(null);
  // Loading until the first status read settles; a read that is off never loads.
  const [statusLoadingState, setStatusLoading] = React.useState(true);
  const isStatusLoading = statusEnabled && statusLoadingState;
  const [tags, setTags] = React.useState<RegistryTags | null>(null);
  const [tagsError, setTagsError] = React.useState<string | null>(null);
  const [isTagsLoading, setTagsLoading] = React.useState(false);
  const [images, setImages] = React.useState<RegistryImageSummary[] | null>(null);
  const [imagesError, setImagesError] = React.useState<string | null>(null);
  const [isImagesLoading, setImagesLoading] = React.useState(false);
  const [inspection, setInspection] = React.useState<RegistryInspection | null>(null);

  const readImages = React.useCallback(
    async (repository?: string, range: RegistryImageRange = {}): Promise<RegistryImageSummary[]> => {
      const name = repository?.trim();
      const res = await registry.listImages(name ? { ...range, repository: name } : { ...range });
      if (res.error) {
        throw apiFailure(res.error);
      }
      return res.data?.images ?? [];
    },
    [registry]
  );

  // Every image list read (the mount read and each listImages call) takes the
  // next generation; only the newest read may set images, error or loading,
  // so a slow older answer never replaces the list a newer request asked for.
  const imagesGeneration = React.useRef(0);
  const inspectGeneration = React.useRef(0);
  // The last image list query (mount read or listImages) and the last inspect
  // target: a delete reads the same list again and clears its own inspection.
  const lastImageQuery = React.useRef<{ repository?: string; range: RegistryImageRange }>({
    range: { limit: REGISTRY_IMAGE_PAGE, offset: 0 },
  });
  const lastInspectTarget = React.useRef<{ repository: string; tag: string } | null>(null);

  const listImages = React.useCallback(
    async (repository?: string, range: RegistryImageRange = {}) => {
      lastImageQuery.current = { repository, range };
      const generation = ++imagesGeneration.current;
      setImagesLoading(true);
      setImagesError(null);
      try {
        const list = await readImages(repository, range);
        if (generation === imagesGeneration.current) setImages(list);
      } catch (e: unknown) {
        if (generation === imagesGeneration.current) {
          setImages(null);
          setImagesError(e instanceof Error ? e.message : String(e));
        }
      } finally {
        if (generation === imagesGeneration.current) setImagesLoading(false);
      }
    },
    [readImages]
  );

  const inspectImage = React.useCallback(
    async (repository: string, tag: string) => {
      // Only the newest inspect sets the panel: an earlier one answering last
      // must not replace the image the user picked after it.
      const generation = ++inspectGeneration.current;
      lastInspectTarget.current = { repository, tag };
      setInspection({ repository, tag, detail: null, error: null, isLoading: true });
      let next: RegistryInspection;
      try {
        const res = await registry.inspectImage(repository, tag);
        next = res.error
          ? { repository, tag, detail: null, error: apiFailure(res.error).message, isLoading: false }
          : { repository, tag, detail: res.data ?? null, error: null, isLoading: false };
      } catch (e: unknown) {
        next = { repository, tag, detail: null, error: e instanceof Error ? e.message : String(e), isLoading: false };
      }
      if (generation === inspectGeneration.current) setInspection(next);
    },
    [registry]
  );

  const readStatus = React.useCallback(async (): Promise<RegistryStatus> => {
    const res = await registry.getStatus();
    if (res.error) {
      throw apiFailure(res.error);
    }
    const data = res.data;
    if (!data) {
      throw new Error('registry status: empty response');
    }
    return {
      Health: data.Health as number as RegistryHealthCode,
      Version: data.Version,
      ReadOnly: data.ReadOnly,
      Components: data.Components as RegistryComponent[] | null | undefined,
      StartedAt: data.StartedAt,
      Timestamp: data.Timestamp,
    };
  }, [registry]);

  const refetchStatus = React.useCallback(async () => {
    setStatusLoading(true);
    setStatusError(null);
    try {
      setStatus(await readStatus());
    } catch (e: unknown) {
      setStatusError(e instanceof Error ? e.message : String(e));
    } finally {
      setStatusLoading(false);
    }
  }, [readStatus]);

  const listTags = React.useCallback(
    async (name: string) => {
      setTagsLoading(true);
      setTagsError(null);
      try {
        const res = await registry.listTags(name);
        if (res.error) {
          setTags(null);
          setTagsError(apiFailure(res.error).message);
          return;
        }
        setTags({ name: res.data?.name ?? name, tags: res.data?.tags ?? [] });
      } catch (e: unknown) {
        setTags(null);
        setTagsError(e instanceof Error ? e.message : String(e));
      } finally {
        setTagsLoading(false);
      }
    },
    [registry]
  );

  const deleteManifest = React.useCallback(
    async (name: string, reference: string) => {
      const res = await registry.deleteManifest(name, reference);
      if (res.error) {
        throw apiFailure(res.error);
      }
      // The deleted tag must not stay in the detail panel: drop its inspection
      // (and any inspect of it still in flight).
      const target = lastInspectTarget.current;
      if (target && target.repository === name && target.tag === reference) {
        inspectGeneration.current++;
        lastInspectTarget.current = null;
        setInspection(null);
      }
      await listTags(name);
      // Read the same image list again so the deleted row leaves the Images
      // card; listImages takes a new generation, so an older answer still loses.
      if (imagesEnabled) {
        const query = lastImageQuery.current;
        await listImages(query.repository, query.range);
      }
    },
    [registry, listTags, listImages, imagesEnabled]
  );

  const inspect = React.useCallback(
    async (name: string, tag: string): Promise<RegistryImageDetail> => {
      const res = await registry.inspect(name, tag);
      if (res.error) {
        throw apiFailure(res.error);
      }
      if (!res.data) {
        throw new Error('registry inspect: empty response');
      }
      return res.data as RegistryImageDetail;
    },
    [registry]
  );

  React.useEffect(() => {
    if (!statusEnabled) return;
    let live = true;
    readStatus()
      .then(
        (data) => {
          if (live) setStatus(data);
        },
        (e: unknown) => {
          if (live) setStatusError(e instanceof Error ? e.message : String(e));
        }
      )
      .finally(() => {
        if (live) setStatusLoading(false);
      });
    return () => {
      live = false;
    };
  }, [readStatus, statusEnabled]);

  React.useEffect(() => {
    if (!imagesEnabled) return;
    let live = true;
    const generation = ++imagesGeneration.current;
    const current = () => live && generation === imagesGeneration.current;
    setImagesLoading(true);
    const range: RegistryImageRange = { limit: REGISTRY_IMAGE_PAGE, offset: 0 };
    lastImageQuery.current = { range };
    readImages(undefined, range)
      .then(
        (list) => {
          if (current()) {
            setImagesError(null);
            setImages(list);
          }
        },
        (e: unknown) => {
          if (current()) {
            setImages(null);
            setImagesError(e instanceof Error ? e.message : String(e));
          }
        }
      )
      .finally(() => {
        if (current()) setImagesLoading(false);
      });
    return () => {
      if (current()) setImagesLoading(false);
      live = false;
    };
  }, [imagesEnabled, readImages]);

  return {
    status,
    statusError,
    isStatusLoading,
    refetchStatus,
    tags,
    tagsError,
    isTagsLoading,
    listTags,
    deleteManifest,
    inspect,
    images,
    imagesError,
    isImagesLoading,
    listImages,
    inspection,
    inspectImage,
  };
}
