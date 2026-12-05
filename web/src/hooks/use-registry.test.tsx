import { act, cleanup, renderHook, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ReactNode } from 'react';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import { useRegistry } from './use-registry';

// #2063: useRegistry reads the registry status, lists tags and deletes
// manifests through the SDK RegistryService: status from the REST surface,
// tags and manifests from the OCI surface at the host root.

const STATUS = 'GET /api/v1/compute/images/status';
const IMAGES_PATH = '/api/v1/compute/images';
const TAGS = 'GET /v2/team/app/tags/list';

const statusAnswer = ok({
  Health: 1,
  Version: '3.0.0',
  ReadOnly: false,
  Components: [],
  StartedAt: '2026-11-20T00:00:00Z',
  Timestamp: '2026-11-21T00:00:00Z',
});

const tagsAnswer: Answer = { status: 200, body: { name: 'team/app', tags: ['v1', 'v2'] } };

function renderRegistry() {
  return renderHook(() => useRegistry(), {
    wrapper: ({ children }: { children: ReactNode }) => withControlPlane(children),
  });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const IMAGES = 'GET /api/v1/compute/images';
const INSPECT = 'GET /api/v1/compute/images/team/app:v1';

describe('useRegistry gated reads, image list and inspect', () => {
  it('sends no status read and is not loading when statusEnabled is false', async () => {
    const sent = stubControlPlane({ [STATUS]: statusAnswer });
    const { result } = renderHook(() => useRegistry({ statusEnabled: false }), {
      wrapper: ({ children }: { children: ReactNode }) => withControlPlane(children),
    });

    expect(result.current.isStatusLoading).toBe(false);
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(sent.some((r) => r.path === '/api/v1/compute/images/status')).toBe(false);
  });

  it('lists images on mount when imagesEnabled, and inspects one', async () => {
    const sent = stubControlPlane({
      [STATUS]: statusAnswer,
      [IMAGES]: ok({ images: [{ repository: 'team/app', tag: 'v1', size: 1, layers: 1 }], total: 1 }),
      [INSPECT]: ok({ Artifact: { Repository: 'team/app', Tag: 'v1' }, Tags: ['v1', 'latest'] }),
    });
    const { result } = renderHook(() => useRegistry({ imagesEnabled: true }), {
      wrapper: ({ children }: { children: ReactNode }) => withControlPlane(children),
    });

    await waitFor(() => expect(result.current.images?.[0]?.repository).toBe('team/app'));
    await act(() => result.current.inspectImage('team/app', 'v1'));

    expect(sent.some((r) => `${r.method} ${r.path}` === INSPECT)).toBe(true);
    expect(result.current.inspection?.detail?.Tags).toEqual(['v1', 'latest']);
    expect(result.current.inspection?.error).toBeNull();
  });

  it('keeps a refused inspect as the inspection error', async () => {
    stubControlPlane({ [STATUS]: statusAnswer, [INSPECT]: refused(404, 'artifact not found') });
    const { result } = renderRegistry();

    await act(() => result.current.inspectImage('team/app', 'v1'));

    expect(result.current.inspection?.error).toBe('HTTP 404: artifact not found');
    expect(result.current.inspection?.detail).toBeNull();
  });

  it('shows a refused image list as imagesError', async () => {
    stubControlPlane({ [STATUS]: statusAnswer, [IMAGES]: refused(500, 'registry down') });
    const { result } = renderRegistry();

    await act(() => result.current.listImages('team/app', { limit: 10, offset: 0 }));

    expect(result.current.imagesError).toBe('HTTP 500: registry down');
    expect(result.current.images).toBeNull();
  });

  it('keeps a newer filtered list when the slow mount list answers last', async () => {
    stubControlPlane({
      [STATUS]: statusAnswer,
      [IMAGES]: ok({ images: [{ repository: 'team/other', tag: 'v2', size: 1, layers: 1 }], total: 1 }),
    });
    const inner = globalThis.fetch;
    let release: () => void = () => {};
    const held = new Promise<void>((r) => {
      release = r;
    });
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.pathname === IMAGES_PATH && !url.searchParams.has('repository')) {
        await held;
        const answer = { images: [{ repository: 'team/app', tag: 'v1', size: 1, layers: 1 }], total: 1 };
        return new Response(JSON.stringify(answer), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return inner(input, init);
    });
    const { result } = renderHook(() => useRegistry({ imagesEnabled: true }), {
      wrapper: ({ children }: { children: ReactNode }) => withControlPlane(children),
    });

    await act(() => result.current.listImages('team/other', { limit: 50, offset: 0 }));
    expect(result.current.images?.[0]?.repository).toBe('team/other');

    await act(async () => {
      release();
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(result.current.images?.[0]?.repository).toBe('team/other');
  });

  it('keeps the latest inspect when an earlier inspect answers last', async () => {
    stubControlPlane({
      [STATUS]: statusAnswer,
      'GET /api/v1/compute/images/team/app:v2': ok({ Artifact: { Repository: 'team/app', Tag: 'v2' }, Tags: ['v2'] }),
    });
    const inner = globalThis.fetch;
    let release: () => void = () => {};
    const held = new Promise<void>((r) => {
      release = r;
    });
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.pathname === '/api/v1/compute/images/team/app:v1') {
        await held;
        const answer = { Artifact: { Repository: 'team/app', Tag: 'v1' }, Tags: ['v1'] };
        return new Response(JSON.stringify(answer), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return inner(input, init);
    });
    const { result } = renderRegistry();

    let first: Promise<void> = Promise.resolve();
    act(() => {
      first = result.current.inspectImage('team/app', 'v1');
    });
    await act(() => result.current.inspectImage('team/app', 'v2'));
    expect(result.current.inspection?.tag).toBe('v2');

    await act(async () => {
      release();
      await first;
    });
    expect(result.current.inspection?.repository).toBe('team/app');
    expect(result.current.inspection?.tag).toBe('v2');
    expect(result.current.inspection?.detail?.Tags).toEqual(['v2']);
  });
});

describe('useRegistry', () => {
  it('reads the status through GET /compute/images/status', async () => {
    const sent = stubControlPlane({ [STATUS]: statusAnswer });
    const { result } = renderRegistry();

    await waitFor(() => expect(result.current.status?.Health).toBe(1));
    expect(result.current.status?.Version).toBe('3.0.0');
    expect(result.current.isStatusLoading).toBe(false);
    expect(sent).toContainEqual({ method: 'GET', path: '/api/v1/compute/images/status', body: undefined });
  });

  it('shows a refused status as statusError', async () => {
    stubControlPlane({ [STATUS]: refused(403, 'forbidden') });
    const { result } = renderRegistry();

    await waitFor(() => expect(result.current.statusError).toBe('HTTP 403: forbidden'));
    expect(result.current.status).toBeNull();
  });

  it('lists tags through GET /v2/{name}/tags/list at the host root', async () => {
    const sent = stubControlPlane({ [STATUS]: statusAnswer, [TAGS]: tagsAnswer });
    const { result } = renderRegistry();
    await waitFor(() => expect(result.current.isStatusLoading).toBe(false));

    await act(() => result.current.listTags('team/app'));

    expect(sent).toContainEqual({ method: 'GET', path: '/v2/team/app/tags/list', body: undefined });
    expect(result.current.tagsError).toBeNull();
    expect(result.current.tags).toEqual({ name: 'team/app', tags: ['v1', 'v2'] });
  });

  it('deletes a manifest, then lists the tags again', async () => {
    const sent = stubControlPlane({
      [STATUS]: statusAnswer,
      [TAGS]: tagsAnswer,
      'DELETE /v2/team/app/manifests/v1': { status: 202, body: {} },
    });
    const { result } = renderRegistry();
    await waitFor(() => expect(result.current.isStatusLoading).toBe(false));

    await act(() => result.current.deleteManifest('team/app', 'v1'));

    const del = sent.findIndex((r) => r.method === 'DELETE' && r.path === '/v2/team/app/manifests/v1');
    expect(del).toBeGreaterThanOrEqual(0);
    expect(sent[del]).toEqual({ method: 'DELETE', path: '/v2/team/app/manifests/v1', body: undefined });
    expect(sent.slice(del + 1)).toContainEqual({ method: 'GET', path: '/v2/team/app/tags/list', body: undefined });
    expect(result.current.tags).toEqual({ name: 'team/app', tags: ['v1', 'v2'] });
  });

  it('rejects a refused delete with the HTTP status', async () => {
    const sent = stubControlPlane({
      [STATUS]: statusAnswer,
      [TAGS]: tagsAnswer,
      'DELETE /v2/team/app/manifests/v9': refused(404, 'manifest unknown'),
    });
    const { result } = renderRegistry();
    await waitFor(() => expect(result.current.isStatusLoading).toBe(false));

    await act(async () => {
      await expect(result.current.deleteManifest('team/app', 'v9')).rejects.toThrow('HTTP 404: manifest unknown');
    });

    expect(sent).toContainEqual({ method: 'DELETE', path: '/v2/team/app/manifests/v9', body: undefined });
    expect(sent.some((r) => r.method === 'GET' && r.path === '/v2/team/app/tags/list')).toBe(false);
  });
});
