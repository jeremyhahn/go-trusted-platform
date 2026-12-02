import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import RegistryPage from './page';

// The registry page drives the real SDK client through the stubbed fetch
// (#2063, epic #1665): it lists images (GET /compute/images), inspects one
// (GET /compute/images/{repository}:{tag}) and shows its signatures, scan
// result and tags; the status card, the tag list and the manifest Delete are
// each gated on the server's capabilities listing, and a read whose op is
// off is never sent.

const LIST_OP = 'GET /api/v1/compute/images';
const INSPECT_OP = 'GET /api/v1/compute/images/{repository:.+}';
const STATUS_OP = 'GET /api/v1/compute/images/status';
const TAGS_OP = 'GET /v2/{name:.+}/tags/list';
const DELETE_OP = 'DELETE /v2/{name:.+}/manifests/{reference}';
const CAPS_PATH = 'GET /api/v1/capabilities';

const REGISTRY_OPS = [LIST_OP, INSPECT_OP, STATUS_OP, TAGS_OP, DELETE_OP];

const LIST_PATH = 'GET /api/v1/compute/images';
const INSPECT_PATH = 'GET /api/v1/compute/images/team/app:v1';
const STATUS_PATH = 'GET /api/v1/compute/images/status';
const TAGS_PATH = 'GET /v2/team/app/tags/list';
const DELETE_PATH = 'DELETE /v2/team/app/manifests/v1';

const REASON = 'not-configured: registry';

// The server's capabilities listing: every registry op enabled except those in off.
function caps(off: string[] = []): Answer {
  const capabilities = REGISTRY_OPS.map((op) =>
    off.includes(op) ? { op, kind: 'route', enabled: false, reason: REASON } : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const DIGEST = 'sha256:0123456789abcdef';

const images = ok({
  images: [
    { repository: 'team/app', tag: 'v1', digest: DIGEST, media_type: 'application/vnd.oci.image.manifest.v1+json', size: 2048, layers: 2 },
  ],
  total: 1,
});

const detail = ok({
  Artifact: { Repository: 'team/app', Tag: 'v1', Digest: DIGEST, Size: 2048 },
  Signatures: [{ KeyID: 'key-1', Algorithm: 'ECDSA_P256', Signer: 'release-signer' }],
  ScanResult: { Scanner: 'trivy', LowCount: 1, MediumCount: 2, HighCount: 3, CriticalCount: 0 },
  Tags: ['v1', 'latest'],
});

const status = ok({ Health: 1, Version: '2.0.0', ReadOnly: false, Components: [] });

function allRoutes(off: string[] = []): Record<string, Answer> {
  return {
    [CAPS_PATH]: caps(off),
    [LIST_PATH]: images,
    [INSPECT_PATH]: detail,
    [STATUS_PATH]: status,
    [TAGS_PATH]: ok({ name: 'team/app', tags: ['v1'] }),
    [DELETE_PATH]: ok(null),
  };
}

function renderPage() {
  render(withControlPlane(<RegistryPage />));
}

async function click(button: HTMLElement) {
  await act(async () => {
    fireEvent.click(button);
  });
}

function sentTo(sent: { method: string; path: string }[], key: string): boolean {
  return sent.some((r) => `${r.method} ${r.path}` === key);
}

// expectGatedOff waits for a gated control to read as disabled with the reason.
async function expectGatedOff(get: () => HTMLElement) {
  await waitFor(() => {
    const el = get();
    expect(el.getAttribute('data-capability-enabled')).toBe('false');
    expect(el.getAttribute('title')).toBe(REASON);
    if (el instanceof HTMLButtonElement) expect(el.disabled).toBe(true);
  });
}

async function listTeamAppTags() {
  fireEvent.change(screen.getByLabelText('Repository'), { target: { value: 'team/app' } });
  await waitFor(() =>
    expect(screen.getByRole('button', { name: 'List tags' }).getAttribute('data-capability-enabled')).toBe('true'),
  );
  await click(screen.getByRole('button', { name: 'List tags' }));
}

describe('RegistryPage', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('lists images from GET /compute/images with repository, tag, digest and size', async () => {
    const sent = stubControlPlane(allRoutes());
    renderPage();

    const table = await screen.findByTestId('registry-images');
    await waitFor(() => expect(within(table).getByText('team/app')).toBeTruthy());
    expect(within(table).getByText('v1')).toBeTruthy();
    expect(within(table).getByText(DIGEST)).toBeTruthy();
    expect(within(table).getByText('2048 B')).toBeTruthy();
    expect(sentTo(sent, LIST_PATH)).toBe(true);
  });

  it('filters the image list by repository', async () => {
    const sent = stubControlPlane(allRoutes());
    renderPage();

    await screen.findByText(DIGEST);
    fireEvent.change(screen.getByLabelText('Repository filter'), { target: { value: 'team/app' } });
    await click(screen.getByRole('button', { name: 'Filter' }));

    await waitFor(() => expect(sent.filter((r) => `${r.method} ${r.path}` === LIST_PATH).length).toBe(2));
  });

  it('keeps Previous after an empty page at an exact multiple of the page size', async () => {
    stubControlPlane(allRoutes());
    const inner = globalThis.fetch;
    const fullPage = Array.from({ length: 50 }, (_, i) => ({
      repository: 'team/app',
      tag: `v${i}`,
      digest: `${DIGEST}${i}`,
      size: 1,
      layers: 1,
    }));
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (`${(init?.method ?? 'GET').toUpperCase()} ${url.pathname}` === LIST_PATH) {
        const body =
          url.searchParams.get('offset') === '50' ? { images: [], total: 50 } : { images: fullPage, total: 50 };
        return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return inner(input, init);
    });
    renderPage();

    await screen.findByText('v49');
    const next = screen.getByRole('button', { name: 'Next' });
    await waitFor(() => expect(next.getAttribute('data-capability-enabled')).toBe('true'));
    await click(next);

    await screen.findByText('No images.');
    const previous = screen.getByRole('button', { name: 'Previous' }) as HTMLButtonElement;
    expect(previous.disabled).toBe(false);
    await click(previous);

    await screen.findByText('v0');
  });

  it('pages with the submitted repository, not the unsubmitted filter text', async () => {
    stubControlPlane(allRoutes());
    const inner = globalThis.fetch;
    const fullPage = Array.from({ length: 50 }, (_, i) => ({
      repository: 'team/app',
      tag: `v${i}`,
      digest: `${DIGEST}${i}`,
      size: 1,
      layers: 1,
    }));
    const lists: URLSearchParams[] = [];
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (`${(init?.method ?? 'GET').toUpperCase()} ${url.pathname}` === LIST_PATH) {
        lists.push(url.searchParams);
        const body =
          url.searchParams.get('offset') === '50' ? { images: [], total: 50 } : { images: fullPage, total: 50 };
        return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return inner(input, init);
    });
    renderPage();

    await screen.findByText('v49');
    fireEvent.change(screen.getByLabelText('Repository filter'), { target: { value: 'team/app' } });
    await click(screen.getByRole('button', { name: 'Filter' }));
    await waitFor(() => expect(lists.some((p) => p.get('repository') === 'team/app')).toBe(true));
    const next = screen.getByRole('button', { name: 'Next' });
    await waitFor(() => expect(next.getAttribute('data-capability-enabled')).toBe('true'));

    fireEvent.change(screen.getByLabelText('Repository filter'), { target: { value: 'team/other' } });
    await click(next);

    await screen.findByText('No images.');
    const last = lists[lists.length - 1];
    expect(last.get('repository')).toBe('team/app');
    expect(last.get('offset')).toBe('50');
    expect(lists.some((p) => p.get('repository') === 'team/other')).toBe(false);
  });

  it('inspects an image and shows its signatures, scan result and tags', async () => {
    const sent = stubControlPlane(allRoutes());
    renderPage();

    const inspect = await screen.findByRole('button', { name: 'Inspect team/app:v1' });
    await waitFor(() => expect(inspect.getAttribute('data-capability-enabled')).toBe('true'));
    await click(inspect);

    const panel = await screen.findByTestId('registry-image-detail');
    expect(sentTo(sent, INSPECT_PATH)).toBe(true);
    await waitFor(() => expect(within(panel).getByText('latest')).toBeTruthy());
    expect(within(panel).getByText('release-signer')).toBeTruthy();
    expect(within(panel).getByText('key-1')).toBeTruthy();
    expect(within(panel).getByText('trivy')).toBeTruthy();
    expect(within(panel).getByTestId('scan-high').textContent).toBe('3');
  });

  it("shows the server's reason when the inspect is refused", async () => {
    stubControlPlane({ ...allRoutes(), [INSPECT_PATH]: refused(404, 'artifact not found') });
    renderPage();

    const inspect = await screen.findByRole('button', { name: 'Inspect team/app:v1' });
    await waitFor(() => expect(inspect.getAttribute('data-capability-enabled')).toBe('true'));
    await click(inspect);

    const panel = await screen.findByTestId('registry-image-detail');
    await waitFor(() => expect(within(panel).getByText(/artifact not found/)).toBeTruthy());
  });

  it('withholds the image list and inspect when their ops are off and sends no read', async () => {
    const sent = stubControlPlane(allRoutes([LIST_OP, INSPECT_OP]));
    renderPage();

    await expectGatedOff(() => screen.getByRole('button', { name: 'Filter' }));
    await expectGatedOff(() => screen.getByTestId('registry-images'));
    expect(sentTo(sent, LIST_PATH)).toBe(false);
    expect(sentTo(sent, INSPECT_PATH)).toBe(false);
  });

  it('shows the registry status when its op is on', async () => {
    stubControlPlane(allRoutes());
    renderPage();

    const card = await screen.findByTestId('registry-status');
    await waitFor(() => expect(within(card).getByText('2.0.0')).toBeTruthy());
    expect(within(card).getByText('Healthy')).toBeTruthy();
  });

  it('disables the status card and Refresh when the status op is off and never reads status', async () => {
    const sent = stubControlPlane(allRoutes([STATUS_OP]));
    renderPage();

    await expectGatedOff(() => screen.getByTestId('registry-status'));
    await expectGatedOff(() => screen.getByRole('button', { name: 'Refresh' }));
    await click(screen.getByRole('button', { name: 'Refresh' }));
    expect(sentTo(sent, STATUS_PATH)).toBe(false);
  });

  it('disables List tags when the tag list op is off and sends no tag list', async () => {
    const sent = stubControlPlane(allRoutes([TAGS_OP]));
    renderPage();

    fireEvent.change(screen.getByLabelText('Repository'), { target: { value: 'team/app' } });
    await expectGatedOff(() => screen.getByRole('button', { name: 'List tags' }));
    await click(screen.getByRole('button', { name: 'List tags' }));
    expect(sentTo(sent, TAGS_PATH)).toBe(false);
  });

  it('deletes a manifest through DELETE /v2/{name}/manifests/{reference} after the confirm', async () => {
    const sent = stubControlPlane(allRoutes());
    renderPage();

    await screen.findByText('Read-write');
    await listTeamAppTags();
    const del = await screen.findByRole('button', { name: 'Delete v1' });
    await waitFor(() => expect(del.getAttribute('data-capability-enabled')).toBe('true'));
    expect((del as HTMLButtonElement).disabled).toBe(false);
    await click(del);
    await click(screen.getByRole('button', { name: 'Delete' }));

    await waitFor(() => expect(sentTo(sent, DELETE_PATH)).toBe(true));
  });

  it('disables Delete with the reason when the manifest delete op is off', async () => {
    const sent = stubControlPlane(allRoutes([DELETE_OP]));
    renderPage();

    await listTeamAppTags();
    await screen.findByRole('button', { name: 'Delete v1' });
    await expectGatedOff(() => screen.getByRole('button', { name: 'Delete v1' }));
    await click(screen.getByRole('button', { name: 'Delete v1' }));

    expect(screen.queryByText(/This cannot be undone/)).toBeNull();
    expect(sentTo(sent, DELETE_PATH)).toBe(false);
  });

  it('disables Delete when the registry status is read-only', async () => {
    const sent = stubControlPlane({
      ...allRoutes(),
      [STATUS_PATH]: ok({ Health: 1, Version: '2.0.0', ReadOnly: true, Components: [] }),
    });
    renderPage();

    await screen.findByText('Read-only');
    await listTeamAppTags();
    const del = await screen.findByRole('button', { name: 'Delete v1' });
    await waitFor(() => expect(del.getAttribute('data-capability-enabled')).toBe('true'));
    expect((del as HTMLButtonElement).disabled).toBe(true);
    await click(del);

    expect(screen.queryByText(/This cannot be undone/)).toBeNull();
    expect(sentTo(sent, DELETE_PATH)).toBe(false);
  });

  it('keeps Delete disabled while the registry status is still pending', async () => {
    const sent = stubControlPlane(allRoutes());
    const inner = globalThis.fetch;
    let release: () => void = () => {};
    const held = new Promise<void>((r) => {
      release = r;
    });
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (`${(init?.method ?? 'GET').toUpperCase()} ${url.pathname}` === STATUS_PATH) await held;
      return inner(input, init);
    });
    renderPage();

    await listTeamAppTags();
    const del = await screen.findByRole('button', { name: 'Delete v1' });
    await waitFor(() => expect(del.getAttribute('data-capability-enabled')).toBe('true'));
    expect((del as HTMLButtonElement).disabled).toBe(true);
    expect(del.getAttribute('title')).toBe('The registry status is not confirmed');
    await click(del);

    expect(screen.queryByText(/This cannot be undone/)).toBeNull();
    expect(sentTo(sent, DELETE_PATH)).toBe(false);
    await act(async () => {
      release();
    });
  });

  it('keeps Delete disabled when the registry status is refused', async () => {
    const sent = stubControlPlane({ ...allRoutes(), [STATUS_PATH]: refused(403, 'forbidden') });
    renderPage();

    await screen.findByText(/Failed to load status/);
    await listTeamAppTags();
    const del = await screen.findByRole('button', { name: 'Delete v1' });
    await waitFor(() => expect(del.getAttribute('data-capability-enabled')).toBe('true'));
    expect((del as HTMLButtonElement).disabled).toBe(true);
    await click(del);

    expect(screen.queryByText(/This cannot be undone/)).toBeNull();
    expect(sentTo(sent, DELETE_PATH)).toBe(false);
  });

  it('keeps Delete disabled when the status op is off and sends no delete', async () => {
    const sent = stubControlPlane(allRoutes([STATUS_OP]));
    renderPage();

    await expectGatedOff(() => screen.getByTestId('registry-status'));
    await listTeamAppTags();
    const del = await screen.findByRole('button', { name: 'Delete v1' });
    await waitFor(() => expect(del.getAttribute('data-capability-enabled')).toBe('true'));
    expect((del as HTMLButtonElement).disabled).toBe(true);
    await click(del);

    expect(screen.queryByText(/This cannot be undone/)).toBeNull();
    expect(sentTo(sent, DELETE_PATH)).toBe(false);
  });

  it('marks signatures unavailable when the inspect answer carries none', async () => {
    stubControlPlane({
      ...allRoutes(),
      [INSPECT_PATH]: ok({ Artifact: { Repository: 'team/app', Tag: 'v1', Digest: DIGEST }, Tags: ['v1', 'latest'] }),
    });
    renderPage();

    const inspect = await screen.findByRole('button', { name: 'Inspect team/app:v1' });
    await waitFor(() => expect(inspect.getAttribute('data-capability-enabled')).toBe('true'));
    await click(inspect);

    const panel = await screen.findByTestId('registry-image-detail');
    await waitFor(() => expect(within(panel).getByText('latest')).toBeTruthy());
    expect(within(panel).getByTestId('registry-signatures-unavailable').textContent).toBe(
      'Signature information is not available from the registry.',
    );
    expect(within(panel).queryByText('No signatures.')).toBeNull();
  });
});
