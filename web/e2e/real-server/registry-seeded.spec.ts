/**
 * The registry page against the real platformd: #2063 RegistryService List
 * and Delete with a real tag. The image is pushed through /v2 by
 * fixtures/registry-seed.ts, because the SDK has no push; no page.route mocks,
 * every answer comes from the server. The Images card lists the seeded image
 * (GET /compute/images), Inspect shows its tags (GET /compute/images/{repo}:{tag}),
 * the Status card shows GET /compute/images/status (version, mode, components)
 * and Refresh reads it again, and every op the page gates is in the server's
 * capabilities listing.
 */
import type { Page, Response } from '@playwright/test';

import { expect, requestFetch, test } from './fixtures';
import { pushTestImage } from './fixtures/registry-seed';
import { unwrapPayload } from './fixtures/wire';

/** Pushes two tags with distinct labels (so distinct manifest digests) to a fresh repository. */
async function seed(adminPage: Page, baseURL: string | undefined): Promise<string> {
  const name = `e2e/reg-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
  const fetchFn = requestFetch(adminPage.context().request);
  await pushTestImage(fetchFn, baseURL!, name, 'v1', `${name}-v1`);
  await pushTestImage(fetchFn, baseURL!, name, 'v2', `${name}-v2`);
  return name;
}

/** The tags the server holds for name, read through /v2 (empty for an unknown repository). */
async function serverTags(adminPage: Page, baseURL: string | undefined, name: string): Promise<string[]> {
  const res = await requestFetch(adminPage.context().request)(new URL(`/v2/${name}/tags/list`, baseURL).href);
  if (res.status === 404) return [];
  expect(res.ok, `GET /v2/${name}/tags/list answered ${res.status}`).toBe(true);
  const body = (await res.json()) as { tags?: string[] | null };
  return body.tags ?? [];
}

/** The ops the registry page gates its controls on (page.tsx REGISTRY_OPS). */
const REGISTRY_OPS = [
  'GET /api/v1/compute/images',
  'GET /api/v1/compute/images/{repository:.+}',
  'GET /api/v1/compute/images/status',
  'GET /v2/{name:.+}/tags/list',
  'DELETE /v2/{name:.+}/manifests/{reference}',
];

/** A tag cell of the Tags card (the Images card holds tag cells too). */
function tagCell(page: Page, tag: string) {
  return page.getByTestId('registry-tags').getByRole('cell', { name: tag, exact: true });
}

/** Opens the registry page and filters the Images card to name, returning the page's own list response. */
async function filterImages(page: Page, name: string): Promise<Response> {
  await page.goto('/compute/registry');
  await expect(page.getByTestId('registry-images')).toBeVisible();
  await page.getByRole('textbox', { name: 'Repository filter' }).fill(name);
  const listed = page.waitForResponse(
    (r) =>
      r.request().method() === 'GET' &&
      new URL(r.url()).pathname === '/api/v1/compute/images' &&
      new URL(r.url()).searchParams.get('repository') === name,
  );
  await page.getByRole('button', { name: 'Filter', exact: true }).click();
  return listed;
}

/** Opens the registry page and lists the tags of name, returning the page's own tags/list response. */
async function listTags(page: Page, name: string): Promise<Response> {
  await page.goto('/compute/registry');
  await expect(page.getByTestId('registry-status')).toBeVisible();
  await page.getByRole('textbox', { name: 'Repository', exact: true }).fill(name);
  const listed = page.waitForResponse(
    (r) => r.request().method() === 'GET' && new URL(r.url()).pathname === `/v2/${name}/tags/list`,
  );
  await page.getByRole('button', { name: /list tags/i }).click();
  return listed;
}

test.describe('Registry with a seeded image', () => {
  test('the seeded image appears in the Images list', async ({ adminPage, baseURL }) => {
    const name = await seed(adminPage, baseURL);
    const res = await filterImages(adminPage, name);
    expect(res.ok()).toBe(true);

    const images = adminPage.getByTestId('registry-images');
    const rows = images.getByRole('row').filter({ hasText: name });
    await expect(rows).toHaveCount(2);
    await expect(images.getByRole('button', { name: `Inspect ${name}:v1` })).toBeVisible();
    await expect(images.getByRole('button', { name: `Inspect ${name}:v2` })).toBeVisible();
  });

  test('Inspect shows the tags of the seeded image', async ({ adminPage, baseURL }) => {
    const name = await seed(adminPage, baseURL);
    await filterImages(adminPage, name);

    const inspected = adminPage.waitForResponse(
      (r) => r.request().method() === 'GET' && decodeURIComponent(new URL(r.url()).pathname) === `/api/v1/compute/images/${name}:v1`,
    );
    await adminPage.getByRole('button', { name: `Inspect ${name}:v1` }).click();
    const res = await inspected;
    expect(res.ok()).toBe(true);

    const detail = adminPage.getByTestId('registry-image-detail');
    await expect(detail).toBeVisible();
    await expect(detail).toContainText(`${name}:v1`);
    await expect(detail.getByText('v1', { exact: true })).toBeVisible();
    await expect(detail).not.toContainText('Inspect failed');
  });

  test('every op the page gates is in GET /api/v1/capabilities', async ({ sdk }) => {
    const res = await sdk.capabilities.list();
    expect(res.success, `capabilities.list: ${JSON.stringify(res.error)}`).toBeTruthy();
    const ops = (res.data?.capabilities ?? []).map((c: { op: string }) => c.op);
    for (const op of REGISTRY_OPS) {
      expect(ops, `the capabilities list has no entry for ${op}`).toContain(op);
    }
  });

  test('lists the tags the server holds for a pushed repository', async ({ adminPage, baseURL }) => {
    const name = await seed(adminPage, baseURL);
    const res = await listTags(adminPage, name);
    expect(res.ok()).toBe(true);

    await expect(tagCell(adminPage, 'v1')).toBeVisible();
    await expect(tagCell(adminPage, 'v2')).toBeVisible();
    expect((await serverTags(adminPage, baseURL, name)).sort()).toEqual(['v1', 'v2']);
  });

  test('deletes a tag only after the confirm and the server drops it', async ({ adminPage, baseURL }) => {
    const name = await seed(adminPage, baseURL);
    await listTags(adminPage, name);

    await adminPage.getByRole('button', { name: 'Delete v1' }).click();
    const dialog = adminPage.getByRole('dialog', { name: 'Delete manifest' });
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText(`${name}:v1`);
    expect(await serverTags(adminPage, baseURL, name)).toContain('v1');

    const deleted = adminPage.waitForResponse(
      (r) => r.request().method() === 'DELETE' && new URL(r.url()).pathname === `/v2/${name}/manifests/v1`,
    );
    await dialog.getByRole('button', { name: 'Delete', exact: true }).click();
    const res = await deleted;
    expect(res.ok()).toBe(true);
    expect(res.status()).toBe(202);

    await expect(tagCell(adminPage, 'v1')).toHaveCount(0);
    await expect(tagCell(adminPage, 'v2')).toBeVisible();
    const tags = await serverTags(adminPage, baseURL, name);
    expect(tags).not.toContain('v1');
    expect(tags).toContain('v2');
    await expect(adminPage.getByText('Manifest deleted')).toBeVisible();
  });

  test('the Status card shows the server registry status and Refresh reads it again', async ({ adminPage }) => {
    const isStatusGet = (r: Response) =>
      r.request().method() === 'GET' && new URL(r.url()).pathname === '/api/v1/compute/images/status';

    const first = adminPage.waitForResponse(isStatusGet);
    await adminPage.goto('/compute/registry');
    const res = await first;
    expect(res.ok(), `GET /api/v1/compute/images/status answered ${res.status()}`).toBe(true);
    type RegistryStatusPayload = { Version?: string; ReadOnly?: boolean; Components?: unknown[] | null };
    // Success200 wraps the status in the response envelope under "payload".
    const raw = (await res.json()) as { payload?: RegistryStatusPayload } & RegistryStatusPayload;
    const status: RegistryStatusPayload = raw.payload ?? raw;
    expect(status.Version, 'status payload has a Version').toBeTruthy();

    const card = adminPage.getByTestId('registry-status');
    await expect(card).toContainText(status.Version!);
    await expect(card).toContainText(status.ReadOnly ? 'Read-only' : 'Read-write');
    await expect(card).toContainText(String(status.Components?.length ?? 0));
    await expect(card).not.toContainText('Failed to load status');

    const again = adminPage.waitForResponse(isStatusGet);
    await adminPage.getByRole('button', { name: 'Refresh', exact: true }).click();
    expect((await again).ok()).toBe(true);
    await expect(card).not.toContainText('Failed to load status');
  });

  test('cancel keeps the tag', async ({ adminPage, baseURL }) => {
    const name = await seed(adminPage, baseURL);
    await listTags(adminPage, name);

    const deletes: string[] = [];
    adminPage.on('request', (req) => {
      if (req.method() === 'DELETE' && req.url().includes('/v2/')) deletes.push(req.url());
    });

    await adminPage.getByRole('button', { name: 'Delete v2' }).click();
    const dialog = adminPage.getByRole('dialog', { name: 'Delete manifest' });
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(dialog).toBeHidden();

    expect(deletes).toEqual([]);
    expect((await serverTags(adminPage, baseURL, name)).sort()).toEqual(['v1', 'v2']);
    await expect(tagCell(adminPage, 'v2')).toBeVisible();
  });

  // Ported from the mocked web/e2e/registry.spec.ts "shows an error for an
  // unknown repository": the real server answers 200 with an empty tag list
  // for a repository never pushed, so the page says it has no tags. The
  // refused-list error is covered by compute/registry/page.tags-error.test.tsx.
  test('an unknown repository lists no tags', async ({ adminPage }) => {
    const name = `e2e/missing-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
    const res = await listTags(adminPage, name);
    expect(res.ok(), `GET /v2/${name}/tags/list answered ${res.status()}`).toBe(true);
    await expect(adminPage.getByText(`${name} has no tags.`)).toBeVisible();
    await expect(adminPage.getByRole('button', { name: /^Delete / })).toHaveCount(0);
  });

  // Ported from the mocked "shows registry status" and "shows a status error":
  // the status card follows the server's own status answer, or its error.
  test('the status card shows the registry status the server answered', async ({ adminPage }) => {
    const statusRes = adminPage.waitForResponse(
      (r) => r.request().method() === 'GET' && new URL(r.url()).pathname.endsWith('/compute/images/status'),
    );
    await adminPage.goto('/compute/registry');
    const res = await statusRes;
    const card = adminPage.getByTestId('registry-status');

    if (!res.ok()) {
      await expect(card).toContainText(/failed to load status/i);
      return;
    }
    const status = unwrapPayload<{ Health?: number; Version?: string; ReadOnly?: boolean }>(await res.json());
    const health = ['Unknown', 'Healthy', 'Degraded', 'Unhealthy'][status.Health ?? 0] ?? 'Unknown';
    await expect(card).toContainText(health);
    await expect(card).toContainText(status.ReadOnly ? 'Read-only' : 'Read-write');
    if (status.Version) await expect(card).toContainText(status.Version);
    await expect(card).not.toContainText(/failed to load status/i);
  });
});
