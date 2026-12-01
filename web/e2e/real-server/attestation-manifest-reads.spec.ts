import type { Page, Request } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { SEEDED_MANIFESTS } from './fixtures/seed-manifests';

/*
 * Manifest reads and the build row action against the real server (#2038,
 * UI epic #1665). The overview (/attestation), the manifests list, the
 * verify page and the event log page read ListManifests only when the server's capabilities listing
 * offers it; otherwise each shows its not-enabled card with the server's
 * reason and sends no list GET. The manifest detail reads GetManifest under
 * the same rule. The overview's Request New Attestation row action follows
 * the BuildManifest answer: disabled with the reason as its title and no
 * POST, or a confirm whose cancel sends nothing and whose accept sends one
 * build POST (the request only is asserted: the real-server daemon has no
 * TPM session, so the build answer may be an error). The manifest read is
 * the one global-setup seeded; nothing is seeded, deleted or verified here.
 * No page.route mocks. It never skips.
 */

const LIST_OP = 'GET /api/v1/attestation/manifests';
const GET_OP = 'GET /api/v1/attestation/manifests/{id}';
const BUILD_OP = 'POST /api/v1/attestation/manifests/build';
const MANIFESTS_PATH = '/api/v1/attestation/manifests';
const BUILD_PATH = '/api/v1/attestation/manifests/build';
const NOT_OFFERED = 'not offered by this server';
const SEEDED = SEEDED_MANIFESTS.verify;

interface Capability {
  enabled: boolean;
  reason: string;
}

/** The server's answer for op from its capabilities list; a missing entry is disabled. */
async function capability(sdk: PlatformClient, op: string): Promise<Capability> {
  const res = await sdk.capabilities.list();
  if (!res.success || !res.data) {
    throw new Error(`capabilities list failed: ${JSON.stringify(res.error)}`);
  }
  const entry = res.data.capabilities.find((c) => c.op === op);
  if (!entry) return { enabled: false, reason: NOT_OFFERED };
  return { enabled: entry.enabled, reason: entry.reason ?? '' };
}

/** Records every request page sends that match picks. */
function record(page: Page, match: (r: Request) => boolean): string[] {
  const sent: string[] = [];
  page.on('request', (req) => {
    if (match(req)) sent.push(req.url());
  });
  return sent;
}

function isGet(r: Request, pathname: string): boolean {
  return r.method() === 'GET' && new URL(r.url()).pathname === pathname;
}

function isBuild(r: Request): boolean {
  return r.method() === 'POST' && new URL(r.url()).pathname === BUILD_PATH;
}

const LIST_PAGES = [
  { path: '/attestation', card: 'attestation-manifests-not-enabled', text: SEEDED.hostId },
  { path: '/attestation/manifests', card: 'attestation-manifests-not-enabled', text: `Manifest ${SEEDED.hostId}` },
  { path: '/attestation/verify', card: 'attestation-verify-not-enabled', text: `Manifest ${SEEDED.hostId}` },
  // The seeded manifest may carry no PCRs, so the event log page asserts its heading, not a row.
  { path: '/attestation/eventlogs', card: 'attestation-eventlogs-not-enabled', text: 'TPM Event Logs' },
] as const;

test.describe('Manifest reads and build gates (real server)', () => {
  for (const p of LIST_PAGES) {
    test(`${p.path} reads ListManifests only when the server offers it`, async ({ adminPage, sdk }) => {
      const cap = await capability(sdk, LIST_OP);
      const sent = record(adminPage, (r) => isGet(r, MANIFESTS_PATH));

      await adminPage.goto(p.path);

      if (!cap.enabled) {
        const card = adminPage.getByTestId(p.card);
        await expect(card).toBeVisible();
        if (cap.reason) await expect(card).toContainText(cap.reason);
        expect(sent).toEqual([]);
        return;
      }

      await expect(adminPage.getByText(p.text, { exact: true }).first()).toBeVisible();
      expect(sent.length).toBeGreaterThanOrEqual(1);
      await expect(adminPage.getByTestId(p.card)).toHaveCount(0);
    });
  }

  test('the manifest detail reads GetManifest only when the server offers it', async ({ adminPage, sdk }) => {
    const cap = await capability(sdk, GET_OP);
    const detailPath = `${MANIFESTS_PATH}/${encodeURIComponent(SEEDED.id)}`;
    const sent = record(adminPage, (r) => isGet(r, detailPath));
    const card = adminPage.getByTestId('attestation-detail-not-enabled');

    if (!cap.enabled) {
      await adminPage.goto(`/attestation/${SEEDED.id}`);
      await expect(card).toBeVisible();
      if (cap.reason) await expect(card).toContainText(cap.reason);
      expect(sent).toEqual([]);
      return;
    }

    const read = adminPage.waitForRequest((r) => isGet(r, detailPath));
    await adminPage.goto(`/attestation/${SEEDED.id}`);
    await read;
    expect(sent.length).toBeGreaterThanOrEqual(1);
    await expect(card).toHaveCount(0);
  });

  test('Request New Attestation follows the BuildManifest answer and its confirm', async ({ adminPage, sdk }) => {
    const list = await capability(sdk, LIST_OP);
    const cap = await capability(sdk, BUILD_OP);
    const builds = record(adminPage, isBuild);
    const dialogs: string[] = [];

    await adminPage.goto('/attestation');
    if (!list.enabled) {
      // The row action lives on the manifest rows: with no list there is no row and no build.
      await expect(adminPage.getByTestId('attestation-manifests-not-enabled')).toBeVisible();
      await expect(adminPage.getByRole('menuitem', { name: 'Request New Attestation' })).toHaveCount(0);
      expect(builds).toEqual([]);
      return;
    }
    const row = adminPage.getByRole('row').filter({ hasText: SEEDED.hostId }).first();
    await expect(row).toBeVisible();

    const openItem = async () => {
      await row.getByRole('button', { name: 'Open menu' }).click();
      const item = adminPage.getByRole('menuitem', { name: 'Request New Attestation' });
      await expect(item).toBeVisible();
      return item;
    };

    if (!cap.enabled) {
      adminPage.on('dialog', (d) => {
        dialogs.push(d.message());
        void d.dismiss();
      });
      const item = await openItem();
      await expect(item).toHaveAttribute('data-disabled');
      if (cap.reason) await expect(item).toHaveAttribute('title', cap.reason);
      await item.click({ force: true });
      expect(dialogs).toEqual([]);
      expect(builds).toEqual([]);
      return;
    }

    adminPage.once('dialog', (d) => {
      dialogs.push(d.message());
      void d.dismiss();
    });
    await (await openItem()).click();
    await expect.poll(() => dialogs.length).toBe(1);
    expect(builds).toEqual([]);

    adminPage.once('dialog', (d) => {
      dialogs.push(d.message());
      void d.accept();
    });
    const built = adminPage.waitForRequest(isBuild);
    await (await openItem()).click();
    await built;
    expect(dialogs).toHaveLength(2);
    await expect.poll(() => builds.length).toBe(1);
  });
});
