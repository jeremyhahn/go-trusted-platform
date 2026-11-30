import type { Locator, Page } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';

/*
 * The gateway page's BGP peers, prefix announce/withdraw and IP allocation
 * controls against the real server (#2051, UI epic #1665). Each read card
 * shows what the server answered, or is withheld with the server's reason
 * when its op is off, never a spinner; each write control carries the gate
 * the server's capabilities list gives its op. The spec clicks no write
 * button. No page.route mocks.
 */

const OP_LIST_BGP_PEERS = 'GET /api/v1/gateway/bgp/peers';
const OP_ANNOUNCE_PREFIX = 'POST /api/v1/gateway/bgp/prefixes';
const OP_WITHDRAW_PREFIX = 'DELETE /api/v1/gateway/bgp/prefixes';
const OP_LIST_ALLOCATIONS = 'GET /api/v1/gateway/ipam/allocations';
const OP_ALLOCATE_IP = 'POST /api/v1/gateway/ipam/allocations';
const OP_RELEASE_IP = 'DELETE /api/v1/gateway/ipam/allocations';

interface ServerCapability {
  op: string;
  enabled: boolean;
  reason?: string;
}

/** The server's own answer for op, or undefined when it does not list it. */
async function serverCapability(sdk: PlatformClient, op: string): Promise<ServerCapability | undefined> {
  const listing = await sdk.capabilities.list();
  expect(listing.success, `capabilities listing failed: ${JSON.stringify(listing.error)}`).toBeTruthy();
  return listing.data?.capabilities.find((c) => c.op === op);
}

/**
 * Asserts the gate of control against the server's listing. An op the
 * server does not list, or lists disabled, must leave the control disabled
 * with a reason.
 */
async function assertGate(sdk: PlatformClient, control: Locator, op: string): Promise<void> {
  const cap = await serverCapability(sdk, op);
  const enabled = cap?.enabled === true;
  await expect(control).toHaveAttribute('data-capability-enabled', enabled ? 'true' : 'false');
  if (!enabled) {
    await expect(control).toBeDisabled();
    if (cap?.reason) {
      await expect(control).toHaveAttribute('title', cap.reason);
    } else {
      await expect(control).toHaveAttribute('title', /.+/);
    }
  }
}

async function openGateway(page: Page): Promise<void> {
  await page.goto('/networking/gateway');
  await expect(page.getByTestId('bgp-peers-card')).toBeVisible();
  await expect(page.getByText('IP Allocations', { exact: true })).toBeVisible();
}

const BGP_NOT_WIRED = 'BGP speaker not wired into platformd (docs/gateway/api.md section 3)';

// bgpNotConfigured waits for the BGP Peers card to settle and reports
// whether it states the typed not-configured 503: platformd does not wire
// a BGP speaker yet, so the BGP tests skip with that reason (#2051).
async function bgpNotConfigured(page: Page): Promise<boolean> {
  const notConfigured = page.getByTestId('bgp-not-configured');
  const settled = notConfigured
    .or(page.getByTestId('bgp-peers-table'))
    .or(page.getByTestId('bgp-peers-empty'))
    .or(page.getByTestId('bgp-peers-error'))
    .or(page.getByTestId('bgp-peers-withheld'));
  await expect(settled.first()).toBeVisible();
  return notConfigured.isVisible();
}

/**
 * A read card settles on one of its states: withheld with the server's
 * reason when the op is off, otherwise the table, the empty state or the
 * error (or, for allocations, the no-pool line).
 */
async function assertReadCard(
  page: Page,
  sdk: PlatformClient,
  op: string,
  prefix: string,
  extra?: Locator,
): Promise<void> {
  const cap = await serverCapability(sdk, op);
  const withheld = page.getByTestId(`${prefix}-withheld`);
  if (cap?.enabled !== true) {
    await expect(withheld).toBeVisible();
    if (cap?.reason) await expect(withheld).toContainText(cap.reason);
    await expect(page.getByTestId(`${prefix}-table`)).toHaveCount(0);
    return;
  }
  let settled = page
    .getByTestId(`${prefix}-table`)
    .or(page.getByTestId(`${prefix}-empty`))
    .or(page.getByTestId(`${prefix}-error`));
  if (extra) settled = settled.or(extra);
  await expect(settled.first()).toBeVisible();
  await expect(withheld).toHaveCount(0);
  // The op is offered, so a read error is a failure, not a settled state:
  // only the table, the empty state (or the no-pool line) pass.
  const error = page.getByTestId(`${prefix}-error`);
  if ((await error.count()) > 0) {
    throw new Error(`${prefix} read failed while ${op} is enabled: ${await error.first().innerText()}`);
  }
  await expect(error).toHaveCount(0);
}

const OP_CREATE_POOL = 'POST /api/v1/sdn/gateway/ipam/pools';
const POOLS_PATH = '/api/v1/sdn/gateway/ipam/pools';

/** Unwraps a REST body that the webservice wraps in {payload} and the daemon returns bare. */
function unwrap<T>(body: unknown): T {
  const b = body as { payload?: T } | null;
  return (b && b.payload !== undefined ? b.payload : body) as T;
}

/** The fourth octet of ip when it lies inside 198.51.100.<base>/28, else -1. */
function hostInBlock(ip: string, base: number): number {
  const m = /^198\.51\.100\.(\d{1,3})$/.exec(ip);
  if (!m) return -1;
  const octet = Number(m[1]);
  return octet >= base && octet < base + 16 ? octet : -1;
}

test.describe('Gateway BGP peers and IP allocations (real server)', () => {
  test('redirects to login when not authenticated', async ({ page }) => {
    await page.goto('/networking/gateway');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });

  test('BGP Peers card shows what the server answers, or is withheld', async ({ adminPage, sdk }) => {
    await openGateway(adminPage);
    test.skip(await bgpNotConfigured(adminPage), BGP_NOT_WIRED);
    await assertReadCard(adminPage, sdk, OP_LIST_BGP_PEERS, 'bgp-peers');
  });

  test('IP Allocations card shows what the server answers, or is withheld', async ({ adminPage, sdk }) => {
    await openGateway(adminPage);
    await assertReadCard(
      adminPage,
      sdk,
      OP_LIST_ALLOCATIONS,
      'ip-allocations',
      adminPage.getByText('No IPAM pool to list allocations from'),
    );
  });

  test('Announce prefix and Withdraw carry the server gate', async ({ adminPage, sdk }) => {
    await openGateway(adminPage);
    test.skip(await bgpNotConfigured(adminPage), BGP_NOT_WIRED);
    await assertGate(sdk, adminPage.getByRole('button', { name: 'Announce prefix' }), OP_ANNOUNCE_PREFIX);
    const withdraw = adminPage.getByRole('button', { name: /^Withdraw / });
    if ((await withdraw.count()) > 0) {
      await assertGate(sdk, withdraw.first(), OP_WITHDRAW_PREFIX);
    }
  });

  test('Allocate IP and Release carry the server gate', async ({ adminPage, sdk }) => {
    await openGateway(adminPage);
    await assertGate(sdk, adminPage.getByRole('button', { name: 'Allocate IP' }), OP_ALLOCATE_IP);
    const release = adminPage.getByRole('button', { name: /^Release / });
    if ((await release.count()) > 0) {
      await assertGate(sdk, release.first(), OP_RELEASE_IP);
    }
  });

  test('Allocate IP and Release round-trip on a seeded pool', async ({ adminPage, sdk }) => {
    for (const op of [OP_ALLOCATE_IP, OP_RELEASE_IP, OP_LIST_ALLOCATIONS, OP_CREATE_POOL]) {
      const cap = await serverCapability(sdk, op);
      test.skip(cap?.enabled !== true, `${op} not offered: ${cap?.reason ?? 'not listed'}`);
    }

    // An isolated pool: a unique id and a /28 inside the documentation
    // range 198.51.100.0/24, seeded through the IPAM page's own call.
    const suffix = `${Date.now().toString(36)}${Math.floor(Math.random() * 1e6).toString(36)}`;
    const poolId = `e2e-gw-${suffix}`;
    const base = 16 * Math.floor(Math.random() * 16);
    const cidr = `198.51.100.${base}/28`;
    const deviceId = `e2e-gw-device-${suffix}`;

    // The page's origin carries the admin session the IPAM page's fetch uses.
    await openGateway(adminPage);
    const created = await adminPage.request.post(POOLS_PATH, {
      data: { id: poolId, name: poolId, cidr, description: 'gateway real-server e2e (#2051)' },
    });
    test.skip(
      [403, 404, 405, 501, 503].includes(created.status()),
      `IPAM pool create refused (HTTP ${created.status()}): ${await created.text()}`,
    );
    expect(created.ok(), `pool create failed: HTTP ${created.status()} ${await created.text()}`).toBeTruthy();

    let allocatedIP = '';
    let released = false;
    try {
      await adminPage.reload();
      await openGateway(adminPage);
      const poolSelect = adminPage.locator('#allocation-pool');
      await expect(poolSelect.locator(`option[value="${poolId}"]`)).toHaveCount(1);
      await poolSelect.selectOption(poolId);
      await expect(adminPage.getByTestId('ip-allocations-empty')).toContainText(poolId);

      await adminPage.locator('#allocation-device').fill(deviceId);
      const [answer] = await Promise.all([
        adminPage.waitForResponse(
          (r) => r.request().method() === 'POST' && r.url().includes('/gateway/ipam/allocations'),
        ),
        adminPage.getByRole('button', { name: 'Allocate IP' }).click(),
      ]);
      expect(answer.ok(), `allocate failed: HTTP ${answer.status()} ${await answer.text()}`).toBeTruthy();
      const allocation = unwrap<{ allocation?: { ip?: string; poolId?: string } }>(await answer.json()).allocation;
      allocatedIP = allocation?.ip ?? '';
      expect(hostInBlock(allocatedIP, base), `allocated ${allocatedIP} outside ${cidr}`).toBeGreaterThanOrEqual(0);

      const table = adminPage.getByTestId('ip-allocations-table');
      const row = table.getByRole('row').filter({ hasText: allocatedIP });
      await expect(row).toHaveCount(1);
      await expect(row).toContainText(deviceId);
      const release = adminPage.getByRole('button', { name: `Release ${allocatedIP}` });
      await assertGate(sdk, release, OP_RELEASE_IP);

      // Cancelling the confirm sends nothing: the allocation stays.
      adminPage.once('dialog', (dialog) => {
        expect(dialog.message()).toBe(`Release ${allocatedIP}?`);
        void dialog.dismiss();
      });
      await release.click();
      await expect(row).toHaveCount(1);
      const kept = await sdk.gateway.listAllocations({ poolId });
      expect(kept.success, `allocations read failed: ${JSON.stringify(kept.error)}`).toBeTruthy();
      expect((kept.data?.allocations ?? []).map((a) => a.ip)).toContain(allocatedIP);

      // Confirming releases it and the reread drops the row.
      adminPage.once('dialog', (dialog) => void dialog.accept());
      const [releasedAnswer] = await Promise.all([
        adminPage.waitForResponse(
          (r) => r.request().method() === 'DELETE' && r.url().includes('/gateway/ipam/allocations'),
        ),
        release.click(),
      ]);
      expect(releasedAnswer.ok(), `release failed: HTTP ${releasedAnswer.status()}`).toBeTruthy();
      released = true;
      await expect(row).toHaveCount(0);
      await expect(adminPage.getByTestId('ip-allocations-error')).toHaveCount(0);
    } finally {
      if (allocatedIP !== '' && !released) {
        await sdk.gateway.releaseIP({ ip: allocatedIP }).catch(() => undefined);
      }
      await adminPage.request.delete(`${POOLS_PATH}/${encodeURIComponent(poolId)}`).catch(() => undefined);
    }
  });
});
