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
});
