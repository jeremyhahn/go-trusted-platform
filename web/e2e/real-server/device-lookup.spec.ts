import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * The device lookup page against the real platformd (#2049, DeviceService
 * slice 4, UI epic #1665): CountDevices, CountProfiles, FindDeviceBySerial,
 * FindProfileBySerial, FindProfileByMACAddress and FindMatchingProfile.
 *
 * No page.route mocks: every assertion compares the page with what the
 * server answered the page itself. Each control first asserts its
 * capability gate against the server's own listing; a control the server
 * does not offer must be disabled with the reason, and a click on it must
 * send nothing.
 */

const OP_COUNT_DEVICES = 'GET /api/v1/devices/count';
const OP_COUNT_PROFILES = 'GET /api/v1/device/profiles/count';
const OP_DEVICE_SERIAL = 'GET /api/v1/devices/serial/{serial}';
const OP_PROFILE_SERIAL = 'GET /api/v1/device/profiles/serial/{serial}';
const OP_PROFILE_MAC = 'GET /api/v1/device/profiles/mac/{mac}';
const OP_PROFILE_MATCH = 'POST /api/v1/device/profiles/match';

const PAGE_OPS = [
  OP_COUNT_DEVICES,
  OP_COUNT_PROFILES,
  OP_DEVICE_SERIAL,
  OP_PROFILE_SERIAL,
  OP_PROFILE_MAC,
  OP_PROFILE_MATCH,
];

/** A serial and a MAC no seeded device or profile carries. */
const UNKNOWN_SERIAL = 'e2e-unknown-serial-2049';
const UNKNOWN_MAC = '02:00:5e:20:49:01';

interface ServerCapability {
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
 * Asserts the gate of control against the server's listing and returns
 * whether the control is offered. An op the server does not list, or lists
 * disabled, must leave the control disabled with a reason.
 */
async function assertGate(sdk: PlatformClient, control: Locator, op: string): Promise<boolean> {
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
  return enabled;
}

/** Records every request the page sends under the device routes. */
function deviceRequests(page: Page): string[] {
  const sent: string[] = [];
  page.on('request', (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith('/api/v1/devices/') || path.startsWith('/api/v1/device/')) {
      sent.push(`${r.method()} ${path}`);
    }
  });
  return sent;
}

/** Waits for the page's own request of method to a path matching path. */
function apiResponse(page: Page, method: string, path: RegExp): Promise<Response> {
  return page.waitForResponse((r) => r.request().method() === method && path.test(new URL(r.url()).pathname));
}

/** A clicked control the server does not offer sends no request on prefix. */
async function assertWithheld(page: Page, control: Locator, sent: string[], prefix: string): Promise<void> {
  await control.click({ force: true });
  await page.waitForLoadState('networkidle');
  expect(sent.filter((s) => s.startsWith(prefix))).toEqual([]);
}

/** A lookup result shows "not found" on a 404, or the server's refusal. */
async function assertNotFoundOrRefused(result: Locator, resp: Response): Promise<void> {
  await expect(result).toBeVisible();
  if (resp.status() === 404) {
    await expect(result).toHaveText('not found');
  } else if (resp.ok()) {
    // A 2xx for an unknown key carries no device or profile.
    await expect(result).toHaveText('not found');
  } else {
    await expect(result).not.toHaveText('');
  }
}

test.describe('Device lookup access', () => {
  test('redirects to login when not authenticated', async ({ page }) => {
    await page.goto('/devices/lookup');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });
});

test.describe('Device lookup (real server)', () => {
  test('every op the page gates is in GET /api/v1/capabilities', async ({ sdk }) => {
    const listing = await sdk.capabilities.list();
    expect(listing.success, `capabilities listing failed: ${JSON.stringify(listing.error)}`).toBeTruthy();
    const listed = new Set((listing.data?.capabilities ?? []).map((c) => c.op));
    for (const op of PAGE_OPS) {
      expect(listed.has(op), `${op} is listed`).toBeTruthy();
    }
  });

  for (const [title, testId, op, path] of [
    ['devices', 'device-count', OP_COUNT_DEVICES, /^\/api\/v1\/devices\/count$/],
    ['profiles', 'profile-count', OP_COUNT_PROFILES, /^\/api\/v1\/device\/profiles\/count$/],
  ] as const) {
    test(`the ${title} count shows what the server answers, or is withheld`, async ({ adminPage, sdk }) => {
      const cap = await serverCapability(sdk, op);
      const card = adminPage.getByTestId(testId);
      if (cap?.enabled !== true) {
        const sent = deviceRequests(adminPage);
        await adminPage.goto('/devices/lookup');
        await expect(card).toHaveText('—');
        if (cap?.reason) await expect(card).toHaveAttribute('title', cap.reason);
        await adminPage.waitForLoadState('networkidle');
        expect(sent.filter((s) => path.test(s.split(' ')[1] ?? ''))).toEqual([]);
        return;
      }

      const answered = apiResponse(adminPage, 'GET', path);
      await adminPage.goto('/devices/lookup');
      const resp = await answered;
      if (resp.ok()) {
        const body = unwrapPayload<{ count: number }>(await resp.json());
        await expect(card).toHaveText(String(body.count));
      } else {
        await expect(card).not.toHaveText(/^\d+$/);
        await expect(card).not.toHaveText('…');
      }
    });
  }

  test('an unknown serial shows not found, or the control is withheld', async ({ adminPage, sdk }) => {
    const sent = deviceRequests(adminPage);
    await adminPage.goto('/devices/lookup');
    await adminPage.getByLabel('Serial number', { exact: true }).fill(UNKNOWN_SERIAL);

    const find = adminPage.getByRole('button', { name: 'Find by serial', exact: true });
    if (!(await assertGate(sdk, find, OP_DEVICE_SERIAL))) {
      await assertWithheld(adminPage, find, sent, 'GET /api/v1/devices/serial/');
      return;
    }

    const profileCap = await serverCapability(sdk, OP_PROFILE_SERIAL);
    const deviceAnswer = apiResponse(adminPage, 'GET', /^\/api\/v1\/devices\/serial\/[^/]+$/);
    const profileAnswer =
      profileCap?.enabled === true
        ? apiResponse(adminPage, 'GET', /^\/api\/v1\/device\/profiles\/serial\/[^/]+$/)
        : undefined;
    await find.click();

    await assertNotFoundOrRefused(adminPage.getByTestId('serial-device-result'), await deviceAnswer);
    if (profileAnswer) {
      await assertNotFoundOrRefused(adminPage.getByTestId('serial-profile-result'), await profileAnswer);
    } else {
      await adminPage.waitForLoadState('networkidle');
      expect(sent.filter((s) => s.startsWith('GET /api/v1/device/profiles/serial/'))).toEqual([]);
      await expect(adminPage.getByTestId('serial-profile-result')).toHaveCount(0);
    }
  });

  test('an unknown MAC shows not found, or the control is withheld', async ({ adminPage, sdk }) => {
    const sent = deviceRequests(adminPage);
    await adminPage.goto('/devices/lookup');
    await adminPage.getByLabel('MAC address', { exact: true }).fill(UNKNOWN_MAC);

    const find = adminPage.getByRole('button', { name: 'Find by MAC', exact: true });
    if (!(await assertGate(sdk, find, OP_PROFILE_MAC))) {
      await assertWithheld(adminPage, find, sent, 'GET /api/v1/device/profiles/mac/');
      return;
    }

    const answered = apiResponse(adminPage, 'GET', /^\/api\/v1\/device\/profiles\/mac\/[^/]+$/);
    await find.click();
    await assertNotFoundOrRefused(adminPage.getByTestId('mac-profile-result'), await answered);
  });

  test('Match profile shows what the server answers, or is withheld', async ({ adminPage, sdk }) => {
    const sent = deviceRequests(adminPage);
    await adminPage.goto('/devices/lookup');
    await adminPage.getByLabel('Match MAC address', { exact: true }).fill(UNKNOWN_MAC);
    await adminPage.getByLabel('Match serial number', { exact: true }).fill(UNKNOWN_SERIAL);

    const match = adminPage.getByRole('button', { name: 'Match profile', exact: true });
    if (!(await assertGate(sdk, match, OP_PROFILE_MATCH))) {
      await assertWithheld(adminPage, match, sent, 'POST /api/v1/device/profiles/match');
      return;
    }

    const answered = apiResponse(adminPage, 'POST', /^\/api\/v1\/device\/profiles\/match$/);
    await match.click();
    const resp = await answered;
    expect(resp.request().postDataJSON()).toMatchObject({ mac_address: UNKNOWN_MAC, serial: UNKNOWN_SERIAL });

    const result = adminPage.getByTestId('match-profile-result');
    if (resp.ok()) {
      const body = unwrapPayload<{ name?: string; profile?: { name?: string } }>(await resp.json());
      const name = body.profile?.name ?? body.name;
      if (name) {
        await expect(adminPage.getByTestId('match-profile-name')).toHaveText(name);
      } else {
        await expect(result).toHaveText('not found');
      }
    } else {
      await assertNotFoundOrRefused(result, resp);
    }
  });
});
