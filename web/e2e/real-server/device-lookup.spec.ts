import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload, wireCount } from './fixtures/wire';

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
const OP_CREATE_DEVICE = 'POST /api/v1/devices';
const OP_CREATE_PROFILE = 'POST /api/v1/device/profiles';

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

/**
 * An enabled lookup of an unknown key answers exactly 404 (handleServiceErr
 * maps the storage not-found to it) and the result shows "not found"; a 500
 * or any other status fails the test.
 */
async function assertNotFound(result: Locator, resp: Response): Promise<void> {
  expect(resp.status(), `${resp.request().method()} ${resp.url()} answers 404`).toBe(404);
  await expect(result).toHaveText('not found');
}

/** The created entity's id: the handlers return it as the payload, the SDK types wrap it. */
function createdId(data: unknown, key: 'device' | 'profile'): string {
  const body = (data ?? {}) as Record<string, unknown>;
  const inner = (typeof body[key] === 'object' && body[key] !== null ? body[key] : body) as { id?: unknown };
  expect(inner.id, `created ${key} carries an id`).toBeTruthy();
  return String(inner.id);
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
      expect(resp.status(), `${op} answers 200`).toBe(200);
      const body = unwrapPayload<{ count: unknown }>(await resp.json());
      await expect(card).toHaveText(String(wireCount(body.count)));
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

    await assertNotFound(adminPage.getByTestId('serial-device-result'), await deviceAnswer);
    if (profileAnswer) {
      await assertNotFound(adminPage.getByTestId('serial-profile-result'), await profileAnswer);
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
    await assertNotFound(adminPage.getByTestId('mac-profile-result'), await answered);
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

    // The match handler looks the device up by serial first: an unknown one is not found.
    await assertNotFound(adminPage.getByTestId('match-profile-result'), resp);
  });

  test('a seeded device and profile are found by serial, MAC and match', async ({ adminPage, sdk }) => {
    for (const op of [OP_CREATE_DEVICE, OP_CREATE_PROFILE, OP_DEVICE_SERIAL, OP_PROFILE_SERIAL, OP_PROFILE_MAC, OP_PROFILE_MATCH]) {
      expect((await serverCapability(sdk, op))?.enabled, `${op} is enabled`).toBe(true);
    }

    // Unique per run, so a leftover from an earlier run never answers.
    const now = Date.now();
    const tag = now.toString(36).toUpperCase();
    const serialPrefix = `E2E2049${tag}`;
    const serial = `${serialPrefix}01`;
    const octet = (shift: number) => ((now >>> shift) & 0xff).toString(16).padStart(2, '0');
    // A locally administered prefix, never a vendor's.
    const macPrefix = `02:${octet(16)}:${octet(8)}:${octet(0)}`;
    const mac = `${macPrefix}:00:01`;
    const profileName = `e2e-2049-${tag.toLowerCase()}`;

    const profileResp = await sdk.device.createProfile({
      profile: { name: profileName, match_rules: { serial_prefix: serialPrefix, mac_prefix: macPrefix } },
    });
    expect(profileResp.success, `createProfile failed: ${JSON.stringify(profileResp.error)}`).toBeTruthy();
    const profileId = createdId(profileResp.data, 'profile');
    let deviceId: string | undefined;
    try {
      const deviceResp = await sdk.device.createDevice({ device: { serial, model: 'e2e-2049' } });
      expect(deviceResp.success, `createDevice failed: ${JSON.stringify(deviceResp.error)}`).toBeTruthy();
      deviceId = createdId(deviceResp.data, 'device');

      await adminPage.goto('/devices/lookup');

      await adminPage.getByLabel('Serial number', { exact: true }).fill(serial);
      const deviceAnswer = apiResponse(adminPage, 'GET', /^\/api\/v1\/devices\/serial\/[^/]+$/);
      const profileAnswer = apiResponse(adminPage, 'GET', /^\/api\/v1\/device\/profiles\/serial\/[^/]+$/);
      await adminPage.getByRole('button', { name: 'Find by serial', exact: true }).click();
      expect((await deviceAnswer).status()).toBe(200);
      expect((await profileAnswer).status()).toBe(200);
      await expect(adminPage.getByTestId('serial-device-result')).toContainText(deviceId);
      await expect(adminPage.getByTestId('serial-profile-name')).toHaveText(profileName);

      await adminPage.getByLabel('MAC address', { exact: true }).fill(mac);
      const macAnswer = apiResponse(adminPage, 'GET', /^\/api\/v1\/device\/profiles\/mac\/[^/]+$/);
      await adminPage.getByRole('button', { name: 'Find by MAC', exact: true }).click();
      expect((await macAnswer).status()).toBe(200);
      await expect(adminPage.getByTestId('mac-profile-name')).toHaveText(profileName);

      await adminPage.getByLabel('Match MAC address', { exact: true }).fill(mac);
      await adminPage.getByLabel('Match serial number', { exact: true }).fill(serial);
      const matchAnswer = apiResponse(adminPage, 'POST', /^\/api\/v1\/device\/profiles\/match$/);
      await adminPage.getByRole('button', { name: 'Match profile', exact: true }).click();
      expect((await matchAnswer).status()).toBe(200);
      await expect(adminPage.getByTestId('match-profile-name')).toHaveText(profileName);
    } finally {
      // Both deletes run before either is asserted, so one failure leaks nothing.
      const deviceDeleted = deviceId ? await sdk.device.deleteDevice(deviceId) : undefined;
      const profileDeleted = await sdk.device.deleteProfile(profileId);
      if (deviceDeleted) {
        expect(deviceDeleted.success, `deleteDevice failed: ${JSON.stringify(deviceDeleted.error)}`).toBeTruthy();
      }
      expect(profileDeleted.success, `deleteProfile failed: ${JSON.stringify(profileDeleted.error)}`).toBeTruthy();
    }
  });
});
