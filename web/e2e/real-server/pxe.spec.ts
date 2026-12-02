import type { Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/*
 * The PXE page on /networking/pxe against the real server (#2062, UI epic
 * #1665 slice 25). The real-server test daemon has no PXE section (plan Q2),
 * so on it the spec proves the not-available state, or the capability gate of
 * every control; the device flow (register, authorize, quarantine, retry,
 * details and events, remove, all through the UI) runs only on a server that
 * offers PXE. No page.route mocks.
 */

// The capability op strings of web/src/components/features/pxe/ops.ts
// (e2e does not import from src).
const OPS = {
  start: 'POST /api/v1/pxe/start',
  stop: 'POST /api/v1/pxe/stop',
  register: 'POST /api/v1/pxe/devices',
  getDevice: 'GET /api/v1/pxe/devices/{id}',
  getByMAC: 'GET /api/v1/pxe/devices/mac/{mac}',
  remove: 'DELETE /api/v1/pxe/devices/{id}',
  updateState: 'PUT /api/v1/pxe/devices/{id}/state',
  setEnrolled: 'POST /api/v1/pxe/devices/{id}/enrolled',
  authorize: 'POST /api/v1/pxe/devices/{id}/authorize',
  quarantine: 'POST /api/v1/pxe/devices/{id}/quarantine',
  retry: 'POST /api/v1/pxe/devices/{id}/retry',
  events: 'GET /api/v1/pxe/devices/{id}/events',
} as const;

const DEVICES_PATH = '/api/v1/pxe/devices';
// A locally administered MAC, so it names no real machine.
const TEST_MAC = '02:00:00:00:20:62';
const NOT_OFFERED = 'not offered by this server';

interface Capability {
  enabled: boolean;
  reason: string;
}

/** The server's answers for the page's ops from its capabilities list. */
async function pxeCapabilities(sdk: PlatformClient): Promise<Record<string, Capability>> {
  const res = await sdk.capabilities.list();
  if (!res.success || !res.data) {
    throw new Error(`capabilities list failed: ${JSON.stringify(res.error)}`);
  }
  const out: Record<string, Capability> = {};
  for (const op of Object.values(OPS)) {
    const entry = res.data.capabilities.find((c) => c.op === op);
    out[op] = entry ? { enabled: entry.enabled, reason: entry.reason ?? '' } : { enabled: false, reason: NOT_OFFERED };
  }
  return out;
}

function devicesResponse(page: Page): Promise<Response> {
  return page.waitForResponse((r) => r.request().method() === 'GET' && new URL(r.url()).pathname === DEVICES_PATH);
}

/** The next answer to method on a PXE path ending with suffix. */
function writeResponse(page: Page, method: string, suffix: string): Promise<Response> {
  return page.waitForResponse(
    (r) =>
      r.request().method() === method &&
      new URL(r.url()).pathname.startsWith(DEVICES_PATH) &&
      new URL(r.url()).pathname.endsWith(suffix),
  );
}

/** Opens the page; false when the node answers that PXE is not configured. */
async function openPXEPage(page: Page): Promise<boolean> {
  const devices = devicesResponse(page);
  await page.goto('/networking/pxe');
  const r = await devices;
  if (r.status() === 503) {
    await expect(page.getByText(/pxe is not available on this node/i)).toBeVisible();
    return false;
  }
  await expect(page.getByText('All Devices', { exact: true })).toBeVisible();
  return r.ok();
}

/**
 * A button follows its op's capability: data-capability-enabled matches the
 * server's answer, and a withheld one is disabled with the reason as its title.
 */
async function expectGate(page: Page, name: string, cap: Capability): Promise<void> {
  const button = page.getByRole('button', { name });
  await expect(button).toHaveAttribute('data-capability-enabled', String(cap.enabled));
  if (!cap.enabled) {
    await expect(button).toBeDisabled();
    if (cap.reason && cap.reason !== NOT_OFFERED) await expect(button).toHaveAttribute('title', cap.reason);
  }
}

/** A write that answered: either it succeeded, or the page shows the server's refusal. */
async function expectAnswered(page: Page, r: Response): Promise<void> {
  if (r.ok()) return;
  const body = (await r.json().catch(() => ({}))) as { error?: unknown };
  const text = typeof body.error === 'string' ? body.error : '';
  if (text) await expect(page.getByText(text).first()).toBeVisible();
}

test.describe('PXE page (real server)', () => {
  test('redirects to login when not authenticated', async ({ page }) => {
    await page.goto('/networking/pxe');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });

  test('shows PXE as not available, or every control follows the capability gate', async ({ adminPage, sdk }) => {
    const caps = await pxeCapabilities(sdk);
    if (!(await openPXEPage(adminPage))) return;

    await expectGate(adminPage, 'Register Device', caps[OPS.register]);
    await expectGate(adminPage, 'Find by MAC', caps[OPS.getByMAC]);
    await expectGate(adminPage, 'Start service', caps[OPS.start]);
    await expectGate(adminPage, 'Stop service', caps[OPS.stop]);
  });

  test('registers, authorizes, quarantines, retries, inspects and removes a device', async ({ adminPage, sdk }) => {
    const caps = await pxeCapabilities(sdk);
    const flowOps = [
      OPS.register,
      OPS.getDevice,
      OPS.authorize,
      OPS.quarantine,
      OPS.retry,
      OPS.remove,
      OPS.events,
    ];
    const withheld = flowOps.filter((op) => !caps[op].enabled);
    test.skip(
      withheld.length > 0,
      `the server does not offer PXE (${withheld.join(', ')}): the real-server test daemon has no PXE section (plan Q2)`,
    );
    test.skip(!(await openPXEPage(adminPage)), 'the node answers that PXE is not configured');

    try {
      // Register through the UI.
      await adminPage.getByRole('button', { name: 'Register Device' }).click();
      await adminPage.getByLabel('MAC Address *').fill(TEST_MAC);
      const registered = adminPage.waitForResponse(
        (r) => r.request().method() === 'POST' && new URL(r.url()).pathname === DEVICES_PATH,
      );
      await adminPage.getByRole('button', { name: 'Register', exact: true }).click();
      expect((await registered).ok()).toBe(true);
      const authorize = adminPage.getByRole('button', { name: `Authorize ${TEST_MAC}` });
      await expect(authorize).toBeVisible();

      // Retry answers at once; authorize waits for a target VLAN and quarantine
      // for a reason, each typed into the confirmation dialog.
      await authorize.click();
      const authorizeDialog = adminPage.getByRole('dialog');
      await expect(authorizeDialog).toContainText(`Authorize device ${TEST_MAC}?`);
      await authorizeDialog.getByLabel('Target VLAN *').fill('100');
      const authorized = writeResponse(adminPage, 'POST', '/authorize');
      await authorizeDialog.getByRole('button', { name: 'Authorize', exact: true }).click();
      await expectAnswered(adminPage, await authorized);
      // A refused authorize leaves the dialog open; close it before going on.
      if (await authorizeDialog.isVisible()) await adminPage.keyboard.press('Escape');

      await adminPage.getByRole('button', { name: `Quarantine ${TEST_MAC}` }).click();
      const confirm = adminPage.getByRole('dialog');
      await expect(confirm).toContainText(`Quarantine device ${TEST_MAC}?`);
      await confirm.getByLabel('Reason *').fill('e2e quarantine');
      const quarantined = writeResponse(adminPage, 'POST', '/quarantine');
      await confirm.getByRole('button', { name: 'Quarantine' }).click();
      await expectAnswered(adminPage, await quarantined);

      const retried = writeResponse(adminPage, 'POST', '/retry');
      await adminPage.getByRole('button', { name: `Retry ${TEST_MAC}` }).click();
      await expectAnswered(adminPage, await retried);

      // Details: the device and its events.
      const events = writeResponse(adminPage, 'GET', '/events');
      await adminPage.getByRole('button', { name: `Details ${TEST_MAC}` }).click();
      const details = adminPage.getByRole('dialog');
      await expect(details.getByTestId('pxe-device-fields')).toContainText(TEST_MAC);
      expect((await events).ok()).toBe(true);
      await expect(details.getByTestId('pxe-device-events')).toBeVisible();
      await adminPage.keyboard.press('Escape');

      // Remove after the confirm; the row leaves the list.
      await adminPage.getByRole('button', { name: `Remove ${TEST_MAC}` }).click();
      const removeDialog = adminPage.getByRole('dialog');
      await expect(removeDialog).toContainText(`Remove device ${TEST_MAC}?`);
      const removed = adminPage.waitForResponse(
        (r) => r.request().method() === 'DELETE' && new URL(r.url()).pathname.startsWith(`${DEVICES_PATH}/`),
      );
      await removeDialog.getByRole('button', { name: 'Remove' }).click();
      expect((await removed).ok()).toBe(true);
      await expect(adminPage.getByRole('button', { name: `Authorize ${TEST_MAC}` })).toHaveCount(0);
    } finally {
      // Leave no test device behind when a step failed before Remove.
      const left = await sdk.pxe.getDeviceByMAC(TEST_MAC).catch(() => null);
      if (left?.success && left.data?.device?.id) {
        await sdk.pxe.removeDevice(left.data.device.id).catch(() => null);
      }
    }
  });
});

/** Waits for the page's own GET on exactly this path. */
function apiResponse(page: Page, path: string): Promise<Response> {
  return page.waitForResponse(
    (r) => r.request().method() === 'GET' && new URL(r.url()).pathname === path,
  );
}

test.describe('PXE page', () => {
  test('the PXE page shows what the server answers for its devices', async ({ adminPage }) => {
    const devicesRes = apiResponse(adminPage, '/api/v1/pxe/devices');
    const statusRes = apiResponse(adminPage, '/api/v1/pxe/status');
    await adminPage.goto('/networking/pxe');
    const devices = await devicesRes;
    const status = await statusRes;

    if (devices.ok() && status.ok()) {
      const body = unwrapPayload<{ devices?: Array<{ macAddress: string }> }>(await devices.json());
      const listed = body.devices ?? [];
      await expect(adminPage.getByText('All Devices', { exact: true })).toBeVisible();
      // The All Devices table is the page's last table.
      const rows = adminPage.getByRole('table').last().locator('tbody tr');
      if (listed.length === 0) {
        await expect(rows).toHaveCount(1);
        await expect(rows.first()).toContainText('No devices found');
      } else {
        await expect(rows).toHaveCount(listed.length);
        for (const device of listed) {
          await expect(rows.filter({ hasText: device.macAddress })).toHaveCount(1);
        }
      }
    } else {
      // A refused read: the service-unavailable state (503) or the error state.
      await expect(
        adminPage.getByText(/not configured on this node|Error Loading PXE Boot/).first(),
      ).toBeVisible();
      await expect(adminPage.getByText('All Devices', { exact: true })).toHaveCount(0);
    }
  });
});

test.describe('PXE device page', () => {
  test('the PXE device page gates its controls on the server\'s capabilities', async ({
    adminPage,
    sdk,
  }) => {
    const res = await sdk.capabilities.list();
    expect(res.success, JSON.stringify(res.error)).toBeTruthy();
    const listed = new Map((res.data?.capabilities ?? []).map((c) => [c.op, c]));

    await adminPage.goto('/networking/pxe/devices/02:00:00:00:00:01');
    for (const [name, op] of [
      ['Start PXE service', 'POST /api/v1/pxe/start'],
      ['Stop PXE service', 'POST /api/v1/pxe/stop'],
    ] as const) {
      const button = adminPage.getByRole('button', { name, exact: true });
      const cap = listed.get(op);
      const enabled = cap?.enabled === true;
      await expect(button).toHaveAttribute('data-capability-op', op);
      await expect(button).toHaveAttribute('data-capability-enabled', enabled ? 'true' : 'false');
      if (!enabled) {
        await expect(button).toBeDisabled();
        await expect(button).toHaveAttribute('title', cap ? (cap.reason ?? '') : NOT_OFFERED);
      }
    }
  });
});
