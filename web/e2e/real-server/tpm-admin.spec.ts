import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * The TPM admin page against the real platformd on the TPM simulator (#2068,
 * epic #1665): GetCapabilities, GetPlatformAttributes, Provision, Clear,
 * CreateAK and DeleteAK.
 *
 * No page.route mocks: each control first asserts its capability gate
 * against the server's own GET /api/v1/capabilities listing; a control the
 * server does not offer must be disabled with the reason, and a click on it
 * must send nothing.
 *
 * The spec never provisions, clears, or creates the platform AK: Provision
 * and Create AK are checked visible and gated only, and Clear (with its own
 * Lockout password field) has its window.confirm dismissed, so no POST
 * /api/v1/tpm/clear leaves the page. The page offers no Delete AK: the AK is
 * the TPM-resident IAK, and the spec checks through the SDK that the server
 * refuses DeleteAK and the AK stays.
 */

const CAPS_OP = 'GET /api/v1/tpm/capabilities';
const PLATFORM_OP = 'GET /api/v1/tpm/platform';
const PROVISION_OP = 'POST /api/v1/tpm/provision';
const CLEAR_OP = 'POST /api/v1/tpm/clear';
const CREATE_AK_OP = 'POST /api/v1/tpm/ak';
const DELETE_AK_OP = 'DELETE /api/v1/tpm/ak';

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
  await expect(control).toBeVisible();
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

/** Records every request the page sends under /api/v1/tpm/. */
function tpmRequests(page: Page): string[] {
  const sent: string[] = [];
  page.on('request', (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith('/api/v1/tpm/')) sent.push(`${r.method()} ${path}`);
  });
  return sent;
}

/** Waits for the page's own request of method to a path matching path. */
function apiResponse(page: Page, method: string, path: RegExp): Promise<Response> {
  return page.waitForResponse((r) => r.request().method() === method && path.test(new URL(r.url()).pathname));
}

/** A clicked control the server does not offer sends no request. */
async function assertWithheld(page: Page, control: Locator, sent: string[], route: string): Promise<void> {
  await control.click({ force: true });
  await page.waitForLoadState('networkidle');
  expect(sent).not.toContain(route);
}

function button(page: Page, name: string): Locator {
  return page.getByRole('button', { name, exact: true });
}

test.describe('TPM admin access', () => {
  test('redirects the admin page to login when not authenticated', async ({ page }) => {
    await page.goto('/tpm/admin');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });
});

test.describe('TPM admin reads', () => {
  test("Refresh shows what the server's GET /tpm/capabilities answered", async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');
    await expect(adminPage.getByRole('heading', { name: 'TPM Admin' })).toBeVisible();

    const refresh = button(adminPage, 'Refresh');
    if (!(await assertGate(sdk, refresh, CAPS_OP))) {
      await assertWithheld(adminPage, refresh, sent, CAPS_OP);
      return;
    }

    const answered = apiResponse(adminPage, 'GET', /^\/api\/v1\/tpm\/capabilities$/);
    await refresh.click();
    const resp = await answered;
    if (resp.ok()) {
      const caps = unwrapPayload<{ algorithms?: string[] }>(await resp.json());
      await expect(adminPage.getByText('Algorithms', { exact: true })).toBeVisible();
      const first = caps.algorithms?.[0];
      if (first) await expect(adminPage.getByText(first, { exact: true }).first()).toBeVisible();
    } else {
      await expect(adminPage.getByTestId('capabilities-error')).toBeVisible();
    }
  });

  test("shows what the server's GET /tpm/platform answered", async ({ adminPage, sdk }) => {
    const cap = await serverCapability(sdk, PLATFORM_OP);
    if (cap?.enabled !== true) {
      const sent = tpmRequests(adminPage);
      await adminPage.goto('/tpm/admin');
      await adminPage.waitForLoadState('networkidle');
      expect(sent).not.toContain(PLATFORM_OP);
      return;
    }

    const answered = apiResponse(adminPage, 'GET', /^\/api\/v1\/tpm\/platform$/);
    await adminPage.goto('/tpm/admin');
    const resp = await answered;
    if (resp.ok()) {
      const platform = unwrapPayload<{ isFips?: boolean }>(await resp.json());
      const fips = platform.isFips === undefined ? '-' : platform.isFips ? 'yes' : 'no';
      await expect(adminPage.getByTestId('platform-fips')).toHaveText(fips);
    } else {
      await expect(adminPage.getByTestId('platform-error')).toBeVisible();
    }
  });
});

test.describe('TPM admin writes', () => {
  test('Provision is shown and gated, and never sent', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');

    const provision = button(adminPage, 'Provision');
    if (!(await assertGate(sdk, provision, PROVISION_OP))) {
      await assertWithheld(adminPage, provision, sent, PROVISION_OP);
      return;
    }
    // Provision sends on one click (no confirm), so the spec does not click it.
    await expect(provision).toBeEnabled();
    expect(sent).not.toContain(PROVISION_OP);
  });

  test('Clear asks first, and a dismissed confirm sends nothing', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');

    const clear = button(adminPage, 'Clear');
    if (!(await assertGate(sdk, clear, CLEAR_OP))) {
      await assertWithheld(adminPage, clear, sent, CLEAR_OP);
      return;
    }

    await expect(adminPage.getByLabel('Lockout password')).toBeVisible();
    let asked = '';
    adminPage.once('dialog', (d) => {
      asked = d.message();
      void d.dismiss();
    });
    await clear.click();
    await adminPage.waitForLoadState('networkidle');
    expect(asked).toContain('Clear the TPM?');
    expect(sent).not.toContain(CLEAR_OP);
  });

  test('Create AK is shown and gated, and never sent', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');

    const create = button(adminPage, 'Create AK');
    if (!(await assertGate(sdk, create, CREATE_AK_OP))) {
      await assertWithheld(adminPage, create, sent, CREATE_AK_OP);
      return;
    }
    // A new AK would replace the platform AK the other TPM specs read: not clicked.
    await expect(create).toBeEnabled();
    expect(sent).not.toContain(CREATE_AK_OP);
  });

  test('offers no Delete AK, and the server refuses DeleteAK', async ({ adminPage, sdk }) => {
    await adminPage.goto('/tpm/admin');
    await expect(adminPage.getByRole('heading', { name: 'TPM Admin' })).toBeVisible();
    await expect(button(adminPage, 'Delete AK')).toHaveCount(0);

    const cap = await serverCapability(sdk, DELETE_AK_OP);
    if (cap?.enabled !== true) return;

    // The AK is the device IAK: DeleteAK refuses it and evicts nothing.
    const before = await sdk.tpm.getAK();
    expect(before.success, `GetAK failed: ${JSON.stringify(before.error)}`).toBeTruthy();
    const handle = before.data?.handle;
    expect(handle).toBeDefined();
    const res = await sdk.tpm.deleteAK({ handle: handle as number });
    expect(res.success).toBe(false);
    expect(res.error?.message).toContain('not evicted');
    const after = await sdk.tpm.getAK();
    expect(after.success, `GetAK failed: ${JSON.stringify(after.error)}`).toBeTruthy();
    expect(after.data?.handle).toBe(handle);
  });
});
