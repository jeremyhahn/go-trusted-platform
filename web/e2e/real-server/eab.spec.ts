import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * EAB credentials against the real platformd (#2050, EABService slice 1,
 * epic #1665): ListCredentials, CreateCredential, GetCredential,
 * RevokeCredential and DeleteCredential on /ca/eab; slice 2 adds
 * GetCredentialByKeyID, ValidateCredential, GetCredentialQRCode and
 * GetEnrollmentURL; slice 3 adds MarkCredentialUsed (gate only: the
 * revoke below needs an ACTIVE row) and CleanupExpiredCredentials (run
 * only for a made-up tenant, so nothing real is removed).
 *
 * No page.route mocks: every assertion compares the page with what the
 * server answered the page itself, or with a read through the SDK. Each
 * control first asserts its capability gate against the server's own
 * listing; a control the server does not offer must be disabled with the
 * reason, and a click on it must send nothing.
 */

const LIST_OP = 'GET /api/v1/eab/credentials';
const CREATE_OP = 'POST /api/v1/eab/credentials';
const GET_OP = 'GET /api/v1/eab/credentials/{id:[0-9]+}';
const REVOKE_OP = 'POST /api/v1/eab/credentials/{id:[0-9]+}/revoke';
const DELETE_OP = 'DELETE /api/v1/eab/credentials/{id:[0-9]+}';
const KEY_OP = 'GET /api/v1/eab/credentials/key/{key}';
const VALIDATE_OP = 'POST /api/v1/eab/credentials/validate';
const QRCODE_OP = 'GET /api/v1/eab/credentials/{id:[0-9]+}/qrcode';
const URL_OP = 'GET /api/v1/eab/credentials/{id:[0-9]+}/url';
const USED_OP = 'POST /api/v1/eab/credentials/{id:[0-9]+}/used';
const CLEANUP_OP = 'POST /api/v1/eab/credentials/cleanup';
const EAB_OPS = [
  LIST_OP,
  CREATE_OP,
  GET_OP,
  REVOKE_OP,
  DELETE_OP,
  KEY_OP,
  VALIDATE_OP,
  QRCODE_OP,
  URL_OP,
  USED_OP,
  CLEANUP_OP,
];

interface ServerCapability {
  op: string;
  enabled: boolean;
  reason?: string;
}

/** The server's capabilities listing. */
async function serverCapabilities(sdk: PlatformClient): Promise<ServerCapability[]> {
  const listing = await sdk.capabilities.list();
  expect(listing.success, `capabilities listing failed: ${JSON.stringify(listing.error)}`).toBeTruthy();
  return listing.data?.capabilities ?? [];
}

/** The server's own answer for op, or undefined when it does not list it. */
async function serverCapability(sdk: PlatformClient, op: string): Promise<ServerCapability | undefined> {
  return (await serverCapabilities(sdk)).find((c) => c.op === op);
}

/** Asserts the gate of control against the server's listing; returns whether it is offered. */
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

/** Records every request the page sends under /api/v1/eab/. */
function eabRequests(page: Page): string[] {
  const sent: string[] = [];
  page.on('request', (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith('/api/v1/eab/')) sent.push(`${r.method()} ${path}`);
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

/** The server's refusal message, when its body carries one. */
async function refusalText(resp: Response): Promise<string | undefined> {
  try {
    const body = (await resp.json()) as { error?: unknown; message?: unknown };
    const text = typeof body.error === 'string' ? body.error : body.message;
    return typeof text === 'string' && text ? text : undefined;
  } catch {
    return undefined;
  }
}

test.describe('EAB credentials access', () => {
  test('redirects the EAB page to login when not authenticated', async ({ page }) => {
    await page.goto('/ca/eab');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });
});

test.describe('EAB credentials', () => {
  test('every op the page gates is in GET /api/v1/capabilities', async ({ sdk }) => {
    const listed = (await serverCapabilities(sdk)).map((c) => c.op);
    for (const op of EAB_OPS) {
      expect(listed, `capabilities lists ${op}`).toContain(op);
    }
  });

  test('the list shows what the server answers, or is withheld', async ({ adminPage, sdk }) => {
    const cap = await serverCapability(sdk, LIST_OP);
    if (cap?.enabled !== true) {
      const sent = eabRequests(adminPage);
      await adminPage.goto('/ca/eab');
      await expect(adminPage.getByTestId('eab-list-withheld')).toBeVisible();
      await adminPage.waitForLoadState('networkidle');
      expect(sent).not.toContain('GET /api/v1/eab/credentials');
      return;
    }

    const answered = apiResponse(adminPage, 'GET', /^\/api\/v1\/eab\/credentials$/);
    await adminPage.goto('/ca/eab');
    const resp = await answered;

    if (!resp.ok()) {
      await expect(adminPage.getByTestId('eab-list-error')).toBeVisible();
      return;
    }
    const listed = unwrapPayload<{ credentials?: { keyId: string }[] }>(await resp.json());
    const credentials = listed.credentials ?? [];
    if (credentials.length === 0) {
      await expect(adminPage.getByTestId('eab-list-empty')).toBeVisible();
    } else {
      await expect(adminPage.getByTestId('eab-row')).toHaveCount(credentials.length);
      await expect(adminPage.getByText(credentials[0].keyId, { exact: true }).first()).toBeVisible();
    }
  });

  test('creating a credential shows the HMAC key once, and the enabled lifecycle succeeds', async ({
    adminPage,
    sdk,
    tenant,
  }) => {
    const sent = eabRequests(adminPage);
    await adminPage.goto('/ca/eab');

    const open = adminPage.getByRole('button', { name: 'Create', exact: true });
    if (!(await assertGate(sdk, open, CREATE_OP))) {
      await assertWithheld(adminPage, open, sent, 'POST /api/v1/eab/credentials');
      return;
    }
    await open.click();
    await adminPage.getByLabel('Profile ID').fill('1');
    // A system-tenant caller keeps the request's tenant, and the server refuses an empty one.
    // exact: the cleanup form's 'Cleanup tenant ID (optional)' also contains this label text.
    await adminPage.getByLabel('Tenant ID (optional)', { exact: true }).fill(tenant.id);
    await adminPage.getByLabel('Expires in (seconds)').fill('3600');

    const answered = apiResponse(adminPage, 'POST', /^\/api\/v1\/eab\/credentials$/);
    await adminPage.getByRole('button', { name: 'Create credential' }).click();
    const resp = await answered;
    expect(resp.ok(), `CreateCredential answers ok: ${await refusalText(resp)}`).toBe(true);

    const created = unwrapPayload<{ credential?: { id: number; keyId: string; hmacKey: string } }>(await resp.json());
    expect(created.credential?.hmacKey, 'CreateCredential returns the HMAC key').toBeTruthy();
    await expect(adminPage.getByTestId('eab-hmac-key')).toHaveText(created.credential?.hmacKey ?? '');
    await expect(adminPage.getByText(/not shown again/i)).toBeVisible();

    // The key is shown once: the server's own read of the credential carries none.
    const id = created.credential?.id ?? 0;
    const read = await sdk.eab.get(id);
    if (read.success) {
      expect((read.data?.credential as { hmacKey?: string } | undefined)?.hmacKey ?? '').toBe('');
    }
    await adminPage.getByRole('button', { name: 'Done' }).click();

    // Row controls on the new credential: view, revoke, delete, each behind its gate.
    const keyId = created.credential?.keyId ?? '';
    const view = adminPage.getByRole('button', { name: `View ${keyId}` });
    await expect(view).toBeVisible();
    if (await assertGate(sdk, view, GET_OP)) {
      const got = apiResponse(adminPage, 'GET', new RegExp(`^/api/v1/eab/credentials/${id}$`));
      await view.click();
      const gotResp = await got;
      expect(gotResp.ok(), `GetCredential answers ok: ${await refusalText(gotResp)}`).toBe(true);
      await expect(adminPage.getByTestId('eab-detail')).toContainText(keyId);

      const qr = adminPage.getByRole('button', { name: 'Show QR code' });
      if (await assertGate(sdk, qr, QRCODE_OP)) {
        const shown = apiResponse(adminPage, 'GET', new RegExp(`^/api/v1/eab/credentials/${id}/qrcode$`));
        await qr.click();
        const qrResp = await shown;
        expect(qrResp.ok(), `GetCredentialQRCode answers ok: ${await refusalText(qrResp)}`).toBe(true);
        const body = unwrapPayload<{ qrCode?: string; contentType?: string }>(await qrResp.json());
        await expect(adminPage.getByTestId('eab-qrcode')).toHaveAttribute(
          'src',
          `data:${body.contentType ?? ''};base64,${body.qrCode ?? ''}`,
        );
      } else {
        await assertWithheld(adminPage, qr, sent, `GET /api/v1/eab/credentials/${id}/qrcode`);
      }

      const urlButton = adminPage.getByRole('button', { name: 'Get enrollment URL' });
      if (await assertGate(sdk, urlButton, URL_OP)) {
        const answeredURL = apiResponse(adminPage, 'GET', new RegExp(`^/api/v1/eab/credentials/${id}/url$`));
        await urlButton.click();
        const urlResp = await answeredURL;
        expect(urlResp.ok(), `GetEnrollmentURL answers ok: ${await refusalText(urlResp)}`).toBe(true);
        const body = unwrapPayload<{ url?: string }>(await urlResp.json());
        await expect(adminPage.getByTestId('eab-enrollment-url')).toHaveText(body.url ?? '');
      } else {
        await assertWithheld(adminPage, urlButton, sent, `GET /api/v1/eab/credentials/${id}/url`);
      }

      // Gate only: never click it when offered, the revoke below needs an ACTIVE row.
      const markUsedButton = adminPage.getByRole('button', { name: 'Mark used' });
      if (!(await assertGate(sdk, markUsedButton, USED_OP))) {
        await assertWithheld(adminPage, markUsedButton, sent, `POST /api/v1/eab/credentials/${id}/used`);
      }
    }

    // Look the new credential up by its key ID.
    const lookup = adminPage.getByTestId('eab-lookup');
    await lookup.getByLabel('Key ID').fill(keyId);
    const lookUp = adminPage.getByRole('button', { name: 'Look up' });
    if (await assertGate(sdk, lookUp, KEY_OP)) {
      const looked = apiResponse(adminPage, 'GET', /^\/api\/v1\/eab\/credentials\/key\//);
      await lookUp.click();
      const lookedResp = await looked;
      expect(lookedResp.ok(), `GetCredentialByKeyID answers ok: ${await refusalText(lookedResp)}`).toBe(true);
      await expect(adminPage.getByTestId('eab-lookup-result')).toContainText(keyId);
    } else {
      await assertWithheld(adminPage, lookUp, sent, `GET /api/v1/eab/credentials/key/${keyId}`);
    }

    adminPage.on('dialog', (d) => void d.accept());
    const revoke = adminPage.getByRole('button', { name: `Revoke ${keyId}` });
    if (await assertGate(sdk, revoke, REVOKE_OP)) {
      const revoked = apiResponse(adminPage, 'POST', new RegExp(`^/api/v1/eab/credentials/${id}/revoke$`));
      await revoke.click();
      const revokeResp = await revoked;
      expect(revokeResp.ok(), `RevokeCredential answers ok: ${await refusalText(revokeResp)}`).toBe(true);
      // The server persisted the revocation, and the refreshed row shows it.
      const afterRevoke = await sdk.eab.get(id);
      expect(afterRevoke.success, 'GetCredential reads the revoked credential back').toBe(true);
      expect(String((afterRevoke.data?.credential as { status?: unknown } | undefined)?.status ?? '')).toMatch(
        /REVOKED$/,
      );
      await expect(adminPage.getByRole('row').filter({ hasText: keyId })).toContainText('REVOKED');
    }
    const del = adminPage.getByRole('button', { name: `Delete ${keyId}` });
    if (await assertGate(sdk, del, DELETE_OP)) {
      const deleted = apiResponse(adminPage, 'DELETE', new RegExp(`^/api/v1/eab/credentials/${id}$`));
      await del.click();
      const deleteResp = await deleted;
      expect(deleteResp.ok(), `DeleteCredential answers ok: ${await refusalText(deleteResp)}`).toBe(true);
      // The server no longer has the credential, and its row is gone.
      const afterDelete = await sdk.eab.get(id);
      expect(afterDelete.success, 'GetCredential of a deleted credential fails').toBe(false);
      await expect(adminPage.getByRole('button', { name: `Delete ${keyId}` })).toHaveCount(0);
    }
  });

  test('Create refuses a missing or invalid Profile ID and shows no HMAC key', async ({ adminPage, sdk }) => {
    const sent = eabRequests(adminPage);
    await adminPage.goto('/ca/eab');

    const open = adminPage.getByRole('button', { name: 'Create', exact: true });
    if (!(await assertGate(sdk, open, CREATE_OP))) {
      await assertWithheld(adminPage, open, sent, 'POST /api/v1/eab/credentials');
      return;
    }
    await open.click();
    await adminPage.getByLabel('Expires in (seconds)').fill('3600');
    const submit = adminPage.getByRole('button', { name: 'Create credential' });
    for (const profile of ['', '0', 'abc', '-1']) {
      await adminPage.getByLabel('Profile ID').fill(profile);
      // The page's own validation keeps Create disabled, so nothing reaches the server.
      await expect(submit, `Create stays disabled for Profile ID ${JSON.stringify(profile)}`).toBeDisabled();
    }
    expect(sent.filter((r) => r === 'POST /api/v1/eab/credentials')).toHaveLength(0);
    await expect(adminPage.getByTestId('eab-hmac-key')).toHaveCount(0);
  });

  test('validate is gated, and a made-up key ID and HMAC key are not valid', async ({ adminPage, sdk }) => {
    const sent = eabRequests(adminPage);
    await adminPage.goto('/ca/eab');

    // Never a real key: a made-up pair the server cannot match.
    const form = adminPage.getByTestId('eab-validate');
    await form.getByLabel('Key ID').fill('e2e-no-such-key-id');
    await form.getByLabel('HMAC key').fill('bm90LWEtcmVhbC1rZXk');
    await expect(form.getByLabel('HMAC key')).toHaveAttribute('type', 'password');

    const validate = adminPage.getByRole('button', { name: 'Validate', exact: true });
    if (!(await assertGate(sdk, validate, VALIDATE_OP))) {
      await assertWithheld(adminPage, validate, sent, 'POST /api/v1/eab/credentials/validate');
      return;
    }
    const answered = apiResponse(adminPage, 'POST', /^\/api\/v1\/eab\/credentials\/validate$/);
    await validate.click();
    const resp = await answered;
    if (!resp.ok()) {
      await expect(adminPage.getByText(/ValidateCredential failed/).first()).toBeVisible();
      return;
    }
    const body = unwrapPayload<{ valid?: boolean; errorMessage?: string }>(await resp.json());
    expect(body.valid ?? false).toBe(false);
    await expect(adminPage.getByTestId('eab-validate-result')).toHaveText(body.errorMessage || 'Invalid');
    await expect(adminPage.getByText('bm90LWEtcmVhbC1rZXk')).toHaveCount(0);
  });

  test('cleanup of expired credentials is gated, and shows the count the server answered', async ({
    adminPage,
    sdk,
  }) => {
    const sent = eabRequests(adminPage);
    await adminPage.goto('/ca/eab');
    adminPage.on('dialog', (d) => void d.accept());

    const cleanupButton = adminPage.getByRole('button', { name: 'Clean up expired' });
    if (!(await assertGate(sdk, cleanupButton, CLEANUP_OP))) {
      await assertWithheld(adminPage, cleanupButton, sent, 'POST /api/v1/eab/credentials/cleanup');
      return;
    }
    // A made-up tenant, so nothing real is removed.
    await adminPage.getByLabel('Cleanup tenant ID (optional)').fill('e2e-no-such-tenant');
    const answered = apiResponse(adminPage, 'POST', /^\/api\/v1\/eab\/credentials\/cleanup$/);
    await cleanupButton.click();
    const resp = await answered;
    if (!resp.ok()) {
      await expect(adminPage.getByText(/CleanupExpiredCredentials failed/).first()).toBeVisible();
      return;
    }
    const body = unwrapPayload<{ deletedCount?: number }>(await resp.json());
    await expect(adminPage.getByTestId('eab-cleanup-result')).toHaveText(
      `Removed ${body.deletedCount ?? 0} expired credentials`,
    );
  });
});
