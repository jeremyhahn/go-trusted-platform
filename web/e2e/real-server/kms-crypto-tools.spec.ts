import type { Page, Request, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/*
 * The KMS Crypto tools page on /kms/encrypt against the real server (#2057,
 * UI epic #1665). Each card's result is compared with what the server
 * answered to its KMS route, or, when the server does not offer the route,
 * the button is checked to be withheld with the server's reason and a click
 * sends nothing. The Key Versions card lists the versions of a named key
 * as the server answers them. No page.route mocks.
 */

const STATUS_OP = 'GET /api/v1/kms/backend/status';
const HASH_OP = 'POST /api/v1/kms/hash';
const RANDOM_OP = 'POST /api/v1/kms/random';
const HMAC_OP = 'POST /api/v1/kms/hmac/{name}';
const VERIFY_OP = 'POST /api/v1/kms/hmac/{name}/verify';
const DATA_KEY_OP = 'POST /api/v1/kms/data-keys';
const WRAPPED_OP = 'POST /api/v1/kms/data-keys/wrapped';
const VERSIONS_OP = 'GET /api/v1/kms/keys/{name}/versions';
const KMS_OPS = [STATUS_OP, HASH_OP, RANDOM_OP, HMAC_OP, VERIFY_OP, DATA_KEY_OP, WRAPPED_OP, VERSIONS_OP];

const STATUS_PATH = '/api/v1/kms/backend/status';
const HASH_PATH = '/api/v1/kms/hash';
const RANDOM_PATH = '/api/v1/kms/random';
const DATA_KEY_PATH = '/api/v1/kms/data-keys';
const WRAPPED_PATH = '/api/v1/kms/data-keys/wrapped';
const NOT_OFFERED = 'not offered by this server';

// Key names the spec makes up: the server most likely holds no such key and
// refuses, which the page must show; when it does hold one, the page must
// show its answer.
const HMAC_KEY = 'e2e-crypto-tools-hmac';
const KEK = 'e2e-crypto-tools-kek';
const WRAPPING_KEY = 'e2e-crypto-tools-wrap';
const HMAC_PATH = `/api/v1/kms/hmac/${HMAC_KEY}`;
const VERIFY_PATH = `/api/v1/kms/hmac/${HMAC_KEY}/verify`;
const VERSIONS_KEY = 'e2e-crypto-tools-versions';
const VERSIONS_PATH = `/api/v1/kms/keys/${VERSIONS_KEY}/versions`;

interface Capability {
  enabled: boolean;
  reason: string;
}

/** The server's answers for every KMS crypto op from its capabilities list. */
async function kmsCapabilities(sdk: PlatformClient): Promise<Record<string, Capability>> {
  const res = await sdk.capabilities.list();
  if (!res.success || !res.data) {
    throw new Error(`capabilities list failed: ${JSON.stringify(res.error)}`);
  }
  const out: Record<string, Capability> = {};
  for (const op of KMS_OPS) {
    const entry = res.data.capabilities.find((c) => c.op === op);
    out[op] = entry ? { enabled: entry.enabled, reason: entry.reason ?? '' } : { enabled: false, reason: NOT_OFFERED };
  }
  return out;
}

function isCall(r: Request, method: string, path: string): boolean {
  return r.method() === method && new URL(r.url()).pathname === path;
}

function answerTo(page: Page, method: string, path: string): Promise<Response> {
  return page.waitForResponse((r) => isCall(r.request(), method, path));
}

/** The error text of a refused answer, from the control plane's error envelope. */
async function refusalText(r: Response): Promise<string> {
  const body = (await r.json().catch(() => ({}))) as { error?: unknown; message?: unknown };
  if (typeof body.error === 'string') return body.error;
  if (body.error && typeof body.error === 'object' && 'message' in body.error) {
    return String((body.error as { message: unknown }).message);
  }
  return typeof body.message === 'string' ? body.message : '';
}

function b64Hex(b64: string): string {
  return Buffer.from(b64, 'base64').toString('hex');
}

async function openTools(page: Page): Promise<void> {
  await page.goto('/kms/encrypt');
  await expect(page.getByRole('heading', { name: 'Crypto Tools' })).toBeVisible();
}

/** Withheld: the button is disabled with the server's reason and a click sends nothing. */
async function expectWithheld(page: Page, name: string, cap: Capability, method: string, path: string): Promise<void> {
  const seen: string[] = [];
  page.on('request', (req) => {
    if (isCall(req, method, path)) seen.push(req.url());
  });
  await openTools(page);
  const button = page.getByRole('button', { name, exact: true });
  await expect(button).toHaveAttribute('data-capability-enabled', 'false');
  await expect(button).toBeDisabled();
  if (cap.reason && cap.reason !== NOT_OFFERED) await expect(button).toHaveAttribute('title', cap.reason);
  await button.click({ force: true });
  expect(seen).toEqual([]);
}

/** Clicks an enabled button and returns the server's answer to its route. */
async function press(page: Page, name: string, method: string, path: string): Promise<Response> {
  const button = page.getByRole('button', { name, exact: true });
  await expect(button).toHaveAttribute('data-capability-enabled', 'true');
  const res = answerTo(page, method, path);
  await button.click();
  return res;
}

/** A refused answer shows the page's failure toast with the server's reason. */
async function expectRefusal(page: Page, r: Response, title: string, testId: string): Promise<void> {
  const text = await refusalText(r);
  await expect(page.getByText(title).first()).toBeVisible();
  if (text) await expect(page.getByText(text).first()).toBeVisible();
  await expect(page.getByTestId(testId)).toHaveCount(0);
}

test.describe('KMS Crypto tools (real server)', () => {
  test('redirects to login when not authenticated', async ({ page }) => {
    await page.goto('/kms/encrypt');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });

  test('Backend status shows what the server answers, or is withheld', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    if (!caps[STATUS_OP].enabled) {
      await expectWithheld(adminPage, 'Refresh', caps[STATUS_OP], 'GET', STATUS_PATH);
      return;
    }
    const res = answerTo(adminPage, 'GET', STATUS_PATH);
    await openTools(adminPage);
    const r = await res;
    if (!r.ok()) {
      const text = await refusalText(r);
      if (text) await expect(adminPage.getByText(text).first()).toBeVisible();
      return;
    }
    const answer = unwrapPayload<{ backend_type?: string; status?: string }>(await r.json());
    if (answer.backend_type) await expect(adminPage.getByText(answer.backend_type, { exact: true }).first()).toBeVisible();
    if (answer.status) await expect(adminPage.getByText(answer.status, { exact: true }).first()).toBeVisible();
  });

  test('Hash shows the digest the server answers, or is withheld', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    if (!caps[HASH_OP].enabled) {
      await expectWithheld(adminPage, 'Hash', caps[HASH_OP], 'POST', HASH_PATH);
      return;
    }
    await openTools(adminPage);
    await adminPage.getByLabel('Data to hash', { exact: true }).fill('real-server crypto tools');
    const r = await press(adminPage, 'Hash', 'POST', HASH_PATH);
    if (!r.ok()) {
      await expectRefusal(adminPage, r, 'Hash failed', 'hash-digest');
      return;
    }
    const answer = unwrapPayload<{ digest?: string }>(await r.json());
    await expect(adminPage.getByTestId('hash-digest')).toHaveText(b64Hex(answer.digest ?? ''));
  });

  test('Random shows the bytes the server answers, or is withheld', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    if (!caps[RANDOM_OP].enabled) {
      await expectWithheld(adminPage, 'Generate Random', caps[RANDOM_OP], 'POST', RANDOM_PATH);
      return;
    }
    await openTools(adminPage);
    await adminPage.getByLabel('Byte count', { exact: true }).fill('16');
    const r = await press(adminPage, 'Generate Random', 'POST', RANDOM_PATH);
    if (!r.ok()) {
      await expectRefusal(adminPage, r, 'Random failed', 'kms-random-bytes');
      return;
    }
    const answer = unwrapPayload<{ bytes?: string }>(await r.json());
    await expect(adminPage.getByTestId('kms-random-bytes')).toHaveText(b64Hex(answer.bytes ?? ''));
  });

  test('HMAC compute and verify show what the server answers, or are withheld', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    if (!caps[HMAC_OP].enabled) {
      await expectWithheld(adminPage, 'Compute HMAC', caps[HMAC_OP], 'POST', HMAC_PATH);
      return;
    }
    await openTools(adminPage);
    await adminPage.getByLabel('HMAC key name', { exact: true }).fill(HMAC_KEY);
    await adminPage.getByLabel('Message', { exact: true }).fill('real-server crypto tools');
    const r = await press(adminPage, 'Compute HMAC', 'POST', HMAC_PATH);
    if (!r.ok()) {
      await expectRefusal(adminPage, r, 'HMAC failed', 'hmac-verdict');
      return;
    }
    const answer = unwrapPayload<{ hmac?: string }>(await r.json());
    await expect(adminPage.getByLabel('HMAC (base64)', { exact: true })).toHaveValue(answer.hmac ?? '');

    if (!caps[VERIFY_OP].enabled) {
      await expectWithheld(adminPage, 'Verify HMAC', caps[VERIFY_OP], 'POST', VERIFY_PATH);
      return;
    }
    const v = await press(adminPage, 'Verify HMAC', 'POST', VERIFY_PATH);
    if (!v.ok()) {
      await expectRefusal(adminPage, v, 'Verify HMAC failed', 'hmac-verdict');
      return;
    }
    const verdict = unwrapPayload<{ valid?: boolean }>(await v.json());
    // The server's own HMAC over the same message verifies.
    expect(verdict.valid).toBe(true);
    await expect(adminPage.getByTestId('hmac-verdict')).toHaveText('Valid');
  });

  test('Data key shows both keys the server answers, or is withheld', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    if (!caps[DATA_KEY_OP].enabled) {
      await expectWithheld(adminPage, 'Generate Data Key', caps[DATA_KEY_OP], 'POST', DATA_KEY_PATH);
      return;
    }
    await openTools(adminPage);
    await adminPage.getByLabel('Key encryption key name', { exact: true }).fill(KEK);
    const r = await press(adminPage, 'Generate Data Key', 'POST', DATA_KEY_PATH);
    if (!r.ok()) {
      await expectRefusal(adminPage, r, 'Data key failed', 'data-key-plaintext');
      return;
    }
    const answer = unwrapPayload<{ plaintext_key?: string; encrypted_key?: string }>(await r.json());
    await expect(adminPage.getByTestId('data-key-plaintext')).toHaveText(answer.plaintext_key ?? '');
    await expect(adminPage.getByTestId('data-key-encrypted')).toHaveText(answer.encrypted_key ?? '');
  });

  test('Wrapped data key shows what the server answers, or is withheld', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    if (!caps[WRAPPED_OP].enabled) {
      await expectWithheld(adminPage, 'Generate Wrapped Key', caps[WRAPPED_OP], 'POST', WRAPPED_PATH);
      return;
    }
    await openTools(adminPage);
    await adminPage.getByLabel('Wrapping key name', { exact: true }).fill(WRAPPING_KEY);
    const r = await press(adminPage, 'Generate Wrapped Key', 'POST', WRAPPED_PATH);
    if (!r.ok()) {
      await expectRefusal(adminPage, r, 'Wrapped data key failed', 'wrapped-key');
      return;
    }
    const answer = unwrapPayload<{ wrapped_key?: string }>(await r.json());
    await expect(adminPage.getByTestId('wrapped-key')).toHaveText(answer.wrapped_key ?? '');
  });

  test('Key versions shows the versions the server answers, or is withheld', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    if (!caps[VERSIONS_OP].enabled) {
      await expectWithheld(adminPage, 'List Versions', caps[VERSIONS_OP], 'GET', VERSIONS_PATH);
      return;
    }
    await openTools(adminPage);
    await adminPage.getByLabel('Key name', { exact: true }).fill(VERSIONS_KEY);
    const r = await press(adminPage, 'List Versions', 'GET', VERSIONS_PATH);
    if (!r.ok()) {
      await expectRefusal(adminPage, r, 'Key versions failed', 'key-versions');
      return;
    }
    const answer = unwrapPayload<{ versions?: { version?: number }[] }>(await r.json());
    const versions = answer.versions ?? [];
    if (versions.length === 0) {
      await expect(adminPage.getByTestId('key-versions-empty')).toHaveText('No versions');
      return;
    }
    const rows = adminPage.getByTestId('key-version-row');
    await expect(rows).toHaveCount(versions.length);
    for (const [i, v] of versions.entries()) {
      await expect(rows.nth(i).getByRole('cell').first()).toHaveText(String(v.version ?? ''));
    }
  });
});
