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

const STATUS_PATH = '/api/v1/kms/backend/status';
const HASH_PATH = '/api/v1/kms/hash';
const RANDOM_PATH = '/api/v1/kms/random';
const DATA_KEY_PATH = '/api/v1/kms/data-keys';
const WRAPPED_PATH = '/api/v1/kms/data-keys/wrapped';
const NOT_OFFERED = 'not offered by this server';
// The reason the page withholds HMAC compute and verify (go-quicbaas#1782).
const HMAC_WITHHELD = 'HMAC waits on the go-quicbaas pin bump (#906)';

const CREATE_KEY_OP = 'POST /api/v1/kms/keys';
const KMS_OPS = [STATUS_OP, HASH_OP, RANDOM_OP, HMAC_OP, VERIFY_OP, DATA_KEY_OP, WRAPPED_OP, VERSIONS_OP, CREATE_KEY_OP];

// Name prefixes of the keys a test creates. When the server offers key
// create, each test makes its own key under a unique name, requires the
// operation under test to succeed and deletes the key at the end. When it
// does not, the prefix itself names a key the server does not hold, and the
// page must show the server's refusal.
const HMAC_KEY = 'e2e-crypto-tools-hmac';
const KEK = 'e2e-crypto-tools-kek';
const WRAPPING_KEY = 'e2e-crypto-tools-wrap';
const VERSIONS_KEY = 'e2e-crypto-tools-versions';

const hmacPath = (name: string): string => `/api/v1/kms/hmac/${name}`;
const verifyPath = (name: string): string => `/api/v1/kms/hmac/${name}/verify`;
const versionsPath = (name: string): string => `/api/v1/kms/keys/${name}/versions`;

type Usage = 'ENCRYPT' | 'DECRYPT' | 'SIGN' | 'VERIFY' | 'WRAP' | 'UNWRAP';
const HMAC_USAGE: Usage[] = ['SIGN', 'VERIFY'];
const WRAP_USAGE: Usage[] = ['ENCRYPT', 'DECRYPT', 'WRAP', 'UNWRAP'];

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

/** A key name no test creates, so the server holds no such key. */
function unknownKey(prefix: string): string {
  return `${prefix}-missing-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

/** Creates an AES-256 key under a unique name, requires success and records it in made. */
async function createKey(sdk: PlatformClient, prefix: string, usage: Usage[], made: string[]): Promise<string> {
  const name = `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
  const res = await sdk.kms.generateKey({ name, keySpec: { algorithm: 'AES_256', usage } });
  if (!res.success) {
    throw new Error(`create key ${name} failed: ${JSON.stringify(res.error)}`);
  }
  made.push(name);
  return name;
}

/** Deletes the keys a test created. */
async function deleteKeys(sdk: PlatformClient, made: string[]): Promise<void> {
  for (const keyId of made) {
    await sdk.kms.deleteKey({ keyId, force: true }).catch(() => undefined);
  }
}

/** The same base64 MAC with its first byte flipped. */
function tamper(b64: string): string {
  const bytes = Buffer.from(b64, 'base64');
  bytes[0] = (bytes[0] ?? 0) ^ 0xff;
  return bytes.toString('base64');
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
    expect(r.ok(), `Hash answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
    const answer = unwrapPayload<{ digest?: string }>(await r.json());
    // The page hashes with its default SHA256: a 32-byte digest.
    expect(Buffer.from(answer.digest ?? '', 'base64').length).toBe(32);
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
    expect(r.ok(), `Random answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
    const answer = unwrapPayload<{ bytes?: string }>(await r.json());
    expect(Buffer.from(answer.bytes ?? '', 'base64').length).toBe(16);
    await expect(adminPage.getByTestId('kms-random-bytes')).toHaveText(b64Hex(answer.bytes ?? ''));
  });

  // The page withholds HMAC compute and verify until the go-quicbaas pin bump
  // (#906, #937) adopts go-quicbaas#1782. The tests that press the HMAC
  // buttons below are fixme until then; drop this test and unfix them with it.
  test('HMAC compute and verify are withheld until the go-quicbaas pin bump (#906)', async ({ adminPage }) => {
    const seen: string[] = [];
    adminPage.on('request', (req) => {
      if (req.method() === 'POST' && new URL(req.url()).pathname.startsWith('/api/v1/kms/hmac')) seen.push(req.url());
    });
    await openTools(adminPage);
    await expect(adminPage.getByTestId('hmac-withheld')).toHaveText(HMAC_WITHHELD);
    for (const name of ['Compute HMAC', 'Verify HMAC']) {
      const button = adminPage.getByRole('button', { name, exact: true });
      await expect(button).toBeDisabled();
      await expect(button).toHaveAttribute('title', HMAC_WITHHELD);
      await button.click({ force: true });
    }
    expect(seen).toEqual([]);
  });

  test.fixme('HMAC compute is withheld when the server does not offer it (go-quicbaas#1782, pin bump #906)', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(caps[HMAC_OP].enabled, 'the server offers HMAC compute');
    await expectWithheld(adminPage, 'Compute HMAC', caps[HMAC_OP], 'POST', hmacPath(HMAC_KEY));
  });

  test.fixme('HMAC verify is withheld when the server offers compute but not verify (go-quicbaas#1782, pin bump #906)', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[HMAC_OP].enabled || caps[VERIFY_OP].enabled, 'verify is offered, or compute is not');
    await expectWithheld(adminPage, 'Verify HMAC', caps[VERIFY_OP], 'POST', verifyPath(HMAC_KEY));
  });

  test.fixme('HMAC computes with a created key and rejects a tampered MAC (go-quicbaas#1782, pin bump #906)', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[HMAC_OP].enabled || !caps[VERIFY_OP].enabled || !caps[CREATE_KEY_OP].enabled, 'HMAC or key create not offered');
    const made: string[] = [];
    try {
      const key = await createKey(sdk, HMAC_KEY, HMAC_USAGE, made);
      await openTools(adminPage);
      await adminPage.getByLabel('HMAC key name', { exact: true }).fill(key);
      await adminPage.getByLabel('Message', { exact: true }).fill('real-server crypto tools');
      const r = await press(adminPage, 'Compute HMAC', 'POST', hmacPath(key));
      expect(r.ok(), `HMAC answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
      const answer = unwrapPayload<{ hmac?: string }>(await r.json());
      expect(answer.hmac).toBeTruthy();
      const mac = adminPage.getByLabel('HMAC (base64)', { exact: true });
      await expect(mac).toHaveValue(answer.hmac ?? '');

      await mac.fill(tamper(answer.hmac ?? ''));
      const t = await press(adminPage, 'Verify HMAC', 'POST', verifyPath(key));
      expect(t.ok(), `Verify answered ${t.status()}: ${await refusalText(t)}`).toBe(true);
      expect(unwrapPayload<{ valid?: boolean }>(await t.json()).valid).toBe(false);
      await expect(adminPage.getByTestId('hmac-verdict')).toHaveText('Invalid');
    } finally {
      await deleteKeys(sdk, made);
    }
  });

  // Upstream gap in go-quicbaas v0.12.0-alpha: MemoryCryptoManager keys
  // each HMAC with a fresh random data key (KMSService.GenerateDataKey), so
  // the server answers valid=false for the MAC it just computed. Fixed by
  // go-quicbaas#1782; unfix this together with
  // TestUpstreamCryptoManagerHMACRoundTrip
  // (pkg/webservice/v1/rest/kms/hmac_roundtrip_test.go) in the pin bump #906/#937.
  test.fixme('HMAC verifies the MAC it computed with a created key (go-quicbaas#1782, pin bump #906)', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[HMAC_OP].enabled || !caps[VERIFY_OP].enabled || !caps[CREATE_KEY_OP].enabled, 'HMAC or key create not offered');
    const made: string[] = [];
    try {
      const key = await createKey(sdk, HMAC_KEY, HMAC_USAGE, made);
      await openTools(adminPage);
      await adminPage.getByLabel('HMAC key name', { exact: true }).fill(key);
      await adminPage.getByLabel('Message', { exact: true }).fill('real-server crypto tools');
      const r = await press(adminPage, 'Compute HMAC', 'POST', hmacPath(key));
      expect(r.ok(), `HMAC answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
      const v = await press(adminPage, 'Verify HMAC', 'POST', verifyPath(key));
      expect(v.ok(), `Verify answered ${v.status()}: ${await refusalText(v)}`).toBe(true);
      expect(unwrapPayload<{ valid?: boolean }>(await v.json()).valid).toBe(true);
      await expect(adminPage.getByTestId('hmac-verdict')).toHaveText('Valid');
    } finally {
      await deleteKeys(sdk, made);
    }
  });

  test.fixme('HMAC shows the server refusal for a key it does not hold (go-quicbaas#1782, pin bump #906)', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[HMAC_OP].enabled, 'the server does not offer HMAC compute');
    const key = unknownKey(HMAC_KEY);
    await openTools(adminPage);
    await adminPage.getByLabel('HMAC key name', { exact: true }).fill(key);
    await adminPage.getByLabel('Message', { exact: true }).fill('real-server crypto tools');
    const r = await press(adminPage, 'Compute HMAC', 'POST', hmacPath(key));
    expect(r.ok()).toBe(false);
    await expectRefusal(adminPage, r, 'HMAC failed', 'hmac-verdict');
  });

  test('Data key is withheld when the server does not offer it', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(caps[DATA_KEY_OP].enabled, 'the server offers data keys');
    await expectWithheld(adminPage, 'Generate Data Key', caps[DATA_KEY_OP], 'POST', DATA_KEY_PATH);
  });

  test('Data key shows both keys the server answers under a created key', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[DATA_KEY_OP].enabled || !caps[CREATE_KEY_OP].enabled, 'data keys or key create not offered');
    const made: string[] = [];
    try {
      const kek = await createKey(sdk, KEK, WRAP_USAGE, made);
      await openTools(adminPage);
      await adminPage.getByLabel('Key encryption key name', { exact: true }).fill(kek);
      const r = await press(adminPage, 'Generate Data Key', 'POST', DATA_KEY_PATH);
      expect(r.ok(), `Data key answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
      const answer = unwrapPayload<{ plaintext_key?: string; encrypted_key?: string }>(await r.json());
      expect(answer.plaintext_key).toBeTruthy();
      expect(answer.encrypted_key).toBeTruthy();
      await expect(adminPage.getByTestId('data-key-plaintext')).toHaveText(answer.plaintext_key ?? '');
      await expect(adminPage.getByTestId('data-key-encrypted')).toHaveText(answer.encrypted_key ?? '');
    } finally {
      await deleteKeys(sdk, made);
    }
  });

  test('Data key shows the server refusal for a key it does not hold', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[DATA_KEY_OP].enabled, 'the server does not offer data keys');
    await openTools(adminPage);
    await adminPage.getByLabel('Key encryption key name', { exact: true }).fill(unknownKey(KEK));
    const r = await press(adminPage, 'Generate Data Key', 'POST', DATA_KEY_PATH);
    expect(r.ok()).toBe(false);
    await expectRefusal(adminPage, r, 'Data key failed', 'data-key-plaintext');
  });

  test('Wrapped data key is withheld when the server does not offer it', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(caps[WRAPPED_OP].enabled, 'the server offers wrapped data keys');
    await expectWithheld(adminPage, 'Generate Wrapped Key', caps[WRAPPED_OP], 'POST', WRAPPED_PATH);
  });

  test('Wrapped data key shows what the server answers under a created key', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[WRAPPED_OP].enabled || !caps[CREATE_KEY_OP].enabled, 'wrapped data keys or key create not offered');
    const made: string[] = [];
    try {
      const wrapping = await createKey(sdk, WRAPPING_KEY, WRAP_USAGE, made);
      await openTools(adminPage);
      await adminPage.getByLabel('Wrapping key name', { exact: true }).fill(wrapping);
      const r = await press(adminPage, 'Generate Wrapped Key', 'POST', WRAPPED_PATH);
      expect(r.ok(), `Wrapped data key answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
      const answer = unwrapPayload<{ wrapped_key?: string }>(await r.json());
      expect(answer.wrapped_key).toBeTruthy();
      await expect(adminPage.getByTestId('wrapped-key')).toHaveText(answer.wrapped_key ?? '');
    } finally {
      await deleteKeys(sdk, made);
    }
  });

  test('Wrapped data key shows the server refusal for a key it does not hold', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[WRAPPED_OP].enabled, 'the server does not offer wrapped data keys');
    await openTools(adminPage);
    await adminPage.getByLabel('Wrapping key name', { exact: true }).fill(unknownKey(WRAPPING_KEY));
    const r = await press(adminPage, 'Generate Wrapped Key', 'POST', WRAPPED_PATH);
    expect(r.ok()).toBe(false);
    await expectRefusal(adminPage, r, 'Wrapped data key failed', 'wrapped-key');
  });

  test('Key versions is withheld when the server does not offer it', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(caps[VERSIONS_OP].enabled, 'the server offers key versions');
    await expectWithheld(adminPage, 'List Versions', caps[VERSIONS_OP], 'GET', versionsPath(VERSIONS_KEY));
  });

  test('Key versions lists the versions of a created key', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[VERSIONS_OP].enabled || !caps[CREATE_KEY_OP].enabled, 'key versions or key create not offered');
    const made: string[] = [];
    try {
      const key = await createKey(sdk, VERSIONS_KEY, WRAP_USAGE, made);
      await openTools(adminPage);
      await adminPage.getByLabel('Key name', { exact: true }).fill(key);
      const r = await press(adminPage, 'List Versions', 'GET', versionsPath(key));
      expect(r.ok(), `Key versions answered ${r.status()}: ${await refusalText(r)}`).toBe(true);
      const answer = unwrapPayload<{ versions?: { version?: number }[] }>(await r.json());
      const versions = answer.versions ?? [];
      // A freshly created key has at least its first version.
      expect(versions.length).toBeGreaterThan(0);
      const rows = adminPage.getByTestId('key-version-row');
      await expect(rows).toHaveCount(versions.length);
      for (const [i, v] of versions.entries()) {
        await expect(rows.nth(i).getByRole('cell').first()).toHaveText(String(v.version ?? ''));
      }
    } finally {
      await deleteKeys(sdk, made);
    }
  });

  test('Key versions shows the server refusal for a key it does not hold', async ({ adminPage, sdk }) => {
    const caps = await kmsCapabilities(sdk);
    test.skip(!caps[VERSIONS_OP].enabled, 'the server does not offer key versions');
    const key = unknownKey(VERSIONS_KEY);
    await openTools(adminPage);
    await adminPage.getByLabel('Key name', { exact: true }).fill(key);
    const r = await press(adminPage, 'List Versions', 'GET', versionsPath(key));
    expect(r.ok()).toBe(false);
    await expectRefusal(adminPage, r, 'Key versions failed', 'key-versions');
  });
});
