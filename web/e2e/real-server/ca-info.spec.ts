import type { Page, Request, Response } from '@playwright/test';
import type {
  CAInfo,
  GetCAInfoResponse,
  PlatformClient,
  VerifyCertificateResponse,
} from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/*
 * The /ca/info page against the real server (#2041, UI epic #1665). The spec
 * compares what the page shows with what the server answered to
 * GET /api/v1/ca/info and POST /api/v1/ca/certificates/verify, or, when the
 * server does not offer a route, checks the control is withheld with the
 * server's reason and sends nothing. The page has no Sign CSR control:
 * sign-csr needs a scoped ca:sign-csr token a browser session does not hold.
 * No page.route mocks.
 */

const INFO_OP = 'GET /api/v1/ca/info';
const VERIFY_OP = 'POST /api/v1/ca/certificates/verify';
const INFO_PATH = '/api/v1/ca/info';
const VERIFY_PATH = '/api/v1/ca/certificates/verify';
const SIGN_PATH = '/api/v1/ca/sign-csr';
const NOT_OFFERED = 'not offered by this server';
const JUNK_CERT_PEM = '-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----';

interface Capability {
  enabled: boolean;
  reason: string;
}

/** The server's answers for the page's two CA ops from its capabilities list. */
async function caCapabilities(sdk: PlatformClient): Promise<Record<string, Capability>> {
  const res = await sdk.capabilities.list();
  if (!res.success || !res.data) {
    throw new Error(`capabilities list failed: ${JSON.stringify(res.error)}`);
  }
  const out: Record<string, Capability> = {};
  for (const op of [INFO_OP, VERIFY_OP]) {
    const entry = res.data.capabilities.find((c) => c.op === op);
    out[op] = entry ? { enabled: entry.enabled, reason: entry.reason ?? '' } : { enabled: false, reason: NOT_OFFERED };
  }
  return out;
}

/** The CA's own root certificate PEM, read through the SDK; undefined when the server gives none. */
async function rootPem(sdk: PlatformClient): Promise<string | undefined> {
  // The daemon serves the CA's certificates as the CA bundle; /ca/root
  // answers a summary with no PEM. Ask for raw PEM first, then the JSON
  // bundle, whose `bundle` field is Go []byte and so arrives base64.
  const raw = await sdk.ca.downloadBundle();
  const fromRaw = raw.success ? firstCertificate(raw.data) : undefined;
  if (fromRaw) return fromRaw;

  const res = await sdk.ca.getBundle();
  if (!res.success || !res.data) return undefined;
  const wire = res.data as unknown as {
    bundle?: string | { pem?: string };
    pem?: string;
    payload?: { bundle?: string | { pem?: string } };
  };
  const field = wire.bundle ?? wire.payload?.bundle ?? wire.pem;
  const value = typeof field === 'string' ? field : field?.pem;
  if (!value) return undefined;
  return firstCertificate(value.startsWith('-----BEGIN') ? value : Buffer.from(value, 'base64').toString('utf8'));
}

// firstCertificate returns the first PEM certificate block in text, so the
// Verify textarea holds one certificate.
function firstCertificate(text: unknown): string | undefined {
  if (typeof text !== 'string' || !text.trimStart().startsWith('-----BEGIN CERTIFICATE-----')) return undefined;
  return /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/.exec(text)?.[0];
}

/**
 * Whether the server's CA is initialized, read through the SDK. Setup fails
 * on an HTTP error or an answer with no initialization flag; only an explicit
 * false takes the uninitialized branch.
 */
async function caInitialized(sdk: PlatformClient): Promise<boolean> {
  const res = await sdk.ca.getInfo();
  if (!res.success || !res.data) {
    throw new Error(`setup: GET /api/v1/ca/info failed: ${JSON.stringify(res.error ?? res)}`);
  }
  const flag = initializedFlag(res.data);
  if (typeof flag !== 'boolean') {
    throw new Error(`setup: GET /api/v1/ca/info answer has no boolean initialization flag: ${JSON.stringify(res.data)}`);
  }
  return flag;
}

/** The initialization flag exactly as the answer carries it (proto or flat shape), undefined when absent. */
function initializedFlag(body: unknown): unknown {
  if (!body || typeof body !== 'object') return undefined;
  const wire = body as GetCAInfoResponse & { payload?: GetCAInfoResponse };
  const proto: CAInfo | undefined = wire.caInfo ?? wire.payload?.caInfo;
  if (proto) return (proto as { isInitialized?: unknown }).isInitialized;
  return (body as { is_initialized?: unknown }).is_initialized;
}

/** The daemon's flat snake_case GET /api/v1/ca/info answer (CAInfoResponse). */
interface FlatInfo {
  common_name?: string;
  is_initialized?: boolean;
  default_algorithm?: string;
  default_validity_days?: number;
  root_cert?: { serial?: string };
}

/**
 * The CA info in a GET /api/v1/ca/info answer: the protobuf-shaped `{ caInfo }`
 * (bare or in a payload envelope) or the daemon's flat snake_case answer.
 */
function infoFromAnswer(body: unknown): Pick<CAInfo, 'commonName' | 'isInitialized' | 'defaultAlgorithm' | 'defaultValidityDays'> & { rootSerial?: string } | undefined {
  if (!body || typeof body !== 'object') return undefined;
  const wire = body as GetCAInfoResponse & { payload?: GetCAInfoResponse };
  const proto: CAInfo | undefined = wire.caInfo ?? wire.payload?.caInfo;
  if (proto) return { ...proto, rootSerial: proto.rootCert?.serial };
  const flat = body as FlatInfo;
  if (flat.common_name === undefined && flat.is_initialized === undefined) return undefined;
  return {
    commonName: flat.common_name ?? '',
    isInitialized: flat.is_initialized ?? false,
    defaultAlgorithm: flat.default_algorithm ?? '',
    defaultValidityDays: flat.default_validity_days ?? 0,
    rootSerial: flat.root_cert?.serial,
  };
}

function isCall(r: Request, method: string, path: string): boolean {
  return r.method() === method && new URL(r.url()).pathname === path;
}

function callResponse(page: Page, method: string, path: string): Promise<Response> {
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

async function openCAInfo(page: Page): Promise<void> {
  await page.goto('/ca/info');
  await expect(page.getByRole('heading', { name: 'CA Info', exact: true })).toBeVisible();
}

/** Withheld: the button is disabled with the server's reason and a click sends nothing. */
async function expectWithheld(page: Page, name: string, cap: Capability, path: string): Promise<void> {
  const seen: string[] = [];
  page.on('request', (req) => {
    if (isCall(req, 'POST', path)) seen.push(req.url());
  });
  await openCAInfo(page);
  const button = page.getByRole('button', { name, exact: true });
  await expect(button).toHaveAttribute('data-capability-enabled', 'false');
  await expect(button).toBeDisabled();
  if (cap.reason && cap.reason !== NOT_OFFERED) await expect(button).toHaveAttribute('title', cap.reason);
  await button.click({ force: true });
  expect(seen).toEqual([]);
}

test.describe('CA info page (real server)', () => {
  test('redirects to login when not authenticated', async ({ page }) => {
    await page.goto('/ca/info');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });

  test('CA info shows what the server answers, or is withheld', async ({ adminPage, sdk }) => {
    const caps = await caCapabilities(sdk);
    if (!caps[INFO_OP].enabled) {
      const seen: string[] = [];
      adminPage.on('request', (req) => {
        if (isCall(req, 'GET', INFO_PATH)) seen.push(req.url());
      });
      await openCAInfo(adminPage);
      const off = adminPage.getByTestId('ca-info-not-enabled');
      await expect(off).toBeVisible();
      if (caps[INFO_OP].reason && caps[INFO_OP].reason !== NOT_OFFERED) {
        await expect(off).toContainText(caps[INFO_OP].reason);
      }
      expect(seen).toEqual([]);
      return;
    }

    const res = callResponse(adminPage, 'GET', INFO_PATH);
    await openCAInfo(adminPage);
    const r = await res;
    if (!r.ok()) {
      const text = await refusalText(r);
      await expect(adminPage.getByText(/Failed to load CA info/).first()).toBeVisible();
      if (text) await expect(adminPage.getByText(text).first()).toBeVisible();
      await expect(adminPage.getByTestId('ca-info')).toHaveCount(0);
      return;
    }

    const info = infoFromAnswer(await r.json());
    if (!info) {
      await expect(adminPage.getByText('No CA info available.')).toBeVisible();
      return;
    }
    const shown = adminPage.getByTestId('ca-info');
    await expect(shown).toBeVisible();
    await expect(shown).toContainText(info.commonName || '-');
    await expect(shown).toContainText(info.isInitialized ? 'Yes' : 'No');
    if (info.defaultAlgorithm) await expect(shown).toContainText(info.defaultAlgorithm);
    if (info.defaultValidityDays) await expect(shown).toContainText(`${info.defaultValidityDays} days`);
    if (info.rootSerial) await expect(shown).toContainText(info.rootSerial);
  });

  test("Verify shows the verdict for the CA's own root, or is withheld", async ({ adminPage, sdk }) => {
    const caps = await caCapabilities(sdk);
    if (!caps[VERIFY_OP].enabled) {
      await expectWithheld(adminPage, 'Verify', caps[VERIFY_OP], VERIFY_PATH);
      return;
    }
    // An initialized CA hands out its own certificate in the CA bundle, and
    // that certificate must verify. Only an uninitialized CA, which has no
    // bundle, gets a junk PEM that the server refuses or calls invalid.
    const initialized = await caInitialized(sdk);
    const root = initialized ? await rootPem(sdk) : undefined;
    if (initialized) expect(root, 'an initialized CA hands out its bundle').toBeTruthy();
    await openCAInfo(adminPage);
    await adminPage.getByLabel('Certificate (PEM)').fill(root ?? JUNK_CERT_PEM);

    const button = adminPage.getByRole('button', { name: 'Verify', exact: true });
    await expect(button).toHaveAttribute('data-capability-enabled', 'true');
    const res = callResponse(adminPage, 'POST', VERIFY_PATH);
    await button.click();
    const r = await res;
    expect(JSON.parse(r.request().postData() ?? '{}').verifyRevocation, 'verify asks for the revocation check').toBe(true);

    if (initialized) {
      expect(r.status(), `the CA's own certificate is verifiable: ${await refusalText(r)}`).toBe(200);
      const answer = unwrapPayload<VerifyCertificateResponse>(await r.json());
      expect(answer.valid, `the CA's own certificate verifies: ${(answer.errors ?? []).join('; ')}`).toBe(true);
      const verdict = adminPage.getByTestId('ca-verify-verdict');
      await expect(verdict).toContainText('Valid');
      for (const w of answer.warnings ?? []) await expect(verdict).toContainText(w);
      return;
    }

    if (!r.ok()) {
      const text = await refusalText(r);
      const err = adminPage.getByTestId('ca-verify-error');
      await expect(err).toContainText('Verification failed');
      if (text) await expect(err).toContainText(text);
      await expect(adminPage.getByTestId('ca-verify-verdict')).toHaveCount(0);
      return;
    }

    const answer = unwrapPayload<VerifyCertificateResponse>(await r.json());
    expect(answer.valid).toBe(false);
    const verdict = adminPage.getByTestId('ca-verify-verdict');
    await expect(verdict).toContainText('Invalid');
    for (const e of answer.errors ?? []) await expect(verdict).toContainText(e);
    for (const w of answer.warnings ?? []) await expect(verdict).toContainText(w);
  });

  test('offers no Sign CSR control and sends no sign-csr request', async ({ adminPage }) => {
    // POST /api/v1/ca/sign-csr needs a platform token scoped ca:sign-csr,
    // which a browser session does not hold; the console leaves signing out
    // until a scoped-token design lands.
    const seen: string[] = [];
    adminPage.on('request', (req) => {
      if (new URL(req.url()).pathname === SIGN_PATH) seen.push(req.url());
    });
    await openCAInfo(adminPage);
    await expect(adminPage.getByText('Sign CSR', { exact: true })).toHaveCount(0);
    await expect(adminPage.getByLabel('CSR (PEM)')).toHaveCount(0);
    await expect(adminPage.getByRole('button', { name: 'Sign', exact: true })).toHaveCount(0);
    expect(seen).toEqual([]);
  });
});
