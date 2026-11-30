import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * The IAK lifecycle page at /devices/idevid/iak against the real platformd
 * (#2055, epic #1665): HasIAK, GetIAKInfo, GenerateIAK, DeleteIAK,
 * CreateIAKCSR, InstallIAKCertificate and DeleteIAKCertificate.
 *
 * No page.route mocks: every assertion compares the page with what the
 * server answered the page itself, or with the server's capabilities
 * listing read through the SDK. The spec never clicks Delete IAK or Delete
 * certificate, and never generates a key.
 *
 * The SDK client retries 5xx answers, so a refusal is asserted on what the
 * page shows after its last answer, not on the first 5xx.
 */

const PAGE = '/devices/idevid/iak';

const OPS = [
  'GET /api/v1/idevid/iak/exists',
  'GET /api/v1/idevid/iak',
  'POST /api/v1/idevid/iak/generate',
  'DELETE /api/v1/idevid/iak',
  'POST /api/v1/idevid/iak/csr',
  'POST /api/v1/idevid/iak/certificate',
  'DELETE /api/v1/idevid/iak/certificate',
] as const;

/** The buttons the page gates, each with the op its Gated wrapper names. */
const CONTROLS: ReadonlyArray<{ name: string; op: (typeof OPS)[number] }> = [
  { name: 'Refresh', op: 'GET /api/v1/idevid/iak/exists' },
  { name: 'Generate IAK', op: 'POST /api/v1/idevid/iak/generate' },
  { name: 'Delete IAK', op: 'DELETE /api/v1/idevid/iak' },
  { name: 'Create CSR', op: 'POST /api/v1/idevid/iak/csr' },
  { name: 'Install certificate', op: 'POST /api/v1/idevid/iak/certificate' },
  { name: 'Delete certificate', op: 'DELETE /api/v1/idevid/iak/certificate' },
];

interface ServerCapability {
  op: string;
  enabled: boolean;
  reason?: string;
}

/** The server's own capabilities listing, read through the SDK. */
async function serverCapabilities(sdk: PlatformClient): Promise<ServerCapability[]> {
  const listing = await sdk.capabilities.list();
  expect(listing.success, `capabilities listing failed: ${JSON.stringify(listing.error)}`).toBeTruthy();
  return listing.data?.capabilities ?? [];
}

/**
 * Asserts the gate of control against the server's answer for its op and
 * returns whether the control is offered. An op the server lists disabled
 * must leave the control disabled with a reason.
 */
async function assertGate(control: Locator, cap: ServerCapability | undefined): Promise<boolean> {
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

/** Records every request the page sends under /api/v1/idevid/iak. */
function iakRequests(page: Page): string[] {
  const sent: string[] = [];
  page.on('request', (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith('/api/v1/idevid/iak')) sent.push(`${r.method()} ${path}`);
  });
  return sent;
}

/** Records every answer to the page's own method request on a path matching path. */
function iakAnswers(page: Page, method: string, path: RegExp): Response[] {
  const answers: Response[] = [];
  page.on('response', (r) => {
    if (r.request().method() === method && path.test(new URL(r.url()).pathname)) answers.push(r);
  });
  return answers;
}

/** A clicked control the server does not offer sends no request. */
async function assertWithheld(page: Page, control: Locator, sent: string[], route: string): Promise<void> {
  await control.click({ force: true });
  await page.waitForLoadState('networkidle');
  expect(sent).not.toContain(route);
}

test.describe('IAK page access', () => {
  test('redirects the IAK page to login when not authenticated', async ({ page }) => {
    await page.goto(PAGE);
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });
});

test.describe('IAK page capability gates', () => {
  test('every op the page gates is in the server listing, and each control follows it', async ({
    adminPage,
    sdk,
  }) => {
    const caps = await serverCapabilities(sdk);
    for (const op of OPS) {
      expect(
        caps.find((c) => c.op === op),
        `${op} is in GET /api/v1/capabilities`,
      ).toBeDefined();
    }

    await adminPage.goto(PAGE);
    for (const { name, op } of CONTROLS) {
      const control = adminPage.getByRole('button', { name, exact: true });
      await expect(control, `${name} names ${op}`).toHaveAttribute('data-capability-op', op);
      await assertGate(
        control,
        caps.find((c) => c.op === op),
      );
    }
  });
});

test.describe('IAK presence', () => {
  test('shows what GET /idevid/iak/exists answered, or its refusal', async ({ adminPage, sdk }) => {
    const caps = await serverCapabilities(sdk);
    const sent = iakRequests(adminPage);
    const answers = iakAnswers(adminPage, 'GET', /^\/api\/v1\/idevid\/iak\/exists$/);
    await adminPage.goto(PAGE);

    const refresh = adminPage.getByRole('button', { name: 'Refresh', exact: true });
    if (!(await assertGate(refresh, caps.find((c) => c.op === 'GET /api/v1/idevid/iak/exists')))) {
      await assertWithheld(adminPage, refresh, sent, 'GET /api/v1/idevid/iak/exists');
      return;
    }

    const status = adminPage.getByTestId('iak-status');
    const refusal = adminPage.getByTestId('iak-error');
    await expect(status.or(refusal).first()).toBeVisible({ timeout: 60_000 });
    await adminPage.waitForLoadState('networkidle');

    const last = answers.at(-1);
    expect(last, 'the page asked GET /idevid/iak/exists').toBeDefined();
    if (last?.ok()) {
      const answer = unwrapPayload<{ exists?: boolean }>(await last.json());
      await expect(status).toHaveText(answer.exists === true ? 'IAK present' : 'No IAK');
    } else {
      await expect(refusal).toContainText('HasIAK failed');
    }
  });
});

test.describe('IAK CSR', () => {
  test('Create CSR shows the TCG CSR as base64 or the server refusal', async ({ adminPage, sdk }) => {
    const caps = await serverCapabilities(sdk);
    const sent = iakRequests(adminPage);
    const answers = iakAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/iak\/csr$/);
    await adminPage.goto(PAGE);

    const create = adminPage.getByRole('button', { name: 'Create CSR', exact: true });
    if (!(await assertGate(create, caps.find((c) => c.op === 'POST /api/v1/idevid/iak/csr')))) {
      await assertWithheld(adminPage, create, sent, 'POST /api/v1/idevid/iak/csr');
      return;
    }

    await create.click();
    const pem = adminPage.getByLabel('IAK CSR (TCG-CSR-IDEVID, base64)');
    const refusal = adminPage.getByTestId('iak-action-error');
    await expect(pem.or(refusal).first()).toBeVisible({ timeout: 60_000 });
    await adminPage.waitForLoadState('networkidle');

    const last = answers.at(-1);
    expect(last, 'the page sent POST /idevid/iak/csr').toBeDefined();
    if (last?.ok()) {
      // csr_pem is protobuf bytes holding a binary TCG-CSR-IDEVID: the wire
      // and the page carry it as base64, never as a PKCS#10 PEM.
      const answer = unwrapPayload<{ csrPem?: string }>(await last.json());
      const csr = answer.csrPem ?? '';
      expect(csr).toMatch(/^[A-Za-z0-9+/]+=*$/);
      await expect(pem).toHaveValue(csr);
      expect(await pem.inputValue()).not.toContain('BEGIN CERTIFICATE REQUEST');
    } else {
      await expect(refusal).toHaveText(/.+/);
    }
  });
});
