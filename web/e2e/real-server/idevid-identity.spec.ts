import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * The IDevID identity page at /devices/idevid/identity against the real
 * platformd (#2055, epic #1665): HasIDevID, GetDeviceAttributes,
 * InstallIDevIDCertificate, FlushTransientContexts and ActivateCredential.
 *
 * No page.route mocks: every assertion compares the page with what the
 * server answered the page itself, or with the server's capabilities
 * listing read through the SDK. The spec never clicks Install certificate,
 * Flush transient contexts or Activate credential.
 *
 * The SDK client retries 5xx answers, so a refusal is asserted on what the
 * page shows after its last answer, not on the first 5xx.
 */

const PAGE = '/devices/idevid/identity';

const OPS = [
  'GET /api/v1/idevid/exists',
  'GET /api/v1/idevid/attributes',
  'POST /api/v1/idevid/certificate',
  'POST /api/v1/idevid/flush',
  'POST /api/v1/idevid/activate-credential',
] as const;

/** The buttons the page gates, each with the op its Gated wrapper names. */
const CONTROLS: ReadonlyArray<{ name: string; op: (typeof OPS)[number] }> = [
  { name: 'Refresh', op: 'GET /api/v1/idevid/exists' },
  { name: 'Install certificate', op: 'POST /api/v1/idevid/certificate' },
  { name: 'Flush transient contexts', op: 'POST /api/v1/idevid/flush' },
  { name: 'Activate credential', op: 'POST /api/v1/idevid/activate-credential' },
];

/** The TCG device attributes the page lists, by their wire names. */
const ATTRIBUTE_KEYS = [
  'tpmManufacturer',
  'tpmModel',
  'tpmVersion',
  'platformManufacturer',
  'platformModel',
  'platformVersion',
  'platformSerial',
] as const;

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

/** Records every request the page sends under /api/v1/idevid. */
function idevidRequests(page: Page): string[] {
  const sent: string[] = [];
  page.on('request', (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith('/api/v1/idevid/')) sent.push(`${r.method()} ${path}`);
  });
  return sent;
}

/** Records every answer to the page's own method request on a path matching path. */
function idevidAnswers(page: Page, method: string, path: RegExp): Response[] {
  const answers: Response[] = [];
  page.on('response', (r) => {
    if (r.request().method() === method && path.test(new URL(r.url()).pathname)) answers.push(r);
  });
  return answers;
}

test.describe('IDevID identity page access', () => {
  test('redirects the identity page to login when not authenticated', async ({ page }) => {
    await page.goto(PAGE);
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });
});

test.describe('IDevID identity page capability gates', () => {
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

test.describe('IDevID presence', () => {
  test('shows what GET /idevid/exists answered, or its refusal', async ({ adminPage, sdk }) => {
    const caps = await serverCapabilities(sdk);
    const sent = idevidRequests(adminPage);
    const answers = idevidAnswers(adminPage, 'GET', /^\/api\/v1\/idevid\/exists$/);
    await adminPage.goto(PAGE);

    const refresh = adminPage.getByRole('button', { name: 'Refresh', exact: true });
    if (!(await assertGate(refresh, caps.find((c) => c.op === 'GET /api/v1/idevid/exists')))) {
      await adminPage.waitForLoadState('networkidle');
      expect(sent).not.toContain('GET /api/v1/idevid/exists');
      return;
    }

    const status = adminPage.getByTestId('idevid-status');
    const refusal = adminPage.getByTestId('idevid-error');
    await expect(status.or(refusal).first()).toBeVisible({ timeout: 60_000 });
    await adminPage.waitForLoadState('networkidle');

    const last = answers.at(-1);
    expect(last, 'the page asked GET /idevid/exists').toBeDefined();
    if (last?.ok()) {
      const answer = unwrapPayload<{ exists?: boolean }>(await last.json());
      await expect(status).toHaveText(answer.exists === true ? 'IDevID present' : 'No IDevID');
    } else {
      await expect(refusal).toContainText('HasIDevID failed');
    }
  });
});

test.describe('TCG device attributes', () => {
  test('shows what GET /idevid/attributes answered, or its refusal', async ({ adminPage, sdk }) => {
    const caps = await serverCapabilities(sdk);
    const sent = idevidRequests(adminPage);
    const answers = idevidAnswers(adminPage, 'GET', /^\/api\/v1\/idevid\/attributes$/);
    await adminPage.goto(PAGE);

    const cap = caps.find((c) => c.op === 'GET /api/v1/idevid/attributes');
    if (cap?.enabled !== true) {
      await adminPage.waitForLoadState('networkidle');
      expect(sent).not.toContain('GET /api/v1/idevid/attributes');
      await expect(adminPage.getByTestId('attr-tpmManufacturer')).toHaveCount(0);
      return;
    }

    const first = adminPage.getByTestId('attr-tpmManufacturer');
    const refusal = adminPage.getByTestId('attributes-error');
    await expect(first.or(refusal).first()).toBeVisible({ timeout: 60_000 });
    await adminPage.waitForLoadState('networkidle');

    const last = answers.at(-1);
    expect(last, 'the page asked GET /idevid/attributes').toBeDefined();
    if (last?.ok()) {
      const answer = unwrapPayload<{ attributes?: Record<string, string | undefined> }>(await last.json());
      for (const key of ATTRIBUTE_KEYS) {
        await expect(adminPage.getByTestId(`attr-${key}`)).toHaveText(answer.attributes?.[key] ?? '');
      }
    } else {
      await expect(refusal).toContainText('GetDeviceAttributes failed');
    }
  });
});
