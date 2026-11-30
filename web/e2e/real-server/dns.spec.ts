import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * DNS records, DNSSEC, resolve and register against the real platformd
 * (#2060, epic #1665): ListRecords, GetDNSSECStatus and SignZone on the zone
 * detail, Resolve and Register on the DNS page.
 *
 * No page.route mocks: every assertion compares the page with what the
 * server answered the page itself, or with a read through the SDK. Each
 * control first asserts its capability gate against the server's own
 * listing; a control the server does not offer must be disabled with the
 * reason, and a click on it must send nothing.
 *
 * The spec never clicks Sign zone or Register when they are offered: both
 * change the server's DNS state.
 */

const RECORDS_OP = 'GET /api/v1/dns/zones/{zone}/records';
const DNSSEC_OP = 'GET /api/v1/dns/zones/{zone}/dnssec';
const SIGN_OP = 'POST /api/v1/dns/zones/{zone}/sign';
const RESOLVE_OP = 'GET /api/v1/dns/resolve';
const REGISTER_OP = 'POST /api/v1/dns/register';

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

/** Records every request the page sends under /api/v1/dns/. */
function dnsRequests(page: Page): string[] {
  const sent: string[] = [];
  page.on('request', (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith('/api/v1/dns/')) sent.push(`${r.method()} ${path}`);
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

/**
 * The first zone the server lists, read through the SDK. A failed listing
 * fails the test; skip says why there is no zone to test (the server does
 * not offer GET /dns/zones, or offers it and lists no zone).
 */
async function zoneUnderTest(sdk: PlatformClient): Promise<{ zone?: string; skip?: string }> {
  const cap = await serverCapability(sdk, 'GET /api/v1/dns/zones');
  if (cap?.enabled !== true) {
    return { skip: `GET /api/v1/dns/zones is not offered: ${cap?.reason ?? 'not listed'}` };
  }
  const resp = await sdk.dns.listZones();
  expect(resp.success, `listZones failed: ${JSON.stringify(resp.error)}`).toBeTruthy();
  const zone = resp.data?.zones?.[0]?.name;
  return zone ? { zone } : { skip: 'the server lists no DNS zone' };
}

test.describe('DNS access', () => {
  test('redirects the DNS page to login when not authenticated', async ({ page }) => {
    await page.goto('/networking/dns');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });
});

test.describe('DNS zone records', () => {
  test("lists what the server's GET /dns/zones/{zone}/records answered, or is withheld", async ({ adminPage, sdk }) => {
    const { zone, skip } = await zoneUnderTest(sdk);
    test.skip(!!skip, skip);
    const sent = dnsRequests(adminPage);
    const recordsPath = new RegExp(`^/api/v1/dns/zones/[^/]+/records$`);
    const cap = await serverCapability(sdk, RECORDS_OP);
    const answered = cap?.enabled ? apiResponse(adminPage, 'GET', recordsPath) : null;
    await adminPage.goto(`/networking/dns/${encodeURIComponent(zone as string)}`);

    const card = adminPage.getByTestId('dns-records-card');
    const select = card.getByLabel('Record type');
    if (!(await assertGate(sdk, select, RECORDS_OP))) {
      await adminPage.waitForLoadState('networkidle');
      expect(sent.some((s) => s.startsWith('GET ') && recordsPath.test(s.slice(4)))).toBe(false);
      return;
    }

    const resp = await (answered as Promise<Response>);
    if (resp.ok()) {
      const body = unwrapPayload<{ records?: unknown[] }>(await resp.json());
      await expect(card.getByTestId('dns-record-row')).toHaveCount((body.records ?? []).length);
    } else {
      await expect(card.locator('.text-destructive')).toBeVisible();
    }
  });
});

test.describe('DNS zone DNSSEC', () => {
  test("shows what the server's GET /dns/zones/{zone}/dnssec answered and gates Sign zone", async ({ adminPage, sdk }) => {
    const { zone, skip } = await zoneUnderTest(sdk);
    test.skip(!!skip, skip);
    const sent = dnsRequests(adminPage);
    const cap = await serverCapability(sdk, DNSSEC_OP);
    const answered = cap?.enabled ? apiResponse(adminPage, 'GET', /^\/api\/v1\/dns\/zones\/[^/]+\/dnssec$/) : null;
    await adminPage.goto(`/networking/dns/${encodeURIComponent(zone as string)}`);

    const card = adminPage.getByTestId('dns-dnssec-card');
    if (answered) {
      const resp = await answered;
      if (resp.ok()) {
        const body = unwrapPayload<{ status?: { zoneSigned?: boolean } }>(await resp.json());
        await expect(card.getByText(body.status?.zoneSigned ? 'Signed' : 'Unsigned', { exact: true })).toBeVisible();
      } else {
        await expect(card.locator('.text-destructive')).toBeVisible();
      }
    } else {
      await expect(card).toContainText(cap?.reason ?? /.+/);
    }

    // Sign zone changes the zone: only its gate is checked, never a click when offered.
    const sign = card.getByRole('button', { name: 'Sign zone' });
    if (!(await assertGate(sdk, sign, SIGN_OP))) {
      await assertWithheld(adminPage, sign, sent, `POST /api/v1/dns/zones/${zone}/sign`);
    }
  });
});

test.describe('DNS resolve and register', () => {
  test("Resolve shows what the server's GET /dns/resolve answered, or is withheld", async ({ adminPage, sdk }) => {
    const sent = dnsRequests(adminPage);
    await adminPage.goto('/networking/dns');
    const card = adminPage.getByTestId('dns-resolve-card');
    const name = (await zoneUnderTest(sdk)).zone ?? 'example.com.';
    await adminPage.getByLabel('Name to resolve').fill(name);

    const resolve = card.getByRole('button', { name: 'Resolve', exact: true });
    if (!(await assertGate(sdk, resolve, RESOLVE_OP))) {
      await assertWithheld(adminPage, resolve, sent, 'GET /api/v1/dns/resolve');
      return;
    }

    const answered = apiResponse(adminPage, 'GET', /^\/api\/v1\/dns\/resolve$/);
    await resolve.click();
    const resp = await answered;
    if (resp.ok()) {
      const body = unwrapPayload<{ records?: unknown[] }>(await resp.json());
      const count = (body.records ?? []).length;
      if (count > 0) {
        await expect(card.getByTestId('dns-resolve-answer')).toHaveCount(count);
      } else {
        await expect(card.getByText('No answers', { exact: true })).toBeVisible();
      }
    } else {
      await expect(card.locator('.text-destructive')).toBeVisible();
    }
  });

  test('Register is gated on POST /dns/register and never clicked when offered', async ({ adminPage, sdk }) => {
    const sent = dnsRequests(adminPage);
    await adminPage.goto('/networking/dns');
    await adminPage.getByLabel('FQDN').fill('e2e-unused.example.com');
    await adminPage.getByLabel('IP address').fill('192.0.2.250');

    const register = adminPage.getByTestId('dns-register-card').getByRole('button', { name: 'Register', exact: true });
    if (!(await assertGate(sdk, register, REGISTER_OP))) {
      await assertWithheld(adminPage, register, sent, 'POST /api/v1/dns/register');
      return;
    }
    await expect(register).toBeEnabled();
  });
});
