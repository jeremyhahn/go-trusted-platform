import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient, RRSIGRecord } from 'trusted-platform-sdk';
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
 * Sign zone and Register change the server's DNS state: when they are
 * offered they run only on a disposable zone that is deleted in a finally,
 * and their effect is checked with SDK reads. Both create their zone through
 * Register (it refuses one that already exists). Register signs the new zone
 * when DNSSEC is on, so Sign zone re-signs an already signed zone.
 */

const RECORDS_OP = 'GET /api/v1/dns/zones/{zone}/records';
const DNSSEC_OP = 'GET /api/v1/dns/zones/{zone}/dnssec';
const SIGN_OP = 'POST /api/v1/dns/zones/{zone}/sign';
const RESOLVE_OP = 'GET /api/v1/dns/resolve';
const REGISTER_OP = 'POST /api/v1/dns/register';
const DELETE_ZONE_OP = 'DELETE /api/v1/dns/zones/{zone}';
const GET_ZONE_OP = 'GET /api/v1/dns/zones/{zone}';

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

/** Deletes a disposable zone; a failed delete fails the test. */
async function deleteDisposableZone(sdk: PlatformClient, zone: string): Promise<void> {
  const resp = await sdk.dns.deleteZone(zone);
  expect(resp.success, `deleteZone ${zone} failed: ${JSON.stringify(resp.error)}`).toBeTruthy();
}

/**
 * The RRSIGs the server persisted for zone, read through GET
 * /dns/zones/{zone} (ListRecords carries no RRSIG). A failed read fails the
 * test.
 */
async function zoneRRSIGs(sdk: PlatformClient, zone: string): Promise<RRSIGRecord[]> {
  const resp = await sdk.dns.getZone(zone);
  expect(resp.success, `getZone ${zone} failed: ${JSON.stringify(resp.error)}`).toBeTruthy();
  return resp.data?.zone?.records?.rrsigRecords ?? [];
}

/** A key naming one signature: its owner, covered type and signature bytes. */
function rrsigKey(s: RRSIGRecord): string {
  return `${s.name ?? ''}|${s.typeCovered}|${s.signature}`;
}

const ADD_RECORD_OP = 'POST /api/v1/dns/zones/{zone}/records';
const UPDATE_RECORD_OP = 'PUT /api/v1/dns/zones/{zone}/records';
const DELETE_RECORD_OP = 'DELETE /api/v1/dns/zones/{zone}/records/{type}/{name}';

test.describe('DNS zone and record writes', () => {
  test("GetZone: the zone page shows what the server's GET /dns/zones/{zone} answered", async ({ adminPage, sdk }) => {
    const { zone, skip } = await zoneUnderTest(sdk);
    test.skip(!!skip, skip);
    const cap = await serverCapability(sdk, GET_ZONE_OP);
    test.skip(cap?.enabled !== true, `${GET_ZONE_OP} is not offered: ${cap?.reason ?? 'not listed'}`);
    const answered = apiResponse(adminPage, 'GET', /^\/api\/v1\/dns\/zones\/[^/]+$/);
    await adminPage.goto(`/networking/dns/${encodeURIComponent(zone as string)}`);
    const resp = await answered;
    expect(resp.ok(), `GET /dns/zones/{zone} answered ${resp.status()}`).toBeTruthy();
    await expect(adminPage.getByText(zone as string).first()).toBeVisible();
  });

  test('Add Record, Edit and Delete are withheld when their capability is off', async ({ adminPage, sdk }) => {
    const { zone, skip } = await zoneUnderTest(sdk);
    test.skip(!!skip, skip);
    const sent = dnsRequests(adminPage);
    await adminPage.goto(`/networking/dns/${encodeURIComponent(zone as string)}`);

    const add = adminPage.getByRole('button', { name: 'Add Record' });
    if (!(await assertGate(sdk, add, ADD_RECORD_OP))) {
      await assertWithheld(adminPage, add, sent, `POST /api/v1/dns/zones/${zone}/records`);
    }

    const actions = adminPage.getByRole('button', { name: /^Actions for / });
    test.skip((await actions.count()) === 0, `zone ${zone} lists no record with an Actions menu`);
    await actions.first().click();
    const edit = adminPage.getByRole('menuitem', { name: 'Edit' });
    if (!(await assertGate(sdk, edit, UPDATE_RECORD_OP))) {
      await assertWithheld(adminPage, edit, sent, `PUT /api/v1/dns/zones/${zone}/records`);
    }
    const del = adminPage.getByRole('menuitem', { name: 'Delete' });
    if (!(await assertGate(sdk, del, DELETE_RECORD_OP))) {
      await del.click({ force: true });
      await adminPage.waitForLoadState('networkidle');
      expect(sent.some((s) => s.startsWith('DELETE ') && s.includes('/records/'))).toBe(false);
    }
  });

  test('adds, edits and deletes a record on a disposable zone', async ({ adminPage, sdk }) => {
    for (const op of [REGISTER_OP, DELETE_ZONE_OP, GET_ZONE_OP, ADD_RECORD_OP, UPDATE_RECORD_OP, DELETE_RECORD_OP]) {
      const cap = await serverCapability(sdk, op);
      test.skip(cap?.enabled !== true, `${op} is not offered: ${cap?.reason ?? 'not listed'}`);
    }
    const zone = `e2e-rec-${Date.now()}.test.`;
    const bare = zone.replace(/\.$/, '');
    let registered = false;
    try {
      const reg = await sdk.dns.register({ fqdn: `host.${bare}`, ip: '192.0.2.250' });
      registered = reg.success;
      expect(reg.success, `register host.${bare} failed: ${JSON.stringify(reg.error)}`).toBeTruthy();
      await adminPage.goto(`/networking/dns/${encodeURIComponent(zone)}`);
      const recordsPath = /^\/api\/v1\/dns\/zones\/[^/]+\/records$/;

      // Add Record
      await adminPage.getByRole('button', { name: 'Add Record' }).click();
      const dialog = adminPage.getByRole('dialog');
      await dialog.getByLabel('Name').fill('e2e');
      await dialog.getByLabel('Value').fill('192.0.2.10');
      const added = apiResponse(adminPage, 'POST', recordsPath);
      await dialog.getByRole('button', { name: 'Create' }).click();
      const addResp = await added;
      expect(addResp.ok(), `POST .../records answered ${addResp.status()}`).toBeTruthy();
      const row = adminPage.getByRole('row').filter({ hasText: '192.0.2.10' });
      await expect(row).toHaveCount(1);

      // Edit
      await row.getByRole('button', { name: /^Actions for / }).click();
      await adminPage.getByRole('menuitem', { name: 'Edit' }).click();
      await dialog.getByLabel('Value').fill('192.0.2.11');
      const updated = apiResponse(adminPage, 'PUT', recordsPath);
      await dialog.getByRole('button', { name: 'Update' }).click();
      const updResp = await updated;
      expect(updResp.ok(), `PUT .../records answered ${updResp.status()}`).toBeTruthy();
      const edited = adminPage.getByRole('row').filter({ hasText: '192.0.2.11' });
      await expect(edited).toHaveCount(1);
      const afterEdit = await sdk.dns.listRecords({ zoneName: zone });
      expect(afterEdit.success, `listRecords failed: ${JSON.stringify(afterEdit.error)}`).toBeTruthy();
      expect(JSON.stringify(afterEdit.data?.records ?? [])).toContain('192.0.2.11');

      // Delete asks window.confirm first.
      adminPage.once('dialog', (d) => void d.accept());
      await edited.getByRole('button', { name: /^Actions for / }).click();
      const deleted = apiResponse(adminPage, 'DELETE', /^\/api\/v1\/dns\/zones\/[^/]+\/records\/[^/]+\/[^/]+$/);
      await adminPage.getByRole('menuitem', { name: 'Delete' }).click();
      const delResp = await deleted;
      expect(delResp.ok(), `DELETE .../records answered ${delResp.status()}`).toBeTruthy();
      await expect(edited).toHaveCount(0);
      const afterDelete = await sdk.dns.listRecords({ zoneName: zone });
      expect(afterDelete.success, `listRecords failed: ${JSON.stringify(afterDelete.error)}`).toBeTruthy();
      expect(JSON.stringify(afterDelete.data?.records ?? [])).not.toContain('192.0.2.11');
    } finally {
      if (registered) {
        await deleteDisposableZone(sdk, zone);
      }
    }
  });
});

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

    // Sign zone changes the zone: a click runs only on a disposable zone
    // (the next test); here only the gate, and a withheld click.
    const sign = card.getByRole('button', { name: 'Sign zone' });
    if (!(await assertGate(sdk, sign, SIGN_OP))) {
      await assertWithheld(adminPage, sign, sent, `POST /api/v1/dns/zones/${zone}/sign`);
    }
  });

  test('Sign zone re-signs a zone Register signed', async ({ adminPage, sdk }) => {
    const signCap = await serverCapability(sdk, SIGN_OP);
    test.skip(signCap?.enabled !== true, `${SIGN_OP} is not offered: ${signCap?.reason ?? 'not listed'}`);
    // Register signs the new zone before it saves it when DNSSEC is on, and the
    // server has no unsign call: the zone starts signed and Sign zone re-signs it.
    for (const op of [REGISTER_OP, DELETE_ZONE_OP, GET_ZONE_OP]) {
      const cap = await serverCapability(sdk, op);
      test.skip(cap?.enabled !== true, `${op} is not offered: ${cap?.reason ?? 'not listed'}`);
    }
    const zone = `e2e-sign-${Date.now()}.test.`;
    const bare = zone.replace(/\.$/, '');
    let registered = false;
    try {
      const reg = await sdk.dns.register({ fqdn: `host.${bare}`, ip: '192.0.2.251' });
      registered = reg.success;
      expect(reg.success, `register host.${bare} failed: ${JSON.stringify(reg.error)}`).toBeTruthy();

      const before = await sdk.dns.getDNSSECStatus(zone);
      expect(before.success, `getDNSSECStatus failed: ${JSON.stringify(before.error)}`).toBeTruthy();
      expect(before.data?.status?.zoneSigned, 'Register signs the new zone when DNSSEC is on').toBe(true);

      // A no-op Sign zone would pass every status check: compare the
      // persisted RRSIGs before and after it instead.
      const beforeSigs = await zoneRRSIGs(sdk, zone);
      const readSecond = Math.floor(Date.now() / 1000);
      expect(beforeSigs.length, 'Register signs the zone, so it has RRSIGs').toBeGreaterThan(0);
      const beforeMax = Math.max(...beforeSigs.map((s) => Number(s.inception)));
      expect(Number.isFinite(beforeMax), `RRSIG inceptions are not Unix seconds: ${JSON.stringify(beforeSigs)}`).toBe(
        true
      );

      await adminPage.goto(`/networking/dns/${encodeURIComponent(zone)}`);
      const card = adminPage.getByTestId('dns-dnssec-card');
      await expect(card.getByText('Signed', { exact: true })).toBeVisible();
      const sign = card.getByRole('button', { name: 'Sign zone' });
      await expect(sign).toBeEnabled();

      // Sign zone asks window.confirm before it sends. The page must read the
      // DNSSEC status again once the sign answered: match only a GET dnssec
      // answered after the POST.
      adminPage.once('dialog', (d) => void d.accept());
      const signPath = /^\/api\/v1\/dns\/zones\/[^/]+\/sign$/;
      let signAnswered = false;
      adminPage.on('response', (r) => {
        if (r.request().method() === 'POST' && signPath.test(new URL(r.url()).pathname)) signAnswered = true;
      });
      const signedResp = apiResponse(adminPage, 'POST', signPath);
      const reread = adminPage.waitForResponse(
        (r) =>
          signAnswered &&
          r.request().method() === 'GET' &&
          /^\/api\/v1\/dns\/zones\/[^/]+\/dnssec$/.test(new URL(r.url()).pathname)
      );
      // Inception has one-second resolution: let the clock pass the second of
      // the before read and of the newest signature, so a re-sign is distinct.
      await expect
        .poll(() => Math.floor(Date.now() / 1000), { timeout: 5000, intervals: [100] })
        .toBeGreaterThan(Math.max(readSecond, beforeMax));
      await sign.click();
      const resp = await signedResp;
      expect(resp.ok(), `POST .../sign answered ${resp.status()}`).toBeTruthy();

      const after = await reread;
      expect(after.ok(), `GET .../dnssec after the sign answered ${after.status()}`).toBeTruthy();
      const body = unwrapPayload<{ status?: { zoneSigned?: boolean } }>(await after.json());
      expect(body.status?.zoneSigned, 'the post-sign GET dnssec must answer signed').toBe(true);

      const status = await sdk.dns.getDNSSECStatus(zone);
      expect(status.success, `getDNSSECStatus failed: ${JSON.stringify(status.error)}`).toBeTruthy();
      expect(status.data?.status?.zoneSigned).toBe(true);
      expect(status.data?.status?.keys?.length ?? 0, 'a signed zone lists its keys').toBeGreaterThan(0);
      await expect(card.getByText('Signed', { exact: true })).toBeVisible();

      const afterSigs = await zoneRRSIGs(sdk, zone);
      expect(afterSigs.length, 'a re-signed zone has RRSIGs').toBeGreaterThan(0);
      for (const s of afterSigs) {
        expect(
          Number(s.inception),
          `Sign zone must persist renewed signatures with a later inception: ${rrsigKey(s)}`
        ).toBeGreaterThan(beforeMax);
      }
      const beforeKeys = new Set(beforeSigs.map(rrsigKey));
      const reused = afterSigs.map(rrsigKey).filter((k) => beforeKeys.has(k));
      expect(reused, 'the persisted signatures must be new').toEqual([]);
    } finally {
      // A refused Register created no zone: report the refusal, not a delete failure.
      if (registered) {
        await deleteDisposableZone(sdk, zone);
      }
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

  test('Register is withheld when POST /dns/register is not offered', async ({ adminPage, sdk }) => {
    const cap = await serverCapability(sdk, REGISTER_OP);
    test.skip(cap?.enabled === true, 'POST /api/v1/dns/register is offered: the disposable-zone test clicks it');
    const sent = dnsRequests(adminPage);
    await adminPage.goto('/networking/dns');
    await adminPage.getByLabel('FQDN').fill('e2e-unused.example.com');
    await adminPage.getByLabel('IP address').fill('192.0.2.250');

    const register = adminPage.getByTestId('dns-register-card').getByRole('button', { name: 'Register', exact: true });
    expect(await assertGate(sdk, register, REGISTER_OP)).toBe(false);
    await assertWithheld(adminPage, register, sent, 'POST /api/v1/dns/register');
  });

  test('Register creates a disposable zone with an A record', async ({ adminPage, sdk }) => {
    const cap = await serverCapability(sdk, REGISTER_OP);
    test.skip(cap?.enabled !== true, `${REGISTER_OP} is not offered: ${cap?.reason ?? 'not listed'}`);
    // Register creates the zone of an FQDN outside the server's own zones and
    // refuses one that already exists, so the zone is not created here; the
    // test only needs zone delete to clean up.
    const deleteCap = await serverCapability(sdk, DELETE_ZONE_OP);
    test.skip(deleteCap?.enabled !== true, `${DELETE_ZONE_OP} is not offered: ${deleteCap?.reason ?? 'not listed'}`);
    const zone = `e2e-reg-${Date.now()}.test.`;
    let registered = false;
    try {
      const bare = zone.replace(/\.$/, '');
      await adminPage.goto('/networking/dns');
      await adminPage.getByLabel('FQDN').fill(`host.${bare}`);
      await adminPage.getByLabel('IP address').fill('192.0.2.250');

      const register = adminPage.getByTestId('dns-register-card').getByRole('button', { name: 'Register', exact: true });
      expect(await assertGate(sdk, register, REGISTER_OP)).toBe(true);
      const answered = apiResponse(adminPage, 'POST', /^\/api\/v1\/dns\/register$/);
      await register.click();
      const resp = await answered;
      registered = resp.ok();
      expect(resp.ok(), `POST /api/v1/dns/register answered ${resp.status()}`).toBeTruthy();

      const listed = await sdk.dns.listRecords({ zoneName: zone });
      expect(listed.success, `listRecords failed: ${JSON.stringify(listed.error)}`).toBeTruthy();
      const names = new Set(['host', `host.${bare}`, `host.${bare}.`]);
      const found = (listed.data?.records ?? []).some(
        (r) => r.a !== undefined && names.has(r.a.name) && r.a.value === '192.0.2.250'
      );
      expect(found, `no A record host -> 192.0.2.250 in ${JSON.stringify(listed.data?.records)}`).toBe(true);
    } finally {
      // A refused Register created no zone: report the refusal, not a delete failure.
      if (registered) {
        await deleteDisposableZone(sdk, zone);
      }
    }
  });
});
