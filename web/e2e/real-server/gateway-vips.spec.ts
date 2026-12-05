import type { Page, Request, Response } from '@playwright/test';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * Gateway VIPs, LB/NAT64 status and perf counters (#2052, ruling 972).
 *
 * These specs run on the real-server harness against its own platformd (no
 * api-mock), with an admin session the server issues through its WebAuthn
 * flow; without that session they fail, never skip. Each read the page makes
 * shows what the server answered, or the refusal it wrote as its JSON error
 * envelope. Each control follows GET /api/v1/capabilities. Reads are counted
 * with the page's SDK retry policy: one request on a 2xx or a non-retryable
 * refusal, 1 + READ_RETRIES on a retryable status, and a refusal assertion
 * waits out the retry backoff, since the card shows a retried refusal only
 * after the last retry. The perf test clicks the datapath and conntrack
 * reads. Writes are not retried and are each sent once.
 *
 * The gateway LB, NAT64 and perf routes admit only the system tenant (iam
 * RequireTenant), and the real-server admin is the admin of its own
 * self-service tenant (platformd.test.yaml), not a system-tenant admin. So
 * the expected answer to every read and write here is the guard's 403
 * "required tenant" refusal, which the page must show; no VIP is ever
 * created. docs/ui/coverage-matrix.md marks these operations gated-off for
 * that reason.
 */

// The gateway routes mount under /sdn/gateway (pkg/webservice/v1/rest/gateway
// lb.go, nat64.go, perf.go; v1/testdata/routes.golden), and the cards gate on
// those same ops.
const GATEWAY = '/api/v1/sdn/gateway';
const VIPS_PATH = `${GATEWAY}/lb/vips`;
const LB_STATUS_PATH = `${GATEWAY}/lb/status`;
const NAT64_STATUS_PATH = `${GATEWAY}/nat64/status`;
const DATAPATH_PATH = `${GATEWAY}/perf/datapath`;
const CAPABILITIES_PATH = '/api/v1/capabilities';

const ADD_OP = `POST ${VIPS_PATH}`;
const DATAPATH_OP = `GET ${DATAPATH_PATH}`;
const CONNTRACK_PATH = `${GATEWAY}/perf/conntrack`;
const CONNTRACK_OP = `GET ${CONNTRACK_PATH}`;

// These mirror the PlatformProvider retry in web/src/app/providers.tsx:63-69
// (src/lib/coverage-matrix-gateway-vip.test.ts keeps them in step): a read
// answered with a retryable status is sent again up to READ_RETRIES times.
const READ_RETRIES = 3;
const RETRYABLE = [408, 429, 500, 502, 503, 504];
// The retry backoff is 1 s + 2 s + 4 s; wait for it with margin.
const RETRY_WAIT_MS = 20_000;

/** expectedReads is how many requests the page's SDK sends for one read answered `status`. */
function expectedReads(status: number): number {
  return RETRYABLE.includes(status) ? 1 + READ_RETRIES : 1;
}

interface Capability {
  op: string;
  enabled: boolean;
  reason?: string;
}

/** One ListVIPs entry: the flat restapi.LBVIPResponse (pkg/api/rest/gateway_lb_handlers.go). */
/** isGet matches one GET of exactly `path` (query string allowed). */
function isGet(r: Request, path: string): boolean {
  return r.method() === 'GET' && new URL(r.url()).pathname === path;
}

/** answerOf waits for the page's own GET of `path`. */
function answerOf(page: Page, path: string): Promise<Response> {
  return page.waitForResponse((r) => isGet(r.request(), path));
}

/** The system-tenant guard's reason (pkg/webservice/v1/middleware/iam/guard.go). */
const SYSTEM_TENANT_ONLY = 'required tenant';

/**
 * tenantRefusal checks res is the system-tenant guard's 403 in the server's
 * JSON error envelope and returns its text. The session is server-issued, so
 * a 401 fails; any other status, or a 403 with another reason, fails too.
 */
async function tenantRefusal(res: Response): Promise<string> {
  expect(res.status(), 'the session is server-issued').not.toBe(401);
  expect(res.status(), 'the system-tenant guard refuses the tenant admin').toBe(403);
  const body: unknown = await res.json().catch(() => null);
  expect(body, 'refusal is the server JSON envelope, not a missing route').not.toBeNull();
  expect(typeof body).toBe('object');
  const envelope = body as { error?: unknown; message?: unknown };
  const nested =
    envelope.error && typeof envelope.error === 'object' && 'message' in envelope.error
      ? (envelope.error as { message?: unknown }).message
      : undefined;
  const message =
    typeof envelope.error === 'string' && envelope.error !== ''
      ? envelope.error
      : typeof nested === 'string' && nested !== ''
        ? nested
        : envelope.message;
  expect(typeof message, 'refusal carries the server error text').toBe('string');
  expect(message as string, 'the 403 is the system-tenant guard').toContain(SYSTEM_TENANT_ONLY);
  return message as string;
}

/** capabilitiesOf reads the capability answer the page itself received. */
async function capabilitiesOf(res: Response): Promise<Map<string, Capability>> {
  expect(res.status()).toBe(200);
  const payload = unwrapPayload<{ capabilities?: Capability[] }>(await res.json());
  return new Map((payload.capabilities ?? []).map((c) => [c.op, c]));
}

/** expectGated checks a control carries `op` and the server's answer for it. */
async function expectGated(page: Page, testId: string, op: string, caps: Map<string, Capability>) {
  const control = page.getByTestId(testId);
  await expect(control).toHaveAttribute('data-capability-op', op);
  const cap = caps.get(op);
  await expect(control).toHaveAttribute('data-capability-enabled', cap?.enabled ? 'true' : 'false');
  if (!cap?.enabled) {
    await expect(control).toBeDisabled();
    if (cap?.reason) {
      await expect(control).toHaveAttribute('title', cap.reason);
    }
  }
}

test.describe('Gateway VIPs, LB/NAT64 status and perf counters (real server)', () => {
  test('the VIP card shows the system-tenant refusal of GET /api/v1/sdn/gateway/lb/vips', async ({ adminPage }) => {
    const [res] = await Promise.all([answerOf(adminPage, VIPS_PATH), adminPage.goto('/networking/gateway')]);
    const message = await tenantRefusal(res);

    const card = adminPage.getByTestId('vips-card');
    await expect(card).toBeVisible();
    await expect(adminPage.getByTestId('vips-admin-only')).toHaveCount(0);
    // A refused list shows under "VIPs could not be listed" (vips-list-error);
    // vips-error is the write alert.
    const error = adminPage.getByTestId('vips-list-error');
    await expect(error).toBeVisible({ timeout: RETRY_WAIT_MS });
    await expect(error).toContainText(message, { timeout: RETRY_WAIT_MS });
  });

  test('the LB and NAT64 cards show the system-tenant refusal of their status reads', async ({ adminPage }) => {
    const [lb, nat64] = await Promise.all([
      answerOf(adminPage, LB_STATUS_PATH),
      answerOf(adminPage, NAT64_STATUS_PATH),
      adminPage.goto('/networking/gateway'),
    ]);

    const card = adminPage.getByTestId('lb-nat64-status-card');
    await expect(card).toBeVisible();
    for (const [res, name] of [
      [lb, 'lb-status'],
      [nat64, 'nat64-status'],
    ] as const) {
      const message = await tenantRefusal(res);
      const error = card.getByTestId(`${name}-error`);
      await expect(error).toBeVisible({ timeout: RETRY_WAIT_MS });
      await expect(error).toContainText(message, { timeout: RETRY_WAIT_MS });
    }
  });

  test('the perf counter reads follow the server capability and show the refusal', async ({ adminPage }) => {
    const [capsRes] = await Promise.all([
      answerOf(adminPage, CAPABILITIES_PATH),
      adminPage.goto('/networking/gateway'),
    ]);
    const caps = await capabilitiesOf(capsRes);

    await expect(adminPage.getByTestId('perf-counters-card')).toBeVisible();
    await expect(adminPage.getByTestId('perf-counters-admin-only')).toHaveCount(0);
    await expectGated(adminPage, 'perf-datapath-load', DATAPATH_OP, caps);
    await expectGated(adminPage, 'perf-conntrack-load', CONNTRACK_OP, caps);

    for (const [op, readPath, load, resultId] of [
      [DATAPATH_OP, DATAPATH_PATH, 'perf-datapath-load', 'perf-datapath-result'],
      [CONNTRACK_OP, CONNTRACK_PATH, 'perf-conntrack-load', 'perf-conntrack-result'],
    ] as const) {
      if (!caps.get(op)?.enabled) continue;
      const reads: Request[] = [];
      adminPage.on('request', (r) => {
        if (isGet(r, readPath)) reads.push(r);
      });
      // The conntrack zone field stays empty: the read asks for every zone.
      const [res] = await Promise.all([answerOf(adminPage, readPath), adminPage.getByTestId(load).click()]);
      const message = await tenantRefusal(res);
      // A 403 is not retryable, so the page sends the read once.
      await expect.poll(() => reads.length, { timeout: RETRY_WAIT_MS }).toBe(expectedReads(res.status()));
      const error = adminPage.getByTestId('perf-counters-error');
      await expect(error).toBeVisible({ timeout: RETRY_WAIT_MS });
      await expect(error).toContainText(message, { timeout: RETRY_WAIT_MS });
      await expect(adminPage.getByTestId(resultId)).toHaveCount(0);
    }
  });

  test('AddVIP sends the form once and shows the system-tenant refusal', async ({ adminPage }) => {
    const requests: Request[] = [];
    adminPage.on('request', (r) => requests.push(r));
    const lbWrites = () =>
      requests.filter(
        (r) => ['POST', 'PUT', 'DELETE'].includes(r.method()) && new URL(r.url()).pathname.startsWith(`${GATEWAY}/lb/`),
      );

    const [capsRes] = await Promise.all([
      answerOf(adminPage, CAPABILITIES_PATH),
      adminPage.goto('/networking/gateway'),
    ]);
    const caps = await capabilitiesOf(capsRes);
    await expect(adminPage.getByTestId('vips-card')).toBeVisible();
    await expectGated(adminPage, 'vip-add', ADD_OP, caps);
    expect(lbWrites()).toHaveLength(0);
    if (!caps.get(ADD_OP)?.enabled) return;

    // A TEST-NET VIP on a port no other run is likely to pick.
    const address = '192.0.2.200';
    const port = 40000 + (Date.now() % 20000);
    const row = adminPage.getByTestId(`vip-tcp-${address}-${port}`);
    const error = adminPage.getByTestId('vips-error');

    await adminPage.getByTestId('vip-protocol').selectOption('tcp');
    await adminPage.getByTestId('vip-address').fill(address);
    await adminPage.getByTestId('vip-port').fill(String(port));
    await adminPage.getByTestId('vip-backends').fill('192.0.2.201:8080');
    const [addRes] = await Promise.all([
      adminPage.waitForResponse(
        (r) => r.request().method() === 'POST' && new URL(r.url()).pathname === VIPS_PATH,
      ),
      adminPage.getByTestId('vip-add').click(),
    ]);
    // AddVIP's body is the flat restapi.LBVIPRequest the router decodes.
    const posts = requests.filter((r) => r.method() === 'POST' && new URL(r.url()).pathname === VIPS_PATH);
    expect(posts).toHaveLength(1);
    const sent = posts[0].postDataJSON() as { address?: string; port?: number };
    expect(sent.address).toBe(address);
    expect(sent.port).toBe(port);

    // The guard refuses the add: the card shows the server's message, no row
    // appears, and the write is not re-sent.
    const message = await tenantRefusal(addRes);
    await expect(error).toBeVisible();
    await expect(error).toContainText(message);
    await expect(row).toHaveCount(0);
    expect(lbWrites()).toHaveLength(1);
  });
});
