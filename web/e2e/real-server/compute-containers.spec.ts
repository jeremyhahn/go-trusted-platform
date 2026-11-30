import type { Page, Response } from '@playwright/test';
import { expect, test } from './fixtures';
import { isServiceNotConfigured } from 'trusted-platform-sdk';
import { unwrapPayload } from './fixtures/wire';

/**
 * The container detail page against the real platformd (#2045, epic #1665).
 *
 * The test daemon's config (web/e2e/real-server/platformd.test.yaml) has no
 * compute section, so the server refuses the container load with the
 * structured 503 reason SERVICE_NOT_CONFIGURED and the page shows "Compute is
 * not available on this node"; a server with compute configured refuses an
 * unknown container id instead and the page shows its error state with the
 * server's reason. Never an endless spinner. The ops the page's controls gate
 * (and the VM attest card's Verify) are checked against GET /api/v1/capabilities.
 *
 * Read-only: no page.route, no writes, and no write control is clicked.
 */

// The SDK retries a 5xx refusal with backoff (1 s, 2 s, 4 s) before the page
// sees it.
const AFTER_RETRIES = { timeout: 20_000 };

/** Waits for the page's own GET of exactly path. */
function apiResponse(page: Page, path: string): Promise<Response> {
  return page.waitForResponse(
    (r) => r.request().method() === 'GET' && new URL(r.url()).pathname === path,
  );
}

const MISSING_CONTAINER = 'e2e-missing-container';

const UNAVAILABLE = 'Compute is not available on this node';

// Every op a control on the container detail page gates, and the VM attest
// card's Verify.
const DETAIL_OPS = [
  'GET /api/v1/compute/containers/{id}',
  'GET /api/v1/compute/containers/{id}/metrics',
  'POST /api/v1/compute/containers/{id}/exec',
  'POST /api/v1/compute/containers/{id}/attest',
  'POST /api/v1/compute/vms/{id}/attest/verify',
] as const;

test.describe('Container detail page', () => {
  test('a refused container load shows the error state with the server reason', async ({ adminPage, sdk }) => {
    const containerPath = `/api/v1/compute/containers/${MISSING_CONTAINER}`;
    // The page only sends the GET when the server offers the op: read the gate first.
    const caps = await sdk.capabilities.list();
    expect(caps.success, JSON.stringify(caps.error)).toBeTruthy();
    const getCap = (caps.data?.capabilities ?? []).find((c) => c.op === 'GET /api/v1/compute/containers/{id}');
    expect(getCap, 'the capability list carries GET /api/v1/compute/containers/{id}').toBeDefined();

    if (!getCap?.enabled) {
      const containerGets: string[] = [];
      adminPage.on('request', (req) => {
        if (req.method() === 'GET' && new URL(req.url()).pathname === containerPath) {
          containerGets.push(req.url());
        }
      });
      await adminPage.goto(`/compute/containers/${MISSING_CONTAINER}`);
      const reason = getCap?.reason ?? '';
      if (reason.startsWith('not-configured')) {
        // No compute on this node: the page says so and reads nothing.
        await expect(adminPage.getByText(UNAVAILABLE)).toBeVisible(AFTER_RETRIES);
      } else {
        await expect(adminPage.getByTestId('container-info')).toContainText(reason, AFTER_RETRIES);
      }
      expect(containerGets, 'the page sent no container GET while the op is off').toEqual([]);
      return;
    }

    const containerRes = apiResponse(adminPage, `/api/v1/compute/containers/${MISSING_CONTAINER}`);
    await adminPage.goto(`/compute/containers/${MISSING_CONTAINER}`);
    const res = await containerRes;

    expect(res.ok(), `${res.url()} answered ${res.status()} for an unknown container`).toBeFalsy();
    const body: unknown = await res.json();
    // An error envelope carries no payload: unwrapPayload refuses it with the reason.
    expect(() => unwrapPayload(body)).toThrow(/error envelope/);
    const envelope = body as { error?: unknown; reason?: unknown };
    const reason = envelope.error;

    const error = adminPage.getByTestId('container-detail-error');
    if (envelope.reason === 'SERVICE_NOT_CONFIGURED') {
      // No compute on this node: the page says so instead of an error alert.
      await expect(adminPage.getByText(UNAVAILABLE)).toBeVisible(AFTER_RETRIES);
      await expect(error).toHaveCount(0);
      return;
    }
    await expect(error).toBeVisible(AFTER_RETRIES);
    if (typeof reason === 'string' && reason !== '') {
      await expect(error).toContainText(reason);
    }
  });

  test('the server lists every op the container detail page gates', async ({ sdk }) => {
    const res = await sdk.capabilities.list();
    expect(res.success, JSON.stringify(res.error)).toBeTruthy();
    const listed = new Map((res.data?.capabilities ?? []).map((c) => [c.op, c]));

    // Without compute the server still lists each op, disabled with a
    // not-configured reason, so no control reads "not offered".
    const container = await sdk.compute.getContainer(MISSING_CONTAINER);
    const notConfigured = container.success === false && isServiceNotConfigured(container.error);

    for (const op of DETAIL_OPS) {
      const cap = listed.get(op);
      expect(cap, `the capability list carries ${op}`).toBeDefined();
      if (notConfigured) {
        expect(cap?.enabled, `${op} is off without compute`).toBe(false);
        expect(cap?.reason ?? '').toMatch(/^not-configured: /);
      }
    }
  });
});
