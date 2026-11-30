import type { Locator, Page, Response } from '@playwright/test';
import type { GetProxyStatusResponse, ListProxyRoutesResponse, PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/*
 * The proxy routes page on /networking/proxy against the real server (#2061,
 * UI epic #1665). Read-only: the spec compares what the Status and Routes
 * cards show with what the server answered to GET /api/v1/proxy/status and
 * GET /api/v1/proxy/routes (the data, or the server's refusal: the proxy
 * routes serve the system tenant only), and checks the write buttons follow
 * the capability gate. It never clicks New route, Edit, Delete or Reload
 * config. No page.route mocks.
 */

const ROUTES_OP = 'GET /api/v1/proxy/routes';
const STATUS_OP = 'GET /api/v1/proxy/status';
const CREATE_OP = 'POST /api/v1/proxy/routes';
const RELOAD_OP = 'POST /api/v1/proxy/reload';
const ROUTES_PATH = '/api/v1/proxy/routes';
const STATUS_PATH = '/api/v1/proxy/status';
const NOT_OFFERED = 'not offered by this server';

interface Capability {
  enabled: boolean;
  reason: string;
}

/** The server's answers for the page's ops from its capabilities list. */
async function proxyCapabilities(sdk: PlatformClient): Promise<Record<string, Capability>> {
  const res = await sdk.capabilities.list();
  if (!res.success || !res.data) {
    throw new Error(`capabilities list failed: ${JSON.stringify(res.error)}`);
  }
  const out: Record<string, Capability> = {};
  for (const op of [ROUTES_OP, STATUS_OP, CREATE_OP, RELOAD_OP]) {
    const entry = res.data.capabilities.find((c) => c.op === op);
    out[op] = entry ? { enabled: entry.enabled, reason: entry.reason ?? '' } : { enabled: false, reason: NOT_OFFERED };
  }
  return out;
}

function getResponse(page: Page, path: string): Promise<Response> {
  return page.waitForResponse((r) => r.request().method() === 'GET' && new URL(r.url()).pathname === path);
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

/** A refused read shows the server's refusal in the card's alert. */
async function expectRefusal(card: Locator, r: Response): Promise<void> {
  const alert = card.getByRole('alert');
  await expect(alert).toBeVisible();
  const text = await refusalText(r);
  if (text) await expect(alert).toContainText(text);
}

/**
 * A button follows its op's capability: an offered button must be enabled, not only carry
 * data-capability-enabled="true"; a withheld one is disabled with the reason otherwise.
 */
async function expectGate(page: Page, name: string, cap: Capability): Promise<void> {
  const button = page.getByRole('button', { name });
  await expect(button).toHaveAttribute('data-capability-enabled', String(cap.enabled));
  if (cap.enabled) {
    await expect(button).toBeEnabled();
  } else {
    await expect(button).toBeDisabled();
    if (cap.reason && cap.reason !== NOT_OFFERED) await expect(button).toHaveAttribute('title', cap.reason);
  }
}

test.describe('Proxy routes page (real server)', () => {
  test('redirects to login when not authenticated', async ({ page }) => {
    await page.goto('/networking/proxy');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });

  test('the Status and Routes cards show what the server answers, or the proxy is not enabled', async ({
    adminPage,
    sdk,
  }) => {
    const caps = await proxyCapabilities(sdk);
    const routesRes = caps[ROUTES_OP].enabled ? getResponse(adminPage, ROUTES_PATH) : null;
    const statusRes = caps[STATUS_OP].enabled ? getResponse(adminPage, STATUS_PATH) : null;
    await adminPage.goto('/networking/proxy');

    if (!caps[ROUTES_OP].enabled) {
      const notEnabled = adminPage.getByTestId('proxy-not-enabled');
      await expect(notEnabled).toBeVisible();
      if (caps[ROUTES_OP].reason !== NOT_OFFERED) await expect(notEnabled).toContainText(caps[ROUTES_OP].reason);
    } else {
      await expect(adminPage.getByTestId('proxy-not-enabled')).toHaveCount(0);
    }

    if (routesRes) {
      const r = await routesRes;
      const card = adminPage.getByTestId('proxy-routes');
      if (!r.ok()) {
        await expectRefusal(card, r);
      } else {
        const answer = unwrapPayload<ListProxyRoutesResponse>(await r.json());
        await expect(card.getByRole('alert')).toHaveCount(0);
        const routes = answer.routes ?? [];
        if (routes.length === 0) {
          await expect(card).toContainText('No routes configured.');
        }
        for (const route of routes) {
          if (route.id) await expect(card.getByTestId(`proxy-route-${route.id}`)).toContainText(route.id);
        }
      }
    }

    if (statusRes) {
      const r = await statusRes;
      const card = adminPage.getByTestId('proxy-status');
      if (!r.ok()) {
        await expectRefusal(card, r);
      } else {
        const answer = unwrapPayload<GetProxyStatusResponse>(await r.json());
        await expect(card.getByRole('alert')).toHaveCount(0);
        await expect(card).toContainText(answer.version || '-');
        await expect(card).toContainText(String(answer.routeCount ?? 0));
      }
    }
  });

  test('New route and Reload config follow the capability gate', async ({ adminPage, sdk }) => {
    const caps = await proxyCapabilities(sdk);
    await adminPage.goto('/networking/proxy');
    await expect(adminPage.getByTestId('proxy-routes')).toBeVisible();
    await expectGate(adminPage, 'New route', caps[CREATE_OP]);
    await expectGate(adminPage, 'Reload config', caps[RELOAD_OP]);
  });
});
