import type { Locator, Page, Response } from '@playwright/test';
import type {
  GetProxyConfigResponse,
  GetProxyZoneMatrixResponse,
  ListProxyPoolsResponse,
  PlatformClient,
} from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/*
 * The proxy pools page on /networking/proxy/pools against the real server
 * (#2061, UI epic #1665). Read-only: the spec compares what the Pools,
 * Config and Zone matrix cards show with what the server answered to
 * GET /api/v1/proxy/pools, GET /api/v1/proxy/config and
 * GET /api/v1/proxy/zone-matrix (the data, or the server's refusal: the
 * proxy routes serve the system tenant only), and checks New pool follows
 * the capability gate. It never clicks New pool, Edit or Delete. No
 * page.route mocks.
 */

const POOLS_OP = 'GET /api/v1/proxy/pools';
const CONFIG_OP = 'GET /api/v1/proxy/config';
const MATRIX_OP = 'GET /api/v1/proxy/zone-matrix';
const CREATE_OP = 'POST /api/v1/proxy/pools';
const POOLS_PATH = '/api/v1/proxy/pools';
const CONFIG_PATH = '/api/v1/proxy/config';
const MATRIX_PATH = '/api/v1/proxy/zone-matrix';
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
  for (const op of [POOLS_OP, CONFIG_OP, MATRIX_OP, CREATE_OP]) {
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

test.describe('Proxy pools page (real server)', () => {
  test('redirects to login when not authenticated', async ({ page }) => {
    await page.goto('/networking/proxy/pools');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });

  test('the Pools, Config and Zone matrix cards show what the server answers, or the proxy is not enabled', async ({
    adminPage,
    sdk,
  }) => {
    const caps = await proxyCapabilities(sdk);
    const poolsRes = caps[POOLS_OP].enabled ? getResponse(adminPage, POOLS_PATH) : null;
    const configRes = caps[CONFIG_OP].enabled ? getResponse(adminPage, CONFIG_PATH) : null;
    const matrixRes = caps[MATRIX_OP].enabled ? getResponse(adminPage, MATRIX_PATH) : null;
    await adminPage.goto('/networking/proxy/pools');

    if (!caps[POOLS_OP].enabled) {
      const notEnabled = adminPage.getByTestId('proxy-not-enabled');
      await expect(notEnabled).toBeVisible();
      if (caps[POOLS_OP].reason !== NOT_OFFERED) await expect(notEnabled).toContainText(caps[POOLS_OP].reason);
    } else {
      await expect(adminPage.getByTestId('proxy-not-enabled')).toHaveCount(0);
    }

    if (poolsRes) {
      const r = await poolsRes;
      const card = adminPage.getByTestId('proxy-pools');
      if (!r.ok()) {
        await expectRefusal(card, r);
      } else {
        const answer = unwrapPayload<ListProxyPoolsResponse>(await r.json());
        await expect(card.getByRole('alert')).toHaveCount(0);
        const pools = answer.pools ?? [];
        if (pools.length === 0) {
          await expect(card).toContainText('No pools configured.');
        }
        for (const pool of pools) {
          if (pool.id) await expect(card.getByTestId(`proxy-pool-${pool.id}`)).toContainText(pool.id);
        }
      }
    }

    if (configRes) {
      const r = await configRes;
      const card = adminPage.getByTestId('proxy-config');
      if (!r.ok()) {
        await expectRefusal(card, r);
      } else {
        const answer = unwrapPayload<GetProxyConfigResponse>(await r.json());
        await expect(card.getByRole('alert')).toHaveCount(0);
        await expect(card).toContainText(answer.version ?? '-');
        await expect(card).toContainText(String(answer.routes?.length ?? 0));
      }
    }

    if (matrixRes) {
      const r = await matrixRes;
      const card = adminPage.getByTestId('proxy-zone-matrix');
      if (!r.ok()) {
        await expectRefusal(card, r);
      } else {
        const answer = unwrapPayload<GetProxyZoneMatrixResponse>(await r.json());
        await expect(card.getByRole('alert')).toHaveCount(0);
        for (const zone of answer.zones ?? []) {
          await expect(card.getByText(zone).first()).toBeVisible();
        }
      }
    }
  });

  test('New pool follows the capability gate', async ({ adminPage, sdk }) => {
    const caps = await proxyCapabilities(sdk);
    await adminPage.goto('/networking/proxy/pools');
    await expect(adminPage.getByTestId('proxy-pools')).toBeVisible();
    const button = adminPage.getByRole('button', { name: 'New pool' });
    const cap = caps[CREATE_OP];
    await expect(button).toHaveAttribute('data-capability-enabled', String(cap.enabled));
    // An offered button must be enabled, not only carry data-capability-enabled="true".
    if (cap.enabled) {
      await expect(button).toBeEnabled();
    } else {
      await expect(button).toBeDisabled();
      if (cap.reason && cap.reason !== NOT_OFFERED) await expect(button).toHaveAttribute('title', cap.reason);
    }
  });
});
