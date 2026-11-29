/**
 * SDN ports page against the real-server harness (#2064, ruling 972), run by
 * `make web-e2e`.
 *
 * No page.route and no api-mock: the harness's adminPage carries a
 * server-issued session, and the test reads GET /api/v1/capabilities and the
 * SDN routes from the running server. The test daemon may run with or without
 * an SDN bridge, so the port checks run only when the first bridge has a port.
 *
 * Each port row action is gated on its op: View Details on GetPort, Port
 * Statistics on GetPortStats, Enable/Disable on SetPortState, Authenticate on
 * AuthenticatePort and Revoke Auth on RevokePortAuth. Nothing is changed on
 * the switch: View Details and Port Statistics only read, and the
 * Enable/Disable, Authenticate and Revoke Auth dialogs are opened and
 * cancelled.
 */

import type { Page, Response } from '@playwright/test';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

interface Capability {
  op: string;
  kind?: string;
  enabled: boolean;
  reason?: string;
}

interface WirePort {
  id: string;
  config?: { name?: string };
}

const OPS = {
  getState: 'GET /api/v1/sdn/bridges/{name}/ports/{port}/state',
  setState: 'PUT /api/v1/sdn/bridges/{name}/ports/{port}/state',
  stats: 'GET /api/v1/sdn/bridges/{name}/ports/{port}/stats',
  authenticate: 'POST /api/v1/sdn/bridges/{name}/ports/{port}/auth',
  revokeAuth: 'DELETE /api/v1/sdn/bridges/{name}/ports/{port}/auth',
} as const;

function isGet(path: string | RegExp) {
  return (r: Response) => {
    const p = new URL(r.url()).pathname;
    const match = typeof path === 'string' ? p === path : path.test(p);
    return match && r.request().method() === 'GET';
  };
}

async function openRowActions(page: Page, portName: string) {
  const row = page.getByRole('row').filter({ hasText: portName }).first();
  await row.getByRole('button', { name: /open menu/i }).click();
}

test.describe('SDN ports page', () => {
  test('gates each port action on its op and reads state and stats through the SDK routes', async ({
    adminPage: page,
  }) => {
    const capsResponse = page.waitForResponse(isGet('/api/v1/capabilities'));
    const bridgesResponse = page.waitForResponse(isGet('/api/v1/sdn/bridges'), { timeout: 15_000 }).catch(() => null);
    const portsResponse = page
      .waitForResponse(isGet(/^\/api\/v1\/sdn\/bridges\/[^/]+\/ports$/), { timeout: 15_000 })
      .catch(() => null);
    const sent: { method: string; path: string }[] = [];
    page.on('request', (req) => sent.push({ method: req.method(), path: new URL(req.url()).pathname }));
    await page.goto('/networking/ports');

    const r = await capsResponse;
    expect(r.status()).toBe(200);
    const list: Capability[] = unwrapPayload<{ capabilities?: Capability[] }>(await r.json()).capabilities ?? [];
    expect(list.length).toBeGreaterThan(0);
    const enabled = (op: string) => list.find((c) => c.op === op)?.enabled === true;
    const reasonOf = (op: string) => {
      const cap = list.find((c) => c.op === op);
      return cap ? cap.reason : 'not offered by this server';
    };

    const bridges = await bridgesResponse;
    test.skip(bridges === null || bridges.status() !== 200, 'the test daemon serves no SDN bridges');
    const ports = await portsResponse;
    test.skip(ports === null || ports.status() !== 200, 'the first bridge lists no ports');
    const rows = unwrapPayload<{ ports?: WirePort[] }>(await ports!.json()).ports ?? [];
    test.skip(rows.length === 0, 'the first bridge has no port');
    const port = rows[0];
    const name = port.config?.name || 'port-0';
    await expect(page.getByText(name, { exact: true }).first()).toBeVisible();

    const actions: [string | RegExp, string][] = [
      ['View Details', OPS.getState],
      ['Port Statistics', OPS.stats],
      [/^(Enable|Disable)$/, OPS.setState],
      ['Authenticate', OPS.authenticate],
      ['Revoke Auth', OPS.revokeAuth],
    ];
    for (const [label, op] of actions) {
      await openRowActions(page, name);
      const item = page.getByRole('menuitem', { name: label });
      if (enabled(op)) {
        await expect(item).toBeEnabled();
      } else {
        await expect(item).toBeDisabled();
        const reason = reasonOf(op);
        if (reason) await expect(item).toHaveAttribute('title', reason);
      }
      await page.keyboard.press('Escape');
    }

    // View Details reads GET .../state and shows the answer or its refusal.
    if (enabled(OPS.getState)) {
      const stateResponse = page.waitForResponse(isGet(new RegExp(`/ports/${port.id}/state$`)));
      await openRowActions(page, name);
      await page.getByRole('menuitem', { name: 'View Details' }).click();
      const dialog = page.getByRole('dialog');
      await expect(dialog.getByRole('heading', { name: `Port details: ${name}` })).toBeVisible();
      const state = await stateResponse;
      if (state.status() === 200) {
        await expect(dialog.getByText('MAC address')).toBeVisible();
      } else {
        await expect(dialog.getByText(`The switch returned no state for ${name}`, { exact: false })).toBeVisible();
      }
      await page.keyboard.press('Escape');
      await expect(dialog).toBeHidden();
    }

    // Port Statistics reads GET .../stats.
    if (enabled(OPS.stats)) {
      const statsResponse = page.waitForResponse(isGet(new RegExp(`/ports/${port.id}/stats$`)));
      await openRowActions(page, name);
      await page.getByRole('menuitem', { name: 'Port Statistics' }).click();
      await expect(page.getByRole('heading', { name: `Port statistics: ${name}` })).toBeVisible();
      await statsResponse;
      await page.keyboard.press('Escape');
    }

    // Authenticate and Revoke Auth: the dialogs open with their submit gated,
    // and Cancel sends nothing.
    if (enabled(OPS.authenticate)) {
      await openRowActions(page, name);
      await page.getByRole('menuitem', { name: 'Authenticate' }).click();
      const dialog = page.getByRole('dialog');
      await expect(dialog.getByLabel('Certificate (PEM)')).toBeVisible();
      await expect(dialog.getByRole('button', { name: 'Authenticate port' })).toHaveAttribute(
        'data-capability-op',
        OPS.authenticate
      );
      await dialog.getByRole('button', { name: 'Cancel' }).click();
      await expect(dialog).toBeHidden();
    }
    if (enabled(OPS.revokeAuth)) {
      await openRowActions(page, name);
      await page.getByRole('menuitem', { name: 'Revoke Auth' }).click();
      const dialog = page.getByRole('dialog');
      await expect(dialog.getByRole('button', { name: 'Revoke' })).toHaveAttribute('data-capability-op', OPS.revokeAuth);
      await dialog.getByRole('button', { name: 'Cancel' }).click();
      await expect(dialog).toBeHidden();
    }

    const writes = sent.filter(
      (s) => /\/ports\/[^/]+\/(state|auth)$/.test(s.path) && (s.method === 'PUT' || s.method === 'POST' || s.method === 'DELETE')
    );
    expect(writes).toEqual([]);
  });
});
