/**
 * NTP page against the real-server harness (#2058, ruling 972), run by
 * `make web-e2e`.
 *
 * No page.route and no api-mock: the harness's adminPage carries a
 * server-issued session, and the test reads GET /api/v1/capabilities and
 * the NTP routes from the running server. The test daemon may run with NTP
 * enabled or without it, so the spec accepts the status card or the
 * not-enabled card, and the sources table read from GET /api/v1/ntp/sources
 * or the Sources card's not-offered reason. The clock is never stepped: the confirm dialog is opened
 * and cancelled.
 */

import type { Response } from '@playwright/test';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

interface Capability {
  op: string;
  kind?: string;
  enabled: boolean;
  reason?: string;
}

function isGet(path: string) {
  return (r: Response) => new URL(r.url()).pathname === path && r.request().method() === 'GET';
}

test.describe('NTP page', () => {
  test('shows the status card or the not-enabled card, the ListSources rows or their reason, with Step Clock gated', async ({
    adminPage: page,
  }) => {
    const capsResponse = page.waitForResponse(isGet('/api/v1/capabilities'));
    const statusResponse = page
      .waitForResponse(isGet('/api/v1/ntp/status'), { timeout: 15_000 })
      .catch(() => null);
    const sourcesResponse = page
      .waitForResponse(isGet('/api/v1/ntp/sources'), { timeout: 15_000 })
      .catch(() => null);
    const requested: string[] = [];
    page.on('request', (req) => requested.push(new URL(req.url()).pathname));
    await page.goto('/networking/ntp');

    const r = await capsResponse;
    expect(r.status()).toBe(200);
    // The browser may already have dropped the page's response body, so the
    // body is read again over the context's API request with the same session.
    const caps = await page.context().request.get(r.url());
    const list: Capability[] =
      unwrapPayload<{ capabilities?: Capability[] }>(await caps.json()).capabilities ?? [];
    expect(list.length).toBeGreaterThan(0);

    const enabled = (op: string) => list.find((c) => c.op === op)?.enabled === true;
    // The reason the page shows for a disabled op: the server's, or the
    // capabilities hook's "not offered" one when the op is not in the list.
    const reasonOf = (op: string) => {
      const cap = list.find((c) => c.op === op);
      return cap ? cap.reason : 'not offered by this server';
    };
    const statusEnabled = enabled('GET /api/v1/ntp/status');
    const sourcesEnabled = enabled('GET /api/v1/ntp/sources');
    const stepEnabled = enabled('POST /api/v1/ntp/step');

    const statusCard = page.locator('[data-testid="ntp-status-card"]');
    const notEnabled = page.locator('[data-testid="ntp-not-enabled"]');
    if (statusEnabled) {
      const status = await statusResponse;
      expect(status, 'GET /api/v1/ntp/status was not read').not.toBeNull();
      expect(status!.status()).toBe(200);
      await expect(statusCard).toBeVisible();
      await expect(notEnabled).toHaveCount(0);
    } else {
      await expect(notEnabled).toBeVisible();
    }

    // ListSources: the table follows GET /api/v1/ntp/sources's answer, or the
    // Sources card shows the capability's reason and the page never reads it.
    const sourcesNotEnabled = page.locator('[data-testid="ntp-sources-not-enabled"]');
    if (sourcesEnabled) {
      const sources = await sourcesResponse;
      expect(sources, 'GET /api/v1/ntp/sources was not read').not.toBeNull();
      expect(sources!.status()).toBe(200);
      const rows =
        unwrapPayload<{ sources?: { address: string }[] }>(await sources!.json()).sources ?? [];
      const tableRows = page.locator('[data-testid="ntp-sources-table"] tbody tr');
      if (rows.length === 0) {
        await expect(tableRows).toHaveCount(1);
        await expect(tableRows).toContainText('No sources configured');
      } else {
        await expect(tableRows).toHaveCount(rows.length);
        for (const row of rows) {
          await expect(
            page.locator('[data-testid="ntp-sources-table"]').getByText(row.address, { exact: true })
          ).toBeVisible();
        }
      }
      await expect(sourcesNotEnabled).toHaveCount(0);
    } else {
      await expect(sourcesNotEnabled).toBeVisible();
      await expect(sourcesNotEnabled).toHaveText(reasonOf('GET /api/v1/ntp/sources') ?? '');
      expect(requested.filter((p) => p === '/api/v1/ntp/sources')).toHaveLength(0);
    }

    const step = page.getByRole('button', { name: 'Step Clock' });
    await expect(step).toHaveAttribute('data-capability-op', 'POST /api/v1/ntp/step');
    await expect(step).toHaveAttribute('data-capability-enabled', String(stepEnabled));
    const stepReason = reasonOf('POST /api/v1/ntp/step');
    if (!stepEnabled && stepReason) {
      await expect(step).toHaveAttribute('title', stepReason);
    }

    if (stepEnabled) {
      await step.click();
      await expect(page.getByRole('dialog')).toBeVisible();
      await page.getByRole('button', { name: 'Cancel' }).click();
      await expect(page.getByRole('dialog')).toBeHidden();
    }
  });

  // Ported from the mocked web/e2e/ntp.spec.ts "shows the NTP status (GetStatus)".
  test('GetStatus: the status card shows what the server answered, or no status when NTP is off', async ({
    adminPage: page,
  }) => {
    const capsResponse = page.waitForResponse(isGet('/api/v1/capabilities'));
    const statusResponse = page
      .waitForResponse(isGet('/api/v1/ntp/status'), { timeout: 15_000 })
      .catch(() => null);
    await page.goto('/networking/ntp');
    await expect(page.getByRole('heading', { name: /^ntp$/i })).toBeVisible();

    const list: Capability[] =
      unwrapPayload<{ capabilities?: Capability[] }>(await (await capsResponse).json()).capabilities ?? [];
    const statusEnabled = list.find((c) => c.op === 'GET /api/v1/ntp/status')?.enabled === true;
    const card = page.getByTestId('ntp-status-card');

    if (!statusEnabled) {
      await expect(card.getByText('No status available')).toBeVisible();
      await expect(card.getByText('Synced', { exact: true })).toHaveCount(0);
      await expect(card.getByText('Not synced', { exact: true })).toHaveCount(0);
      return;
    }

    const res = await statusResponse;
    expect(res, 'GET /api/v1/ntp/status was not read').not.toBeNull();
    expect(res!.status()).toBe(200);
    const status = unwrapPayload<{
      status?: {
        synced?: boolean;
        referenceName?: string;
        referenceId?: string;
        sourcesReachable?: number;
        sourcesTotal?: number;
      };
    }>(await res!.json()).status;
    expect(status, 'GET /api/v1/ntp/status answered no status').toBeTruthy();
    await expect(card.getByText(status!.synced ? 'Synced' : 'Not synced', { exact: true })).toBeVisible();
    await expect(card.getByText(`${status!.sourcesReachable ?? 0} / ${status!.sourcesTotal ?? 0}`)).toBeVisible();
    const reference = status!.referenceName || status!.referenceId;
    if (reference) {
      await expect(card.getByText(reference, { exact: true })).toBeVisible();
    }
  });

  // Ported from the mocked "lists the NTP sources (ListSources)": the state
  // badge of each source the server lists.
  test('ListSources: each source row shows the state the server answered', async ({ adminPage: page }) => {
    const capsResponse = page.waitForResponse(isGet('/api/v1/capabilities'));
    const sourcesResponse = page
      .waitForResponse(isGet('/api/v1/ntp/sources'), { timeout: 15_000 })
      .catch(() => null);
    await page.goto('/networking/ntp');

    const list: Capability[] =
      unwrapPayload<{ capabilities?: Capability[] }>(await (await capsResponse).json()).capabilities ?? [];
    const sourcesEnabled = list.find((c) => c.op === 'GET /api/v1/ntp/sources')?.enabled === true;
    if (!sourcesEnabled) {
      await expect(page.getByTestId('ntp-sources-not-enabled')).toBeVisible();
      await expect(page.getByTestId('ntp-sources-table')).toHaveCount(0);
      return;
    }

    const res = await sourcesResponse;
    expect(res, 'GET /api/v1/ntp/sources was not read').not.toBeNull();
    expect(res!.status()).toBe(200);
    const rows =
      unwrapPayload<{ sources?: { address: string; state: string }[] }>(await res!.json()).sources ?? [];
    const table = page.getByTestId('ntp-sources-table');
    await expect(table.getByTestId('ntp-sources-error')).toHaveCount(0);
    for (const row of rows) {
      await expect(table.locator('tbody tr').filter({ hasText: row.address })).toContainText(row.state);
    }
  });

  // Ported from the cancel half of the mocked "steps the clock after
  // confirmation (Step)": Cancel sends no POST /api/v1/ntp/step. The clock is
  // never stepped on the test host.
  test('Step Clock: the confirm dialog asks first and Cancel sends nothing', async ({ adminPage: page }) => {
    const capsResponse = page.waitForResponse(isGet('/api/v1/capabilities'));
    const steps: string[] = [];
    page.on('request', (req) => {
      if (req.method() === 'POST' && new URL(req.url()).pathname === '/api/v1/ntp/step') steps.push(req.url());
    });
    await page.goto('/networking/ntp');

    const list: Capability[] =
      unwrapPayload<{ capabilities?: Capability[] }>(await (await capsResponse).json()).capabilities ?? [];
    const stepEnabled = list.find((c) => c.op === 'POST /api/v1/ntp/step')?.enabled === true;
    const step = page.getByRole('button', { name: 'Step Clock' });
    await expect(step).toHaveAttribute('data-capability-enabled', String(stepEnabled));

    if (stepEnabled) {
      await step.click();
      const dialog = page.getByRole('dialog');
      await expect(dialog.getByText(/step the clock\?/i)).toBeVisible();
      await dialog.getByRole('button', { name: /cancel/i }).click();
      await expect(page.getByRole('dialog')).toBeHidden();
    } else {
      await expect(page.getByRole('dialog')).toHaveCount(0);
    }
    expect(steps).toEqual([]);
  });
});
