import type { Request } from '@playwright/test';
import { expect, test } from './fixtures';

/**
 * Gateway flow-programming benchmark (#2052, ruling 972).
 *
 * GetPerfFlows installs temporary switch flows, so the gateway page offers it
 * as one admin-only action behind a confirm dialog. These specs run on the
 * real-server harness against its own platformd (no api-mock), with an admin
 * session the server issues through its WebAuthn flow; without that session
 * they fail, never skip. Cancel sends nothing; confirm sends exactly one POST
 * and the page answers with the result or the server's refusal, and can run
 * again.
 */

const PERF_FLOWS_PATH = '/api/v1/sdn/gateway/perf/flows';

function isPerfFlowsPost(r: Request): boolean {
  return r.url().includes(PERF_FLOWS_PATH) && r.method() === 'POST';
}

test.describe('Gateway flow benchmark', () => {
  test('cancel installs nothing', async ({ adminPage: authenticatedPage }) => {
    const posts: Request[] = [];
    authenticatedPage.on('request', (r) => {
      if (isPerfFlowsPost(r)) posts.push(r);
    });

    await authenticatedPage.goto('/networking/gateway');
    await authenticatedPage.getByTestId('perf-flows-run').click();

    const dialog = authenticatedPage.getByTestId('perf-flows-dialog');
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('Install temporary switch flows?');
    await expect(dialog).toContainText('deletes them when the run ends');

    await authenticatedPage.getByTestId('perf-flows-cancel').click();
    await expect(dialog).toBeHidden();
    await authenticatedPage.waitForLoadState('networkidle');
    expect(posts).toHaveLength(0);
  });

  test('confirm runs one benchmark and the page answers', async ({ adminPage: authenticatedPage }) => {
    const posts: Request[] = [];
    authenticatedPage.on('request', (r) => {
      if (isPerfFlowsPost(r)) posts.push(r);
    });

    await authenticatedPage.goto('/networking/gateway');
    await authenticatedPage.getByTestId('perf-flows-run').click();
    await expect(authenticatedPage.getByTestId('perf-flows-dialog')).toBeVisible();

    const req = authenticatedPage.waitForRequest(isPerfFlowsPost);
    const answer = authenticatedPage.waitForResponse((r) => isPerfFlowsPost(r.request()));
    await authenticatedPage.getByTestId('perf-flows-confirm').click();
    const sent = await req;
    expect(sent.postDataJSON()).toEqual({ count: 1000, batch: true });
    const res = await answer;

    // /api/v1/sdn/gateway/perf/* admits only the system tenant (iam
    // RequireTenant) and the real-server E2E admin administers its own
    // self-service tenant (platformd.test.yaml), so the expected answer is the
    // guard's 403 "required tenant" refusal in the server's JSON envelope, and
    // the page must show it (docs/ui/coverage-matrix.md: gated-off).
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
    expect(message as string, 'the 403 is the system-tenant guard').toContain('required tenant');
    const result = authenticatedPage.getByTestId('perf-flows-result');
    const error = authenticatedPage.getByTestId('perf-flows-error');
    await expect(authenticatedPage.getByText('Benchmark not run')).toBeVisible();
    await expect(error).toBeVisible();
    await expect(result).toHaveCount(0);
    await expect(error).toContainText(message as string);
    await expect(authenticatedPage.getByTestId('perf-flows-run')).toBeEnabled();

    // One confirmation is one run: the SDK never re-sends the POST (#2179
    // Codex).
    await authenticatedPage.waitForLoadState('networkidle');
    expect(posts).toHaveLength(1);
  });
});
