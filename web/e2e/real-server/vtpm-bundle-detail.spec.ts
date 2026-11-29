import type { Page } from '@playwright/test';
import { expect, test } from './fixtures';
import { enabledOpsFrom } from './fixtures/vtpm-wire';

/**
 * vTPM bundle detail page against the real daemon (#2071, epic #1665).
 *
 * No page.route mocks: every reply comes from the harness server.
 *
 * Covered here:
 *  - GetBundle, ValidateBundle, GetBundlePath, GetTPMSocketPath and
 *    GetNVRAMPath are listed in GET /api/v1/capabilities;
 *  - on a bundle the server creates, the detail page (/devices/vtpm/{id})
 *    shows the bundle id as its heading (the REST BundleResponse carries no
 *    name), the Validate button carries its capability op and shows a
 *    result, and the Paths card shows three non-empty paths.
 *
 * Not covered, and why (gaps):
 *  - bundle creation needs the swtpm binary on PATH. The Web Console E2E
 *    runner installs none, so there the test records createBundle's
 *    missing-swtpm refusal (a `gap` annotation) and stops; any other refusal
 *    fails the test.
 *  - Delete is not clicked; the bundle is removed through the SDK.
 */

const GET_OP = 'GET /api/v1/vtpm/bundles/{id}';
const VALIDATE_OP = 'POST /api/v1/vtpm/bundles/{id}/validate';
const PATH_OPS: Array<[string, string]> = [
  ['vtpm-path-bundle', 'GET /api/v1/vtpm/bundles/{id}/path'],
  ['vtpm-path-tpm-socket', 'GET /api/v1/vtpm/bundles/{id}/tpm-socket'],
  ['vtpm-path-nvram', 'GET /api/v1/vtpm/bundles/{id}/nvram'],
];

/** The ops the server lists as enabled, from GET /api/v1/capabilities. */
async function enabledOps(page: Page): Promise<Set<string>> {
  const res = await page.request.get('/api/v1/capabilities');
  expect(res.ok(), `GET /api/v1/capabilities: ${res.status()}`).toBe(true);
  return enabledOpsFrom(await res.json());
}

function gap(description: string): void {
  test.info().annotations.push({ type: 'gap', description });
}

/** The one createBundle refusal that is a harness gap: no swtpm binary on the runner. */
const MISSING_SWTPM = /swtpm not installed/;

test.describe('vTPM bundle detail page against the real server', () => {
  test('the bundle detail ops are listed in the server capabilities', async ({ adminPage }) => {
    const enabled = await enabledOps(adminPage);
    for (const op of [GET_OP, VALIDATE_OP, ...PATH_OPS.map(([, o]) => o)]) {
      expect(enabled.has(op), `${op} is listed enabled`).toBe(true);
    }
  });

  test('a created bundle shows its id, validates and shows its paths', async ({ adminPage, sdk }) => {
    const created = await sdk.vtpm.createBundle({ options: { hostname: `e2e-vtpm-detail-${Date.now()}` } });
    if (!created.success || !created.data) {
      expect(created.error?.message ?? '', 'createBundle refused for a reason other than a missing swtpm binary').toMatch(
        MISSING_SWTPM,
      );
      gap(`createBundle refused: ${created.error?.message}`);
      return;
    }
    const bundleId = created.data.id;

    try {
      await adminPage.goto(`/devices/vtpm/${encodeURIComponent(bundleId)}`);
      await expect(adminPage.getByRole('heading', { level: 1, name: bundleId })).toBeVisible();

      const validate = adminPage.getByRole('button', { name: 'Validate', exact: true });
      await expect(validate).toHaveAttribute('data-capability-op', VALIDATE_OP);
      await expect(validate).toBeEnabled();
      await validate.click();
      const result = adminPage.getByTestId('vtpm-validate-result');
      await expect(result).toBeVisible();
      await expect(result).toContainText(/valid|invalid/);

      for (const [testId, op] of PATH_OPS) {
        const row = adminPage.getByTestId(testId);
        await expect(row, op).toHaveAttribute('data-capability-op', op);
        await expect(row.locator('dd'), op).toHaveText(/\/\S+/);
      }
    } finally {
      await sdk.vtpm.deleteBundle(bundleId);
    }
  });
});
