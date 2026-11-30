import type { Page } from '@playwright/test';
import { expect, test } from './fixtures';
import { enabledOpsFrom } from './fixtures/vtpm-wire';

/**
 * #2071 (UI epic #1665): the vTPM templates page against the real server.
 *
 * Covered:
 *  - ListTemplates, CreateTemplate and DeleteTemplate are listed in
 *    GET /api/v1/capabilities;
 *  - on /devices/vtpm/templates, a template created through the New template
 *    dialog shows as its row, and the row's Delete (after the confirm) removes
 *    it from the list.
 *
 * Gaps (next slices): GetTemplate (no detail view yet) and CloneTemplate
 * (clone to a bundle) have no page; ImportBundle stays partial.
 */

const LIST_OP = 'GET /api/v1/vtpm/templates';
const CREATE_OP = 'POST /api/v1/vtpm/templates';
const DELETE_OP = 'DELETE /api/v1/vtpm/templates/{id}';

/** The ops the server lists as enabled, from GET /api/v1/capabilities. */
async function enabledOps(page: Page): Promise<Set<string>> {
  const res = await page.request.get('/api/v1/capabilities');
  expect(res.ok(), `GET /api/v1/capabilities: ${res.status()}`).toBe(true);
  return enabledOpsFrom(await res.json());
}

test.describe('vTPM templates (real server)', () => {
  test('the template list, create and delete ops are listed in the server capabilities', async ({ adminPage }) => {
    const enabled = await enabledOps(adminPage);
    for (const op of [LIST_OP, CREATE_OP, DELETE_OP]) {
      expect(enabled.has(op), `${op} is listed enabled`).toBe(true);
    }
  });

  test('a template created through the dialog is listed and its Delete removes it', async ({ adminPage, sdk }) => {
    const templateId = `e2e-tpl-${Date.now()}`;
    let deletedInUI = false;
    try {
      await adminPage.goto('/devices/vtpm/templates');
      await expect(adminPage.getByRole('heading', { level: 1, name: 'vTPM Templates' })).toBeVisible();

      const create = adminPage.getByRole('button', { name: 'New template' });
      await expect(create).toHaveAttribute('data-capability-op', CREATE_OP);
      await expect(create).toBeEnabled();
      await create.click();

      await adminPage.getByLabel('Template ID').fill(templateId);
      await adminPage.getByLabel('Description').fill('e2e template');
      await adminPage.getByLabel('EK algorithm').selectOption('ECC');
      await adminPage.getByLabel('Secure Boot').check();
      await adminPage.getByRole('button', { name: 'Create', exact: true }).click();

      const row = adminPage.getByTestId(`vtpm-template-${templateId}`);
      await expect(row).toBeVisible();
      await expect(row).toContainText('e2e template');
      await expect(row).toContainText('ECC');

      const del = row.getByRole('button', { name: 'Delete' });
      await expect(del).toHaveAttribute('data-capability-op', DELETE_OP);
      await expect(del).toBeEnabled();
      adminPage.once('dialog', (d) => d.accept());
      await del.click();
      await expect(row).toHaveCount(0);
      deletedInUI = true;
    } finally {
      if (!deletedInUI) {
        // Clean up when the UI delete did not run; a not-found answer is fine.
        await sdk.vtpm.deleteTemplate(templateId).catch(() => undefined);
      }
    }
  });
});
