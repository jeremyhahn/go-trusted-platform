import type { Page } from '@playwright/test';
import { expect, test } from './fixtures';
import { enabledOpsFrom } from './fixtures/vtpm-wire';

/**
 * #2071 (UI epic #1665): the vTPM templates page against the real server.
 *
 * Covered:
 *  - ListTemplates, CreateTemplate, DeleteTemplate, GetTemplate and
 *    CloneTemplate are listed in GET /api/v1/capabilities;
 *  - on /devices/vtpm/templates, a template created through the New template
 *    dialog shows as its row; the row's Details (GetTemplate) shows its detail,
 *    the row's Clone (CloneTemplate) is gated and enabled (not clicked: a clone
 *    writes a bundle and may need swtpm), and the row's Delete (after the
 *    confirm) removes it from the list.
 *
 * No template gaps are left; ImportBundle stays partial.
 */

const LIST_OP = 'GET /api/v1/vtpm/templates';
const CREATE_OP = 'POST /api/v1/vtpm/templates';
const DELETE_OP = 'DELETE /api/v1/vtpm/templates/{id}';
const GET_OP = 'GET /api/v1/vtpm/templates/{id}';
const CLONE_OP = 'POST /api/v1/vtpm/templates/{id}/clone';

/** The ops the server lists as enabled, from GET /api/v1/capabilities. */
async function enabledOps(page: Page): Promise<Set<string>> {
  const res = await page.request.get('/api/v1/capabilities');
  expect(res.ok(), `GET /api/v1/capabilities: ${res.status()}`).toBe(true);
  return enabledOpsFrom(await res.json());
}

test.describe('vTPM templates (real server)', () => {
  test('the template list, create, delete, detail and clone ops are listed in the server capabilities', async ({ adminPage }) => {
    const enabled = await enabledOps(adminPage);
    for (const op of [LIST_OP, CREATE_OP, DELETE_OP, GET_OP, CLONE_OP]) {
      expect(enabled.has(op), `${op} is listed enabled`).toBe(true);
    }
  });

  test('a template created through the dialog is listed, its Details reads it and its Delete removes it', async ({ adminPage, sdk }) => {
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
      // Secure Boot is on by default, but it needs a real OVMF vars store and the
      // runner's is blank, so this test opts out explicitly.
      await adminPage.getByLabel('Secure Boot', { exact: true }).uncheck();
      await adminPage.getByRole('button', { name: 'Create', exact: true }).click();

      const row = adminPage.getByTestId(`vtpm-template-${templateId}`);
      await expect(row).toBeVisible();
      await expect(row).toContainText('e2e template');
      await expect(row).toContainText('ECC');
      await expect(row).toContainText('Secure Boot off');

      const details = row.getByRole('button', { name: 'Details' });
      await expect(details).toHaveAttribute('data-capability-op', GET_OP);
      await expect(details).toBeEnabled();
      await details.click();
      const detail = adminPage.getByTestId('vtpm-template-detail');
      await expect(detail).toContainText(templateId);
      await expect(detail).toContainText('e2e template');

      // Clone writes a bundle and may need swtpm: check its gate, never click it.
      const clone = row.getByRole('button', { name: 'Clone' });
      await expect(clone).toHaveAttribute('data-capability-op', CLONE_OP);
      await expect(clone).toBeEnabled();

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
