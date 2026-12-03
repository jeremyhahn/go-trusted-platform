import { expect, test } from './fixtures';

/**
 * Real-server spec for the IAM policy and app pages (row #2054, epic #1665).
 *
 * Creates a policy through the console's new-policy form, then drives
 * GetPolicy, ValidatePolicy, UpdatePolicy (description only: the server
 * refuses a spec on update), GetApp and UpdateApp through the console against
 * the real server: no page.route, every answer comes from the API. Each gated
 * control is checked to be enabled by the server's capabilities.
 *
 * The pinned server's GetPolicy may return no spec; the validate card then
 * takes a pasted spec, so Validate always sends a real POST that must answer
 * 200 with a valid result. A policy edit must answer 200 and persist (page
 * text and SDK read). The pinned server lacks App update: a rename answers
 * 200 and persists, or 501 and the page shows the refusal while the SDK read
 * keeps the old name. Any other status fails.
 */

function unique(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
}

/** The REST wire carries the resource either bare or under a key. */
function unwrap(data: unknown, key: string): Record<string, unknown> {
  const raw = (data ?? {}) as Record<string, unknown>;
  return ((raw[key] as Record<string, unknown> | undefined) ?? raw) as Record<string, unknown>;
}

test.describe('IAM policies and apps (real server)', () => {
  test('creates a policy through the form, views, validates and edits it', async ({ adminPage, sdk, tenant }) => {
    const name = unique('e2e-policy');
    const description = 'created by the real-server spec';

    // CreatePolicy through the console's form: the POST the page sends must
    // answer 2xx and the policy must then read back through the SDK.
    await adminPage.goto('/iam/policies/new');
    await adminPage.getByLabel('Name *', { exact: true }).fill(name);
    await adminPage.getByLabel('Description', { exact: true }).fill(description);
    await adminPage.getByLabel('Actions (comma-separated)', { exact: true }).fill('read');
    await adminPage.getByLabel('Resources (comma-separated)', { exact: true }).fill('kv://e2e/*');
    const create = adminPage.getByRole('button', { name: 'Create Policy', exact: true });
    await expect(create).toHaveAttribute('data-capability-enabled', 'true');
    const posted = adminPage.waitForResponse(
      (r) =>
        r.request().method() === 'POST' &&
        new URL(r.url()).pathname === `/api/v1/iam/tenants/${tenant.id}/policies`,
      { timeout: 15_000 },
    );
    await create.click();
    const createResponse = await posted;
    expect(createResponse.ok(), await createResponse.text()).toBe(true);
    const created = await sdk.iam.getPolicy(tenant.id, name);
    expect(created.success, JSON.stringify(created.error)).toBe(true);

    // GetPolicy
    await adminPage.goto(`/iam/policies/${encodeURIComponent(name)}`);
    await expect(adminPage.getByText(name, { exact: true }).first()).toBeVisible({ timeout: 15_000 });
    await expect(adminPage.getByText(description, { exact: true })).toBeVisible();

    // ValidatePolicy: the card validates the YAML in its field. The pinned
    // server's GetPolicy may return no spec, so the spec pastes a valid one
    // whenever the field is empty; either way a real POST must answer 200.
    const yamlField = adminPage.getByLabel('Policy YAML to validate', { exact: true });
    if ((await yamlField.inputValue()).trim() === '') {
      await yamlField.fill(
        [
          'apiVersion: v1',
          'kind: Policy',
          'metadata:',
          `  name: "${name}"`,
          `  tenant: "${tenant.id}"`,
          `  description: "${description}"`,
          'spec:',
          '  rules:',
          '    - name: rule-1',
          '      effect: allow',
          '      actions: ["read"]',
          '      resources: ["kv://e2e/*"]',
        ].join('\n'),
      );
    }
    const validate = adminPage.getByRole('button', { name: 'Validate', exact: true });
    await expect(validate).toHaveAttribute('data-capability-enabled', 'true');
    const validated = adminPage.waitForResponse(
      (r) =>
        r.request().method() === 'POST' &&
        new URL(r.url()).pathname === `/api/v1/iam/tenants/${tenant.id}/policies/validate`,
      { timeout: 15_000 },
    );
    await validate.click();
    const validation = await validated;
    expect(validation.status(), await validation.text()).toBe(200);
    await expect(adminPage.getByText('Policy is valid', { exact: true })).toBeVisible({ timeout: 15_000 });

    // UpdatePolicy: the edit must answer 200 and persist (page text and SDK read).
    await adminPage.getByRole('button', { name: 'Edit' }).click();
    await adminPage.getByLabel('Description', { exact: true }).fill('edited by the real-server spec');
    const save = adminPage.getByRole('button', { name: 'Save', exact: true });
    await expect(save).toHaveAttribute('data-capability-enabled', 'true');
    const put = adminPage.waitForResponse(
      (r) =>
        r.request().method() === 'PUT' &&
        new URL(r.url()).pathname ===
          `/api/v1/iam/tenants/${tenant.id}/policies/${encodeURIComponent(name)}`,
      { timeout: 15_000 },
    );
    await save.click();
    const response = await put;
    expect(response.status(), await response.text()).toBe(200);
    await expect(adminPage.getByText('edited by the real-server spec', { exact: true })).toBeVisible({
      timeout: 15_000,
    });
    const got = await sdk.iam.getPolicy(tenant.id, name);
    expect(got.success).toBe(true);
    expect(unwrap(got.data, 'policy').description).toBe('edited by the real-server spec');
  });

  test('opens an app and renames it', async ({ adminPage, sdk, tenant }) => {
    const name = unique('e2e-app');
    const registered = await sdk.iam.registerApp({
      tenantId: tenant.id,
      name,
      redirectUris: ['https://example.com/callback'],
      grantTypes: ['client_credentials'],
    } as Parameters<typeof sdk.iam.registerApp>[0]);
    expect(registered.success).toBe(true);
    const app = unwrap(registered.data, 'app');
    const clientId = String(app.client_id ?? app.clientId ?? '');
    expect(clientId).not.toBe('');

    // GetApp
    await adminPage.goto(`/iam/apps/${encodeURIComponent(clientId)}`);
    await expect(adminPage.getByText(name, { exact: true }).first()).toBeVisible({ timeout: 15_000 });

    // UpdateApp
    const renamed = `${name}-renamed`;
    await adminPage.getByLabel('Application name').fill(renamed);
    const save = adminPage.getByRole('button', { name: 'Save', exact: true });
    await expect(save).toHaveAttribute('data-capability-enabled', 'true');
    // The rename answers 200 and persists, or 501 (the pinned server lacks
    // App update) and the page shows the refusal while the name stays.
    const put = adminPage.waitForResponse(
      (r) =>
        r.request().method() === 'PUT' &&
        r.url().includes('/iam/tenants/') &&
        r.url().includes(`/apps/${encodeURIComponent(clientId)}`),
      { timeout: 15_000 },
    );
    await save.click();
    const response = await put;
    if (response.status() === 501) {
      await expect(adminPage.getByText('Failed to update application').first()).toBeVisible({
        timeout: 15_000,
      });
      const kept = await sdk.iam.getApp(tenant.id, clientId);
      expect(kept.success).toBe(true);
      expect(unwrap(kept.data, 'app').name).toBe(name);
      return;
    }
    expect(response.status(), await response.text()).toBe(200);
    await expect(adminPage.getByText(renamed, { exact: true }).first()).toBeVisible({ timeout: 15_000 });
    const got = await sdk.iam.getApp(tenant.id, clientId);
    expect(got.success).toBe(true);
    expect(unwrap(got.data, 'app').name).toBe(renamed);
  });
});
