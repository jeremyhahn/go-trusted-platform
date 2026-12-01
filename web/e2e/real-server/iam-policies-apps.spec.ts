import { expect, test } from './fixtures';

/**
 * Real-server spec for the IAM policy and app pages (row #2054, epic #1665).
 *
 * Seeds a policy with a valid spec through the SDK's CreatePolicy, then drives
 * GetPolicy, UpdatePolicy (description only: the server
 * refuses a spec on update), ValidatePolicy, GetApp and UpdateApp through the
 * console against the real server: no page.route, every answer comes from the
 * API. Each gated control is checked to be enabled by the server's
 * capabilities.
 *
 * The spec keys each edit on the PUT's HTTP status: a 2xx must persist the
 * edit (page and SDK read); only an exact 501 counts as the pinned server's
 * refusal, where the console shows the error and the SDK read still returns
 * the old description or name; any other status fails. When GetPolicy
 * returns no spec, the validate card says so and Validate stays off.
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
  test('seeds a policy, views, validates and edits it', async ({ adminPage, sdk, tenant }) => {
    const name = unique('e2e-policy');

    // CreatePolicy through the SDK with a valid spec: the server refuses an
    // update of a policy stored without one. The UI create form is covered by
    // the new-policy page's component test.
    const specYaml = [
      'apiVersion: v1',
      'kind: Policy',
      'metadata:',
      `  name: "${name}"`,
      `  tenant: "${tenant.id}"`,
      '  description: "created by the real-server spec"',
      'spec:',
      '  rules:',
      '    - name: rule-1',
      '      effect: allow',
      '      actions: ["read"]',
      '      resources: ["kv://e2e/*"]',
    ].join('\n');
    const created = await sdk.iam.createPolicy({
      tenantId: tenant.id,
      name,
      description: 'created by the real-server spec',
      specYaml,
    } as Parameters<typeof sdk.iam.createPolicy>[0]);
    expect(created.success).toBe(true);

    // GetPolicy
    await adminPage.goto(`/iam/policies/${encodeURIComponent(name)}`);
    await expect(adminPage.getByText(name, { exact: true }).first()).toBeVisible({ timeout: 15_000 });
    await expect(adminPage.getByText('created by the real-server spec')).toBeVisible();

    // ValidatePolicy: the pinned server's GetPolicy may return no spec; the
    // card then says so and keeps Validate off.
    const before = await sdk.iam.getPolicy(tenant.id, name);
    expect(before.success).toBe(true);
    const fetched = unwrap(before.data, 'policy');
    const storedSpec = String(fetched.spec_yaml ?? fetched.specYaml ?? '');
    const validate = adminPage.getByRole('button', { name: 'Validate', exact: true });
    await expect(validate).toHaveAttribute('data-capability-enabled', 'true');
    if (storedSpec === '') {
      await expect(adminPage.getByTestId('policy-validate-no-spec')).toBeVisible();
      await expect(validate).toBeDisabled();
    } else {
      await validate.click();
      await expect(adminPage.getByText('Policy is valid')).toBeVisible({ timeout: 15_000 });
    }

    // UpdatePolicy: a 2xx must persist the edit; only an exact 501 counts as
    // the pinned server's refusal; any other status fails.
    await adminPage.getByRole('button', { name: 'Edit' }).click();
    await adminPage.getByLabel('Description', { exact: true }).fill('edited by the real-server spec');
    const save = adminPage.getByRole('button', { name: 'Save', exact: true });
    await expect(save).toHaveAttribute('data-capability-enabled', 'true');
    const put = adminPage.waitForResponse(
      (r) =>
        r.request().method() === 'PUT' &&
        r.url().includes('/iam/tenants/') &&
        r.url().includes(`/policies/${encodeURIComponent(name)}`),
      { timeout: 15_000 },
    );
    await save.click();
    const response = await put;
    if (response.status() === 501) {
      await test.step('refusal: the server answers UpdatePolicy 501', async () => {
        await expect(adminPage.locator('p[role="alert"]')).toBeVisible({ timeout: 15_000 });
        const got = await sdk.iam.getPolicy(tenant.id, name);
        expect(got.success).toBe(true);
        expect(unwrap(got.data, 'policy').description).toBe('created by the real-server spec');
      });
    } else {
      await test.step('edit: UpdatePolicy persists the description', async () => {
        if (response.status() !== 200) {
          throw new Error(
            `UpdatePolicy answered ${response.status()} (want 200, or exactly 501 as the refusal): ${await response.text()}`,
          );
        }
        expect(response.ok()).toBe(true);
        await expect(adminPage.getByText('edited by the real-server spec', { exact: true })).toBeVisible({
          timeout: 15_000,
        });
        const got = await sdk.iam.getPolicy(tenant.id, name);
        expect(got.success).toBe(true);
        expect(unwrap(got.data, 'policy').description).toBe('edited by the real-server spec');
      });
    }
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
    // A 2xx must persist the new name; only an exact 501 counts as the
    // pinned server's refusal; any other status fails.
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
      await test.step('refusal: the server answers UpdateApp 501', async () => {
        await expect(adminPage.getByText('Failed to update application').first()).toBeVisible({
          timeout: 15_000,
        });
        const got = await sdk.iam.getApp(tenant.id, clientId);
        expect(got.success).toBe(true);
        expect(unwrap(got.data, 'app').name).toBe(name);
      });
    } else {
      await test.step('edit: UpdateApp persists the name', async () => {
        expect(response.status()).toBe(200);
        expect(response.ok()).toBe(true);
        await expect(adminPage.getByText(renamed, { exact: true }).first()).toBeVisible({ timeout: 15_000 });
        const got = await sdk.iam.getApp(tenant.id, clientId);
        expect(got.success).toBe(true);
        expect(unwrap(got.data, 'app').name).toBe(renamed);
      });
    }
  });
});
