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
 * The pinned server implements every operation driven here, so the success
 * path is the contract: each edit must answer 200 and persist (page text and
 * SDK read), and Validate must POST the stored spec and answer 200 with a
 * valid result. A server refusal (an unsupported operation) is covered by the
 * component tests, not here.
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

    // ValidatePolicy: GetPolicy returns the seeded spec and Validate POSTs it.
    const before = await sdk.iam.getPolicy(tenant.id, name);
    expect(before.success).toBe(true);
    const fetched = unwrap(before.data, 'policy');
    const storedSpec = String(fetched.spec_yaml ?? fetched.specYaml ?? '');
    expect(storedSpec, 'GetPolicy must return the seeded spec').not.toBe('');
    const validate = adminPage.getByRole('button', { name: 'Validate', exact: true });
    await expect(validate).toHaveAttribute('data-capability-enabled', 'true');
    const validated = adminPage.waitForResponse(
      (r) =>
        r.request().method() === 'POST' &&
        r.url().includes('/iam/tenants/') &&
        r.url().includes('validate'),
      { timeout: 15_000 },
    );
    await validate.click();
    const validation = await validated;
    expect(validation.status(), await validation.text()).toBe(200);
    await expect(adminPage.getByText('Policy is valid')).toBeVisible({ timeout: 15_000 });

    // UpdatePolicy: the edit must answer 200 and persist.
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
    // The rename must answer 200 and persist.
    const put = adminPage.waitForResponse(
      (r) =>
        r.request().method() === 'PUT' &&
        r.url().includes('/iam/tenants/') &&
        r.url().includes(`/apps/${encodeURIComponent(clientId)}`),
      { timeout: 15_000 },
    );
    await save.click();
    const response = await put;
    expect(response.status(), await response.text()).toBe(200);
    await expect(adminPage.getByText(renamed, { exact: true }).first()).toBeVisible({ timeout: 15_000 });
    const got = await sdk.iam.getApp(tenant.id, clientId);
    expect(got.success).toBe(true);
    expect(unwrap(got.data, 'app').name).toBe(renamed);
  });
});
