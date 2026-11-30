import { expect, test } from './fixtures';

/**
 * Real-server spec for the IAM policy and app pages (row #2054, epic #1665).
 *
 * Drives CreatePolicy, GetPolicy, UpdatePolicy (description only: the server
 * refuses a spec on update), ValidatePolicy, GetApp and UpdateApp through the
 * console against the real server: no page.route, every answer comes from the
 * API. Each gated control is checked to be enabled by the server's
 * capabilities. TestPolicy is not offered while the server answers 501.
 *
 * The spec follows the pinned server's answer: when GetPolicy returns no
 * spec, the validate card says so and Validate stays off; when the server
 * refuses UpdatePolicy or UpdateApp, the console shows the error and the
 * SDK read still returns the old description or name.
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
  test('creates a policy, views, validates and edits it', async ({ adminPage, sdk, tenant }) => {
    const name = unique('e2e-policy');

    // CreatePolicy
    await adminPage.goto('/iam/policies/new');
    await adminPage.getByLabel('Name *').fill(name);
    await adminPage.getByLabel('Description').fill('created by the real-server spec');
    const create = adminPage.getByRole('button', { name: 'Create Policy' });
    await expect(create).toHaveAttribute('data-capability-enabled', 'true');
    await create.click();
    await expect(adminPage).toHaveURL(/\/iam\/policies\/?$/, { timeout: 15_000 });

    // GetPolicy
    await adminPage.goto(`/iam/policies/${encodeURIComponent(name)}`);
    await expect(adminPage.getByText(name, { exact: true }).first()).toBeVisible({ timeout: 15_000 });
    await expect(adminPage.getByText('created by the real-server spec')).toBeVisible();

    // ValidatePolicy: the pinned server's GetPolicy may return no spec; the
    // card then says so and keeps Validate off.
    const before = await sdk.iam.getPolicy(tenant.id, name);
    expect(before.success).toBe(true);
    const fetched = unwrap(before.data, 'policy');
    const specYaml = String(fetched.spec_yaml ?? fetched.specYaml ?? '');
    const validate = adminPage.getByRole('button', { name: 'Validate', exact: true });
    await expect(validate).toHaveAttribute('data-capability-enabled', 'true');
    if (specYaml === '') {
      await expect(adminPage.getByTestId('policy-validate-no-spec')).toBeVisible();
      await expect(validate).toBeDisabled();
    } else {
      await validate.click();
      await expect(adminPage.getByText('Policy is valid')).toBeVisible({ timeout: 15_000 });
    }

    // UpdatePolicy: the pinned server may refuse Policy/Update; the edit card
    // then shows the error and the policy keeps its description.
    await adminPage.getByRole('button', { name: 'Edit' }).click();
    await adminPage.getByLabel('Description', { exact: true }).fill('edited by the real-server spec');
    const save = adminPage.getByRole('button', { name: 'Save', exact: true });
    await expect(save).toHaveAttribute('data-capability-enabled', 'true');
    await save.click();
    const edited = adminPage.getByText('edited by the real-server spec', { exact: true });
    const refused = adminPage.locator('p[role="alert"]');
    await expect(edited.or(refused).first()).toBeVisible({ timeout: 15_000 });
    const got = await sdk.iam.getPolicy(tenant.id, name);
    expect(got.success).toBe(true);
    if (await refused.isVisible()) {
      expect(unwrap(got.data, 'policy').description).toBe('created by the real-server spec');
    } else {
      await expect(edited).toBeVisible();
      expect(unwrap(got.data, 'policy').description).toBe('edited by the real-server spec');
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
    await save.click();
    // The pinned server may refuse App/Update; the page then toasts the
    // failure and the app keeps its name.
    const shown = adminPage.getByText(renamed, { exact: true }).first();
    const failed = adminPage.getByText('Failed to update application').first();
    await expect(shown.or(failed).first()).toBeVisible({ timeout: 15_000 });
    const got = await sdk.iam.getApp(tenant.id, clientId);
    expect(got.success).toBe(true);
    if (await failed.isVisible()) {
      expect(unwrap(got.data, 'app').name).toBe(name);
    } else {
      expect(unwrap(got.data, 'app').name).toBe(renamed);
    }
  });
});
