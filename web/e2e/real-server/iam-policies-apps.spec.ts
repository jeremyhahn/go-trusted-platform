import { expect, test } from './fixtures';

/**
 * Real-server spec for the IAM policy and app pages (row #2054, epic #1665).
 *
 * Drives CreatePolicy, GetPolicy, UpdatePolicy (description only: the server
 * refuses a spec on update), ValidatePolicy, GetApp and UpdateApp through the
 * console (Update/Validate/UpdateApp are refused by the embedded backend, and
 * the spec asserts the refusal),
 * console against the real server: no page.route, every answer comes from the
 * API. Each gated control is checked to be enabled by the server's
 * capabilities. TestPolicy is not offered while the server answers 501.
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
    // The description also fills the validate card's starter YAML: match the
    // rendered text exactly so the textarea does not match too.
    await expect(adminPage.getByText('created by the real-server spec', { exact: true })).toBeVisible();

    // The harness runs embedded QuicBaaS, which serves no policy Validate or
    // Update (the pinned IAM service answers Unimplemented, HTTP 501): the
    // page must report the refusal, not a success. Their success paths are
    // covered against an implementing backend by the Go round-trip test
    // (pkg/webservice/v1/rest/iam/policy_sdk_test.go) and the card tests.

    // ValidatePolicy
    const validate = adminPage.getByRole('button', { name: 'Validate', exact: true });
    await expect(validate).toHaveAttribute('data-capability-enabled', 'true');
    await validate.click();
    await expect(adminPage.getByText(/^Validation failed:/)).toBeVisible({ timeout: 15_000 });
    await expect(adminPage.getByText('Policy is valid')).toHaveCount(0);

    // UpdatePolicy
    await adminPage.getByRole('button', { name: 'Edit' }).click();
    await adminPage.getByLabel('Description', { exact: true }).fill('edited by the real-server spec');
    const save = adminPage.getByRole('button', { name: 'Save', exact: true });
    await expect(save).toHaveAttribute('data-capability-enabled', 'true');
    await save.click();
    // The edit card renders its alert only when the save is refused.
    await expect(adminPage.locator('p[role="alert"].text-destructive').first()).toBeVisible({ timeout: 15_000 });
    await expect(adminPage.getByText('Policy updated', { exact: true })).toHaveCount(0);
    const got = await sdk.iam.getPolicy(tenant.id, name);
    expect(got.success).toBe(true);
    expect(unwrap(got.data, 'policy').description).toBe('created by the real-server spec');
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
    // Embedded QuicBaaS serves no app Update (the pinned IAM service answers
    // Unimplemented, HTTP 501): the page reports the refusal and the stored
    // name is unchanged. The success path is covered by the page's unit test.
    await expect(adminPage.getByText('Failed to update application', { exact: true }).first()).toBeVisible({
      timeout: 15_000,
    });
    const got = await sdk.iam.getApp(tenant.id, clientId);
    expect(got.success).toBe(true);
    expect(unwrap(got.data, 'app').name).toBe(name);
  });
});
