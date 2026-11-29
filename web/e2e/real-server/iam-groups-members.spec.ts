import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';

/**
 * IAM group members, permission check and tenants gates against the real
 * platformd (#2053, epic #1665).
 *
 * Each page reads the capabilities from the daemon itself, and every control
 * carries its op's answer in data-capability-op / data-capability-enabled.
 * Add member, Remove and Check permission are held off for the embedded SDK
 * gap (no Group AddMember/RemoveMember, IAM decision point not configured;
 * docs/SPEC.md, #949): they keep their op, are disabled and carry
 * data-integration-gap="true" whatever the server answers.
 * The tenant routes are system-only: the tenants test runs as the system
 * admin (systemPage / systemRequest) and creates and deletes one disposable
 * tenant; a separate test checks the tenant admin is refused.
 */

/** The tenants array of a list response, whether or not it is enveloped. */
function tenantsOf(body: unknown): unknown {
  if (Array.isArray(body)) return body;
  const b = body as { tenants?: unknown; payload?: { tenants?: unknown }; data?: { tenants?: unknown } } | null;
  return b?.payload?.tenants ?? b?.tenants ?? b?.data?.tenants;
}

/** The daemon's ResponseWriter.Success200 nests the result under `payload`. */
function payloadOf(body: unknown): unknown {
  const p = (body as { payload?: unknown } | null)?.payload;
  return p && typeof p === 'object' ? p : body;
}

interface CapabilityEntry {
  op: string;
  enabled: boolean;
  reason?: string;
}

const GROUP_GET_OP = 'GET /api/v1/iam/tenants/{tenant}/groups/{id}';
const MEMBER_ADD_OP = 'POST /api/v1/iam/tenants/{tenant}/groups/{id}/members/{user}';
const MEMBER_REMOVE_OP = 'DELETE /api/v1/iam/tenants/{tenant}/groups/{id}/members/{user}';
const PERMISSION_LIST_OPS = [
  'GET /api/v1/iam/tenants/{tenant}/groups',
  'GET /api/v1/iam/tenants/{tenant}/policies',
  'GET /api/v1/iam/tenants/{tenant}/roles',
];
const PERMISSION_CHECK_OP = 'POST /api/v1/iam/tenants/{tenant}/permissions/check';
const TENANT_LIST_OP = 'GET /api/v1/iam/tenants';
const TENANT_CREATE_OP = 'POST /api/v1/iam/tenants';
const TENANT_DELETE_OP = 'DELETE /api/v1/iam/tenants/{tenant}';

async function capabilityList(sdk: PlatformClient): Promise<CapabilityEntry[]> {
  const res = await sdk.capabilities.list();
  expect(res.success, `capabilities.list: ${JSON.stringify(res.error)}`).toBeTruthy();
  return res.data?.capabilities ?? [];
}

function entry(caps: CapabilityEntry[], op: string): CapabilityEntry {
  const found = caps.find((c) => c.op === op);
  expect(found, `the capabilities list has no entry for ${op}`).toBeDefined();
  return found!;
}

test.describe('IAM group members, permission check and tenants against the real platformd', () => {
  test('group detail member controls are held off for the embedded SDK gap', async ({
    adminPage,
    sdk,
    tenant,
  }) => {
    const caps = await capabilityList(sdk);
    const get = entry(caps, GROUP_GET_OP);
    if (!get.enabled) {
      test.skip(true, `the server does not offer ${GROUP_GET_OP}: ${get.reason ?? ''}`);
      return;
    }
    const groups = await sdk.iam.listGroups({ tenantId: tenant.id });
    const group = groups.success ? groups.data?.groups?.[0] : undefined;
    if (!group) {
      test.skip(true, 'the tenant has no group to open, and the spec creates none');
      return;
    }

    await adminPage.goto(`/iam/groups/${encodeURIComponent(group.id)}`);
    const add = adminPage.getByRole('button', { name: 'Add member', exact: true });
    // Held off for the embedded SDK gap, whatever the server enables.
    await expect(add).toHaveAttribute('data-capability-op', MEMBER_ADD_OP);
    await expect(add).toHaveAttribute('data-capability-enabled', 'false');
    await expect(add).toHaveAttribute('data-integration-gap', 'true');
    await expect(add).toBeDisabled();

    const removes = adminPage.getByRole('button', { name: 'Remove', exact: true });
    for (const remove of await removes.all()) {
      await expect(remove).toHaveAttribute('data-capability-op', MEMBER_REMOVE_OP);
      await expect(remove).toHaveAttribute('data-capability-enabled', 'false');
      await expect(remove).toHaveAttribute('data-integration-gap', 'true');
      await expect(remove).toBeDisabled();
    }
  });

  test('permissions page Check permission is held unavailable for the embedded SDK gap', async ({
    adminPage,
    sdk,
  }) => {
    const caps = await capabilityList(sdk);
    await adminPage.goto('/iam/permissions');
    if (PERMISSION_LIST_OPS.every((op) => !entry(caps, op).enabled)) {
      await expect(adminPage.getByTestId('iam-permissions-not-enabled')).toBeVisible();
      return;
    }

    const card = adminPage.getByTestId('iam-permission-check');
    await expect(card).toBeVisible();
    const check = card.getByRole('button', { name: 'Check permission', exact: true });
    await expect(check).toHaveAttribute('data-capability-op', PERMISSION_CHECK_OP);
    await expect(check).toHaveAttribute('data-integration-gap', 'true');
    await expect(check).toBeDisabled();
    await expect(card.getByTestId('iam-permission-check-unavailable')).toBeVisible();
  });

  test('the system admin creates, lists and deletes a disposable tenant', async ({
    systemPage,
    systemRequest,
  }) => {
    const capsRes = await systemRequest.get('/api/v1/capabilities');
    expect(capsRes.ok(), `capabilities: HTTP ${capsRes.status()}`).toBeTruthy();
    const caps = (payloadOf(await capsRes.json()) as { capabilities?: CapabilityEntry[] }).capabilities ?? [];
    for (const op of [TENANT_LIST_OP, TENANT_CREATE_OP, TENANT_DELETE_OP]) {
      const e = entry(caps, op);
      expect(e.enabled, `the system session needs ${op}: ${e.reason ?? ''}`).toBe(true);
    }

    const id = `e2e-t-${Date.now().toString(36)}`;
    const listed = async (): Promise<boolean> => {
      const res = await systemRequest.get('/api/v1/iam/tenants');
      expect(res.status(), 'the system session lists tenants').toBe(200);
      const tenants = tenantsOf(await res.json());
      return Array.isArray(tenants) && tenants.some((t) => (t as { id?: string } | null)?.id === id);
    };

    await systemPage.goto('/iam/tenants');
    const create = systemPage.getByRole('button', { name: 'Create tenant', exact: true });
    await expect(create).toHaveAttribute('data-capability-op', TENANT_CREATE_OP);
    await expect(create).toHaveAttribute('data-capability-enabled', 'true');
    await systemPage.locator('#tenant-new-id').fill(id);
    await systemPage.locator('#tenant-new-name').fill(`E2E tenant ${id}`);
    await create.click();
    try {
      const table = systemPage.getByTestId('iam-tenants-table');
      await expect(table).toContainText(id);
      expect(await listed(), `the API lists ${id} after create`).toBe(true);

      const remove = systemPage.getByRole('button', { name: `Delete tenant ${id}`, exact: true });
      await expect(remove).toHaveAttribute('data-capability-op', TENANT_DELETE_OP);
      await expect(remove).toHaveAttribute('data-capability-enabled', 'true');
      await remove.click();
      const dialog = systemPage.getByRole('dialog');
      await expect(dialog).toContainText(`Delete tenant ${id}?`);
      await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
      await expect(dialog).toBeHidden();
      await expect(table).toContainText(id);
      expect(await listed(), `the API still lists ${id} after a cancelled delete`).toBe(true);

      await remove.click();
      await expect(dialog).toContainText(`Delete tenant ${id}?`);
      await dialog.getByRole('button', { name: 'Delete', exact: true }).click();
      await expect(dialog).toBeHidden();
      await expect(table).not.toContainText(id);
      expect(await listed(), `the API no longer lists ${id} after delete`).toBe(false);
    } finally {
      if (await listed()) {
        await systemRequest.delete(`/api/v1/iam/tenants/${encodeURIComponent(id)}`);
      }
    }
  });

  test('the tenant admin cannot list tenants', async ({ adminPage, sdk }) => {
    const res = await sdk.iam.listTenants();
    expect(res.success, 'the tenant routes are system-only').toBe(false);
    await adminPage.goto('/iam/tenants');
    await expect(
      adminPage.getByTestId('iam-tenants-not-enabled').or(adminPage.getByText('Error Loading Tenants')),
    ).toBeVisible();
  });
});
