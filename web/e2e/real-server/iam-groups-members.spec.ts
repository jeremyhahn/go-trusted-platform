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
 * The spec only reads: it never submits a form, clicks a write control or
 * makes a write call, so it creates and deletes nothing.
 */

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

  test('tenants page shows rows or the refusal and gates create and delete', async ({
    adminPage,
    sdk,
  }) => {
    const caps = await capabilityList(sdk);
    const list = entry(caps, TENANT_LIST_OP);

    await adminPage.goto('/iam/tenants');
    if (!list.enabled) {
      const card = adminPage.getByTestId('iam-tenants-not-enabled');
      await expect(card).toBeVisible();
      if (list.reason) {
        await expect(card).toContainText(list.reason);
      }
      return;
    }

    const create = adminPage.getByRole('button', { name: 'Create tenant', exact: true });
    await expect(create).toHaveAttribute('data-capability-op', TENANT_CREATE_OP);
    await expect(create).toHaveAttribute(
      'data-capability-enabled',
      String(entry(caps, TENANT_CREATE_OP).enabled),
    );

    const res = await sdk.iam.listTenants();
    if (!res.success) {
      await expect(adminPage.getByText('Error Loading Tenants')).toBeVisible();
      return;
    }

    const table = adminPage.getByTestId('iam-tenants-table');
    await expect(table).toBeVisible();
    const tenants = res.data?.tenants ?? [];
    if (tenants.length === 0) {
      await expect(table).toContainText('No tenants');
      return;
    }
    const first = tenants[0]!;
    await expect(table).toContainText(first.id);
    const remove = adminPage.getByRole('button', { name: `Delete tenant ${first.id}`, exact: true });
    await expect(remove).toHaveAttribute('data-capability-op', TENANT_DELETE_OP);
    await expect(remove).toHaveAttribute(
      'data-capability-enabled',
      String(entry(caps, TENANT_DELETE_OP).enabled),
    );
  });
});
