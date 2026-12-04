import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { createdUserId } from './fixtures/iam-user-id';

/**
 * IAM group members, permission check and tenants gates against the real
 * platformd (#2053, epic #1665).
 *
 * Each page reads the capabilities from the daemon itself, and every control
 * carries its op's answer in data-capability-op / data-capability-enabled.
 * Add member, Remove and Check permission are enabled when the server offers
 * their ops. The members test creates its own disposable IAM user and group
 * (setup asserted, both deleted in finally) and adds that user to the group,
 * so Remove always has a member. When the server answers 501/503 (a backend without Group
 * AddMember/RemoveMember or an IAM decision point, as the embedded
 * deployment; docs/SPEC.md, #949) the controls show its reason, are disabled
 * and carry data-integration-gap="true".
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

const USER_CREATE_OP = 'POST /api/v1/iam/tenants/{tenant}/users';
const USER_DELETE_OP = 'DELETE /api/v1/iam/tenants/{tenant}/users/{id}';
const GROUP_CREATE_OP = 'POST /api/v1/iam/tenants/{tenant}/groups';
const GROUP_GET_OP = 'GET /api/v1/iam/tenants/{tenant}/groups/{id}';
const GROUP_DELETE_OP = 'DELETE /api/v1/iam/tenants/{tenant}/groups/{id}';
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
// The forms the decision point accepts (CheckRequest: "type:operation" and
// "type://path"), as the daemon's own parity tests ask.
const CHECK_ACTION = 'device:read';
const CHECK_RESOURCE = 'device://e2e-check';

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
  test('group detail adds and removes a member of a disposable group', async ({ adminPage, sdk, tenant }) => {
    const caps = await capabilityList(sdk);
    for (const op of [
      USER_CREATE_OP,
      USER_DELETE_OP,
      GROUP_CREATE_OP,
      GROUP_GET_OP,
      GROUP_DELETE_OP,
      MEMBER_ADD_OP,
      MEMBER_REMOVE_OP,
    ]) {
      const e = entry(caps, op);
      expect(e.enabled, `the spec needs ${op}: ${e.reason ?? ''}`).toBe(true);
    }
    // The member is a disposable IAM user: the session's sub is neither the
    // platform user ID nor the mirrored IAM user's ID.
    const groupId = `e2e-g-${Date.now().toString(36)}`;
    let groupCreated = false;
    let member: string | undefined;
    try {
      const createdUser = await sdk.iam.createUser({
        tenantId: tenant.id,
        email: `e2e-m-${Date.now().toString(36)}@example.com`,
        name: 'E2E member',
      });
      expect(createdUser.success, `createUser: ${JSON.stringify(createdUser.error)}`).toBe(true);
      member = createdUserId(createdUser.data);
      expect(member, 'createUser answers the user ID').toBeDefined();
      const memberId = member as string;

      const created = await sdk.iam.createGroup({ tenantId: tenant.id, id: groupId, name: `E2E group ${groupId}` });
      expect(created.success, `createGroup ${groupId}: ${JSON.stringify(created.error)}`).toBe(true);
      groupCreated = true;
      const got = await sdk.iam.getGroup(tenant.id, groupId);
      expect(got.success, `getGroup ${groupId} after create: ${JSON.stringify(got.error)}`).toBe(true);

      await adminPage.goto(`/iam/groups/${encodeURIComponent(groupId)}`);
      const add = adminPage.getByRole('button', { name: 'Add member', exact: true });
      await expect(add).toHaveAttribute('data-capability-op', MEMBER_ADD_OP);
      await expect(add).toHaveAttribute('data-capability-enabled', 'true');
      await expect(add).toBeEnabled();
      await adminPage.getByLabel('User ID').fill(memberId);
      const membersPath = `/groups/${encodeURIComponent(groupId)}/members`;
      const posted = adminPage.waitForResponse(
        (r) => r.request().method() === 'POST' && new URL(r.url()).pathname.includes(membersPath),
      );
      await add.click();
      const addResponse = await posted;

      // The server either adds the member, or answers 501/503 for a backend
      // without Group AddMember: then Add member shows its reason.
      const listed = adminPage.getByText(memberId, { exact: true });
      const unavailable = adminPage.getByTestId('iam-group-add-unavailable');
      if (addResponse.status() === 501 || addResponse.status() === 503) {
        await expect(unavailable).toBeVisible();
        await expect(add).toHaveAttribute('data-integration-gap', 'true');
        await expect(add).toBeDisabled();
        await expect(unavailable).not.toBeEmpty();
        return;
      }
      expect(addResponse.ok(), `add member: HTTP ${addResponse.status()}`).toBe(true);

      // The add succeeded. GET group then lists the member, or, on a backend
      // without Group ListMembers (the embedded SDK: groupMembers answers
      // members_unavailable), shows the listing reason and names the added
      // member, which then has no Remove to drive.
      const listingUnavailable = adminPage.getByTestId('iam-group-members-listing-unavailable');
      const added = adminPage.getByTestId('iam-group-member-added');
      await expect(listed.or(added)).toBeVisible();
      if (await added.isVisible()) {
        await expect(added).toContainText(memberId);
        await expect(listingUnavailable).toBeVisible();
        await expect(listingUnavailable).not.toBeEmpty();
        return;
      }

      const remove = adminPage.getByRole('button', { name: 'Remove', exact: true });
      await expect(remove).toHaveCount(1);
      await expect(remove).toHaveAttribute('data-capability-op', MEMBER_REMOVE_OP);
      await expect(remove).toHaveAttribute('data-capability-enabled', 'true');
      await remove.click();
      const empty = adminPage.getByText('No members', { exact: true });
      const removeUnavailable = adminPage.getByTestId('iam-group-remove-unavailable');
      await expect(empty.or(removeUnavailable)).toBeVisible();
      if (await removeUnavailable.isVisible()) {
        await expect(remove).toHaveAttribute('data-integration-gap', 'true');
        await expect(remove).toBeDisabled();
        return;
      }
      await expect(listed).toBeHidden();
    } finally {
      // Both deletes run before either is asserted, so a failed group delete
      // does not leave the user behind. A created user whose ID cannot be
      // read is reported by the setup assertion above.
      const deleted = groupCreated ? await sdk.iam.deleteGroup(tenant.id, groupId) : undefined;
      const userDeleted = member !== undefined ? await sdk.iam.deleteUser(tenant.id, member) : undefined;
      if (deleted) {
        expect(deleted.success, `deleteGroup ${groupId}: ${JSON.stringify(deleted.error)}`).toBe(true);
      }
      if (userDeleted) {
        expect(userDeleted.success, `deleteUser ${member}: ${JSON.stringify(userDeleted.error)}`).toBe(true);
      }
    }
  });

  test('permissions page Check permission sends the check or shows the server reason', async ({
    adminPage,
    sdk,
    tenant,
  }) => {
    const caps = await capabilityList(sdk);
    await adminPage.goto('/iam/permissions');
    if (PERMISSION_LIST_OPS.every((op) => !entry(caps, op).enabled)) {
      // The lists are off, but the check follows its own capability.
      await expect(adminPage.getByTestId('iam-permissions-not-enabled')).toBeVisible();
    }

    const card = adminPage.getByTestId('iam-permission-check');
    await expect(card).toBeVisible();
    const check = card.getByRole('button', { name: 'Check permission', exact: true });
    await expect(check).toHaveAttribute('data-capability-op', PERMISSION_CHECK_OP);
    if (!entry(caps, PERMISSION_CHECK_OP).enabled) {
      await expect(check).toBeDisabled();
      return;
    }
    // The page resolves the subject before it asks, so the subject is a real,
    // disposable IAM user of this tenant (deleted in finally).
    for (const op of [USER_CREATE_OP, USER_DELETE_OP]) {
      expect(entry(caps, op).enabled, `${op} must be offered to create the check subject`).toBe(true);
    }
    let subject: string | undefined;
    try {
      const createdUser = await sdk.iam.createUser({
        tenantId: tenant.id,
        email: `e2e-p-${Date.now().toString(36)}@example.com`,
        name: 'E2E permission subject',
      });
      expect(createdUser.success, `createUser: ${JSON.stringify(createdUser.error)}`).toBe(true);
      subject = createdUserId(createdUser.data);
      expect(subject, 'createUser answers the user ID').toBeDefined();

      await card.getByLabel('Subject').fill(subject as string);
      // The decision point takes Action as "type:operation" and Resource as
      // "type://path" (go-quicbaas CheckRequest); a bare "read" answers 400.
      await card.getByLabel('Resource').fill(CHECK_RESOURCE);
      await card.getByLabel('Action').fill(CHECK_ACTION);
      await expect(check).toBeEnabled();
      const posted = adminPage.waitForResponse(
        (r) => r.request().method() === 'POST' && /\/api\/v1\/iam\/tenants\/[^/]+\/permissions\/check$/.test(new URL(r.url()).pathname),
      );
      await check.click();
      const response = await posted;
      const sent = response.request().postDataJSON() as Record<string, unknown>;
      expect(sent).toMatchObject({ subject_id: subject, resource: CHECK_RESOURCE, action: CHECK_ACTION });

      const result = card.getByTestId('iam-permission-check-result');
      const unavailable = card.getByTestId('iam-permission-check-unavailable');
      if (response.status() === 501 || response.status() === 503) {
        // The server has no decision point: the page shows its reason.
        await expect(unavailable).toBeVisible();
        await expect(check).toHaveAttribute('data-integration-gap', 'true');
        await expect(check).toBeDisabled();
        return;
      }
      expect(response.ok(), `permission check answered ${response.status()}`).toBe(true);
      // The verdict, bare or under the data/payload envelope.
      const body = (await response.json()) as Record<string, { allowed?: unknown } | unknown>;
      const allowed = [body, body.data, body.payload]
        .map((v) => (v && typeof v === 'object' ? (v as { allowed?: unknown }).allowed : undefined))
        .find((v) => typeof v === 'boolean');
      expect(typeof allowed, 'the check answers a boolean verdict').toBe('boolean');
      await expect(result).toBeVisible();
      await expect(result).toContainText(allowed ? 'Allowed' : 'Denied');
    } finally {
      if (subject !== undefined) {
        const deleted = await sdk.iam.deleteUser(tenant.id, subject);
        expect(deleted.success, `deleteUser ${subject}: ${JSON.stringify(deleted.error)}`).toBe(true);
      }
    }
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
    // Pages through the whole listing: a CI server with many tenants would
    // put the new one past the first page (Codex round 16).
    const listed = async (): Promise<boolean> => {
      const limit = 100;
      for (let offset = 0; offset < 100 * limit; offset += limit) {
        const res = await systemRequest.get(`/api/v1/iam/tenants?limit=${limit}&offset=${offset}`);
        expect(res.status(), 'the system session lists tenants').toBe(200);
        const tenants = tenantsOf(await res.json());
        expect(Array.isArray(tenants), 'the tenant list answers an array').toBe(true);
        const page = tenants as unknown[];
        if (page.some((t) => (t as { id?: string } | null)?.id === id)) return true;
        if (page.length < limit) return false;
      }
      throw new Error('the tenant listing did not end within 100 pages');
    };

    await systemPage.goto('/iam/tenants');
    const create = systemPage.getByRole('button', { name: 'Create tenant', exact: true });
    await expect(create).toHaveAttribute('data-capability-op', TENANT_CREATE_OP);
    await expect(create).toHaveAttribute('data-capability-enabled', 'true');
    await systemPage.locator('#tenant-new-id').fill(id);
    await systemPage.locator('#tenant-new-name').fill(`E2E tenant ${id}`);
    await create.click();
    const table = systemPage.getByTestId('iam-tenants-table');
    // The server orders tenants by ID and the page shows 50 at a time: the
    // new tenant can be past the first page, so the spec pages through the
    // UI with Next until its row is on screen (Codex round 19).
    const showTenantRow = async (): Promise<void> => {
      await systemPage.goto('/iam/tenants');
      await expect(table).toBeVisible();
      const row = table.getByText(id, { exact: true });
      const pager = systemPage.getByTestId('iam-tenants-pager');
      const next = systemPage.getByRole('button', { name: 'Next', exact: true });
      for (let page = 0; page < 1000; page++) {
        if (await row.isVisible()) return;
        if ((await next.count()) === 0 || !(await next.isEnabled())) break;
        const before = (await pager.textContent()) ?? '';
        await next.click();
        // The range follows the rows on screen: it changes when the next
        // page has arrived.
        await expect(pager).not.toHaveText(before);
      }
      await expect(row).toBeVisible();
    };
    try {
      // The create may still be in flight: wait for the API to list it.
      await expect.poll(listed, { message: `the API lists ${id} after create` }).toBe(true);
      await showTenantRow();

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
      // Clean up by ID, not by the listing: a delete of an already deleted
      // tenant answers 404, anything else must succeed.
      const res = await systemRequest.delete(`/api/v1/iam/tenants/${encodeURIComponent(id)}`);
      expect([200, 204, 404], `cleanup delete ${id}: HTTP ${res.status()}`).toContain(res.status());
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
