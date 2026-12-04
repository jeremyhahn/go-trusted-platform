import type { Page } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';

/**
 * VPN page against the real-server harness (#2070, epic #1665, ruling 972).
 *
 * Covers the 8 VPNService operations the page drives through the SDK:
 * GetStatus, ListPeers, ListPosturePolicies (the page load), EnrolPeer and
 * RevokePeer, SetPosturePolicy, GetPosturePolicy and DeletePosturePolicy.
 * It runs on the real-server harness (`make web-e2e`): no route is mocked,
 * the page is adminPage, signed in as the harness admin through the real
 * WebAuthn ceremony, and peers and policies go into the admin's own tenant
 * (the tenant fixture). A server without a VPN control plane skips the
 * spec; a refused status read (401, 403 or any other error) fails it.
 */

async function openVPNPage(page: Page) {
  const status = page.waitForResponse(
    (r) => r.url().includes('/api/v1/vpn/status') && r.request().method() === 'GET'
  );
  await page.goto('/networking/vpn');
  const peers = page.locator('[data-testid="vpn-peers-card"]');
  const unavailable = page.locator('[data-testid="vpn-unavailable"]');
  await expect(peers.or(unavailable)).toBeVisible();
  if (await unavailable.isVisible()) {
    status.catch(() => undefined);
    test.skip(true, 'this server runs no VPN control plane');
  }
  return status;
}

test.describe('VPN', () => {
  test('the page lists gateways, sessions, peers and policies', async ({ adminPage: page, tenant }) => {
    const status = await openVPNPage(page);

    const response = await status;
    expect(response.status()).toBe(200);
    await expect(page.getByTestId('vpn-status-error')).toHaveCount(0);
    const gateways = page.getByTestId('vpn-gateways-card');
    const sessions = page.getByTestId('vpn-sessions-card');
    await expect(sessions).toBeVisible();

    // The GetStatus payload the server sent reaches the gateways and sessions cards.
    const body = (await response.json()) as {
      payload?: {
        gateways?: { gatewayId: string; reporting: boolean; leases?: { address: string }[] }[];
      };
    };
    const reported = body.payload?.gateways ?? [];
    if (reported.length === 0) {
      await expect(gateways.getByText('No gateway has reported yet.')).toBeVisible();
      await expect(sessions.getByText('No live sessions.')).toBeVisible();
    } else {
      const table = gateways.getByTestId('vpn-gateways-table');
      await expect(table).toBeVisible();
      for (const gateway of reported) {
        await expect(table.getByText(gateway.gatewayId, { exact: true })).toBeVisible();
        if (gateway.reporting) {
          await expect(gateways.getByTestId(`vpn-gateway-detail-${gateway.gatewayId}`)).toBeVisible();
        }
        for (const lease of gateway.leases ?? []) {
          await expect(sessions.getByText(lease.address, { exact: true })).toBeVisible();
        }
      }
    }
    await expect(page.getByTestId('vpn-peers-card')).toBeVisible();
    await expect(page.getByTestId('vpn-policies-card')).toBeVisible();
  });

  test('enrol a peer, then revoke it', async ({ adminPage: page, tenant }) => {
    const device = `e2e-vpn-${Date.now()}`;
    await openVPNPage(page);
    const peers = page.getByTestId('vpn-peers-card');

    await page.getByRole('button', { name: 'Enrol Peer' }).click();
    await page.getByLabel('Tenant *').fill(tenant.id);
    await page.getByLabel('Device ID *').fill(device);
    await page.getByLabel('Zones').fill('management');
    await page.getByRole('button', { name: 'Enrol', exact: true }).click();
    await expect(peers.getByText(device)).toBeVisible();

    await page.getByRole('button', { name: `Revoke ${device}` }).click();
    await page.getByRole('button', { name: 'Confirm Revoke' }).click();
    await expect(peers.getByText(device)).toHaveCount(0);
  });

  test('create a posture policy, open it, save it, delete it', async ({ adminPage: page, tenant }) => {
    const name = `e2e-vpn-${Date.now()}`;
    await openVPNPage(page);
    const policies = page.getByTestId('vpn-policies-card');

    await page.getByRole('button', { name: 'New Policy' }).click();
    await page.getByLabel('Tenant *').fill(tenant.id);
    await page.getByLabel('Name *').fill(name);
    await page.getByLabel('Module *').fill('package vpn.posture\n');
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(policies.getByText(name)).toBeVisible();

    await page.getByRole('button', { name: `Edit ${name}` }).click();
    await expect(page.getByLabel('Module *')).toHaveValue(/package vpn\.posture/);
    await page.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(page.getByLabel('Module *')).toHaveCount(0);

    await page.getByRole('button', { name: `Delete ${name}` }).click();
    await page.getByRole('button', { name: 'Confirm Delete' }).click();
    await expect(policies.getByText(name)).toHaveCount(0);
  });

  test('the write controls are open on a server that runs the VPN control plane', async ({ adminPage: page }) => {
    await openVPNPage(page);

    await expect(page.getByRole('button', { name: 'Enrol Peer' })).toHaveAttribute('data-capability-enabled', 'true');
    await expect(page.getByRole('button', { name: 'New Policy' })).toHaveAttribute('data-capability-enabled', 'true');
  });

  test('filter the peers by tenant and the status by gateway', async ({ adminPage: page, tenant }) => {
    const device = `e2e-vpn-filter-${Date.now()}`;
    await openVPNPage(page);
    const peers = page.getByTestId('vpn-peers-card');
    const filters = page.getByTestId('vpn-filters');

    await page.getByRole('button', { name: 'Enrol Peer' }).click();
    await page.getByLabel('Tenant *').fill(tenant.id);
    await page.getByLabel('Device ID *').fill(device);
    await page.getByLabel('Zones').fill('management');
    await page.getByRole('button', { name: 'Enrol', exact: true }).click();
    await expect(peers.getByText(device)).toBeVisible();

    // #vpn-filter-tenant, not getByLabel('Tenant'): the enrol dialog's
    // 'Tenant *' would match it too.
    await page.locator('#vpn-filter-tenant').fill(tenant.id);
    const filteredPeers = page.waitForResponse(
      (r) => r.url().includes('/api/v1/vpn/peers?tenant_id=') && r.request().method() === 'GET'
    );
    await filters.getByRole('button', { name: 'Apply filters' }).click();
    expect((await filteredPeers).status()).toBe(200);
    await expect(peers.getByText(device)).toBeVisible();

    // An unknown gateway filter: the server answers 404 (the gateway is not
    // found) and the gateways card shows the status-error line.
    await page.locator('#vpn-filter-gateway').fill('e2e-no-such-gateway');
    const filteredStatus = page.waitForResponse(
      (r) => r.url().includes('/api/v1/vpn/status?gateway_id=e2e-no-such-gateway') && r.request().method() === 'GET'
    );
    await page.locator('#vpn-filter-gateway').press('Enter');
    expect((await filteredStatus).status()).toBe(404);
    await expect(page.getByTestId('vpn-gateways-card').getByTestId('vpn-status-error')).toBeVisible();

    await filters.getByRole('button', { name: 'Clear filters' }).click();
    await expect(page.locator('#vpn-filter-tenant')).toHaveValue('');
    await expect(peers.getByText(device)).toBeVisible();

    await page.getByRole('button', { name: `Revoke ${device}` }).click();
    await page.getByRole('button', { name: 'Confirm Revoke' }).click();
    await expect(peers.getByText(device)).toHaveCount(0);
  });
});

/** Records every request the page sends under /api/v1/vpn/ as "METHOD path?query". */
function vpnRequests(page: Page): string[] {
  const sent: string[] = [];
  page.on('request', (r) => {
    const url = new URL(r.url());
    if (url.pathname.startsWith('/api/v1/vpn/')) sent.push(`${r.method()} ${url.pathname}${url.search}`);
  });
  return sent;
}

async function peerIds(sdk: PlatformClient, tenantId: string): Promise<string[]> {
  const resp = await sdk.vpn.listPeers(tenantId);
  expect(resp.success, `listPeers failed: ${JSON.stringify(resp.error)}`).toBeTruthy();
  return (resp.data?.peers ?? []).map((p) => p.deviceId);
}

async function policyNames(sdk: PlatformClient, tenantId: string): Promise<string[]> {
  const resp = await sdk.vpn.listPosturePolicies(tenantId);
  expect(resp.success, `listPosturePolicies failed: ${JSON.stringify(resp.error)}`).toBeTruthy();
  return (resp.data?.policies ?? []).map((p) => p.name);
}

test.describe('VPN state seeded through the SDK', () => {
  test('lists the peers and policies the server stores', async ({ adminPage: page, sdk, tenant }) => {
    const stamp = Date.now();
    const zoned = `e2e-vpn-zoned-${stamp}`;
    const open = `e2e-vpn-open-${stamp}`;
    const policy = `e2e-vpn-list-${stamp}`;
    await openVPNPage(page);

    expect((await sdk.vpn.enrolPeer({ tenantId: tenant.id, deviceId: zoned, zones: ['management', 'storage'] })).success).toBeTruthy();
    expect((await sdk.vpn.enrolPeer({ tenantId: tenant.id, deviceId: open, zones: [] })).success).toBeTruthy();
    expect((await sdk.vpn.setPosturePolicy({ tenantId: tenant.id, name: policy, module: 'package vpn.posture\n' })).success).toBeTruthy();
    try {
      await page.reload();
      const peers = page.getByTestId('vpn-peers-card');
      await expect(page.getByRole('heading', { name: 'Enrolled Peers' })).toBeVisible();
      await expect(page.getByRole('button', { name: `Revoke ${zoned}` })).toBeVisible();
      await expect(page.getByRole('button', { name: `Revoke ${open}` })).toBeVisible();
      await expect(peers.getByRole('row').filter({ hasText: zoned }).getByRole('cell', { name: 'management, storage' })).toBeVisible();
      await expect(peers.getByRole('row').filter({ hasText: open }).getByRole('cell', { name: 'all allowed' })).toBeVisible();

      const policies = page.getByTestId('vpn-policies-card');
      await expect(page.getByRole('heading', { name: 'Posture Policies' })).toBeVisible();
      // exact: the row's actions cell is also named after the policy, through
      // its "Edit <name>" and "Delete <name>" button labels.
      await expect(policies.getByRole('cell', { name: policy, exact: true })).toBeVisible();
    } finally {
      await sdk.vpn.revokePeer(tenant.id, zoned);
      await sdk.vpn.revokePeer(tenant.id, open);
      await sdk.vpn.deletePosturePolicy(tenant.id, policy);
    }
  });

  test('the enrol dialog stores the zones it was given', async ({ adminPage: page, sdk, tenant }) => {
    const device = `e2e-vpn-dialog-${Date.now()}`;
    await openVPNPage(page);

    await page.getByRole('button', { name: 'Enrol Peer' }).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByRole('heading', { name: 'Enrol VPN Peer' })).toBeVisible();
    const submit = dialog.getByRole('button', { name: 'Enrol', exact: true });
    await expect(submit).toBeDisabled();

    await dialog.locator('#vpn-peer-tenant').fill(tenant.id);
    await dialog.locator('#vpn-peer-device').fill(device);
    await dialog.locator('#vpn-peer-zones').fill('management, storage');
    const enrolled = page.waitForResponse(
      (r) => new URL(r.url()).pathname === '/api/v1/vpn/peers' && r.request().method() === 'POST'
    );
    await submit.click();
    const resp = await enrolled;
    try {
      expect(resp.status()).toBe(201);
      expect(resp.request().postDataJSON()).toEqual({ tenantId: tenant.id, deviceId: device, zones: ['management', 'storage'] });
      await expect(dialog).toBeHidden();
      await expect(page.getByRole('button', { name: `Revoke ${device}` })).toBeVisible();

      const stored = await sdk.vpn.listPeers(tenant.id);
      expect(stored.data?.peers.find((p) => p.deviceId === device)?.zones).toEqual(['management', 'storage']);
    } finally {
      await sdk.vpn.revokePeer(tenant.id, device);
    }
  });

  test('revoke sends nothing on cancel and revokes on confirm', async ({ adminPage: page, sdk, tenant }) => {
    const device = `e2e-vpn-revoke-${Date.now()}`;
    await openVPNPage(page);
    expect((await sdk.vpn.enrolPeer({ tenantId: tenant.id, deviceId: device })).success).toBeTruthy();
    await page.reload();
    const sent = vpnRequests(page);
    const revokeRoute = `DELETE /api/v1/vpn/peers/${encodeURIComponent(device)}?tenant_id=${encodeURIComponent(tenant.id)}`;

    await page.getByRole('button', { name: `Revoke ${device}` }).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByText(`Revoke ${device} of tenant ${tenant.id}?`)).toBeVisible();
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(dialog).toBeHidden();
    await page.waitForLoadState('networkidle');
    expect(sent.filter((s) => s.startsWith('DELETE '))).toHaveLength(0);
    expect(await peerIds(sdk, tenant.id)).toContain(device);

    await page.getByRole('button', { name: `Revoke ${device}` }).click();
    await page.getByRole('dialog').getByRole('button', { name: 'Confirm Revoke' }).click();
    await expect(page.getByRole('button', { name: `Revoke ${device}` })).toBeHidden();
    expect(sent).toContain(revokeRoute);
    expect(await peerIds(sdk, tenant.id)).not.toContain(device);
  });

  test('opens a stored policy with the stored module, writes it back, deletes it', async ({ adminPage: page, sdk, tenant }) => {
    const name = `e2e-vpn-stored-${Date.now()}`;
    const stored = 'package vpn.posture\n\ndeny contains "disk" if not input.disk_encrypted\n';
    const edited = 'package vpn.posture\n\ndefault allow := true\n';
    await openVPNPage(page);
    expect((await sdk.vpn.setPosturePolicy({ tenantId: tenant.id, name, module: stored })).success).toBeTruthy();
    try {
      await page.reload();
      const sent = vpnRequests(page);
      const policyPath = `/api/v1/vpn/posture-policies/${encodeURIComponent(name)}`;
      const tenantQuery = `?tenant_id=${encodeURIComponent(tenant.id)}`;

      await page.getByRole('button', { name: `Edit ${name}` }).click();
      const dialog = page.getByRole('dialog');
      await expect(dialog.getByRole('heading', { name: `Posture Policy ${name}` })).toBeVisible();
      await expect(dialog.locator('#vpn-policy-module')).toHaveValue(stored);
      await expect(dialog.locator('#vpn-policy-tenant')).toBeDisabled();
      await expect(dialog.locator('#vpn-policy-name')).toBeDisabled();
      expect(sent).toContain(`GET ${policyPath}${tenantQuery}`);

      await dialog.locator('#vpn-policy-module').fill(edited);
      const written = page.waitForResponse(
        (r) => new URL(r.url()).pathname === policyPath && r.request().method() === 'PUT'
      );
      await dialog.getByRole('button', { name: 'Save' }).click();
      const resp = await written;
      expect(resp.status()).toBe(200);
      expect(resp.request().postDataJSON()).toMatchObject({ tenantId: tenant.id, module: edited });
      await expect(dialog).toBeHidden();
      const after = await sdk.vpn.getPosturePolicy(tenant.id, name);
      expect(after.data?.policy.module).toBe(edited);

      await page.getByRole('button', { name: `Delete ${name}` }).click();
      const confirm = page.getByRole('dialog');
      await expect(confirm.getByText(`Delete posture policy ${name} of tenant ${tenant.id}?`)).toBeVisible();
      expect(sent.filter((s) => s.startsWith('DELETE '))).toHaveLength(0);
      await confirm.getByRole('button', { name: 'Confirm Delete' }).click();
      await expect(confirm).toBeHidden();
      expect(sent).toContain(`DELETE ${policyPath}${tenantQuery}`);
      expect(await policyNames(sdk, tenant.id)).not.toContain(name);
    } finally {
      await sdk.vpn.deletePosturePolicy(tenant.id, name);
    }
  });
});
