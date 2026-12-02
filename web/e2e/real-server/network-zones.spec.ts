import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';

/**
 * Network Zones page against the real platformd (#2065, epic #1665 slice 28).
 *
 * The page performs the four SDNService NetworkZone operations (list,
 * create, update, delete). The harness daemon runs a zone-only SDN service
 * with sdn.enabled false, so this spec does not assume the zone ops are on
 * or off: it reads /api/v1/capabilities through the SDK and checks that the
 * page agrees with the daemon's answer for each op. It creates, edits and
 * deletes nothing; the write paths are proved by zones/page.test.tsx.
 */

interface CapabilityEntry {
  op: string;
  enabled: boolean;
  reason?: string;
}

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

const LIST_OP = 'GET /api/v1/sdn/zones';
const CREATE_OP = 'POST /api/v1/sdn/zones';
const UPDATE_OP = 'PUT /api/v1/sdn/zones/{name}';
const DELETE_OP = 'DELETE /api/v1/sdn/zones/{name}';

// The nine built-in underlay zones (zones/page.tsx BUILTIN_ZONES).
const BUILTIN_ZONES = [
  'transit',
  'fabric',
  'management',
  'hypervisor',
  'quarantine',
  'provisioning',
  'control-plane',
  'storage',
  'backup',
];

test.describe('Network Zones page against the real platformd', () => {
  test("the zone controls follow the server's answer", async ({ adminPage, sdk }) => {
    const caps = await capabilityList(sdk);
    const list = entry(caps, LIST_OP);
    const create = entry(caps, CREATE_OP);
    const update = entry(caps, UPDATE_OP);
    entry(caps, DELETE_OP);

    await adminPage.goto('/networking/zones');
    const createButton = adminPage.getByTestId('zone-create');

    if (!list.enabled) {
      // List off: the page shows the server's reason and no table, and
      // withholds Create Zone with the same reason.
      const card = adminPage.getByTestId('zones-not-enabled');
      await expect(card).toBeVisible();
      await expect(card).toContainText(list.reason ?? '');
      await expect(adminPage.getByTestId('zones-table')).toHaveCount(0);
      await expect(createButton).toHaveAttribute('data-capability-enabled', 'false');
      await expect(createButton).toBeDisabled();
      return;
    }

    // List on: the page reads the zones from the daemon. A daemon that
    // refuses the read gets the page's error view, which offers no controls.
    const zones = await adminPage.request.get('/api/v1/sdn/zones');
    if (!zones.ok()) {
      await expect(adminPage.getByText('Error Loading Zones', { exact: true })).toBeVisible();
      await expect(createButton).toHaveCount(0);
      return;
    }

    await expect(adminPage.getByTestId('zones-table')).toBeVisible();
    await expect(createButton).toHaveAttribute('data-capability-enabled', String(create.enabled));
    if (create.enabled) {
      await expect(createButton).toBeEnabled();
      await expect(createButton).not.toHaveAttribute('title');
    } else {
      await expect(createButton).toBeDisabled();
      await expect(createButton).toHaveAttribute('title', create.reason ?? '');
    }

    // A built-in zone row, when the daemon lists one: Override (Edit)
    // follows the PUT answer, and the row offers no Delete.
    const body = (await zones.json()) as {
      zones?: { name: string }[];
      payload?: { zones?: { name: string }[] };
    };
    const names = (body.payload?.zones ?? body.zones ?? []).map((z) => z.name);
    const builtin = names.find((n) => BUILTIN_ZONES.includes(n));
    if (!builtin) return;

    const row = adminPage.getByRole('row').filter({ hasText: builtin }).first();
    await row.getByRole('button', { name: 'Open menu' }).click();
    const override = adminPage.getByRole('menuitem', { name: 'Override (Edit)' });
    await expect(override).toBeVisible();
    if (update.enabled) {
      await expect(override).toBeEnabled();
    } else {
      await expect(override).toBeDisabled();
    }
    await expect(adminPage.getByRole('menuitem', { name: 'Delete' })).toHaveCount(0);
    await adminPage.keyboard.press('Escape');
  });
});
