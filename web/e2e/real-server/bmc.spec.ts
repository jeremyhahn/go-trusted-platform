import type { Page } from '@playwright/test';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * The BMC page (row #2039) against the real server: every write control is
 * gated on the server's own GET /api/v1/capabilities answer, and the cards
 * show the server's refusal for a BMC profile the test daemon does not have:
 * power state, system info, sensors, web certificate, boot device, virtual
 * media (Mount ISO stays disabled), provision status and users, each read
 * through the SDK BMCService. No control is clicked: the spec reads, it never
 * powers, boots, mounts, provisions, creates or deletes a user, or replaces,
 * restores the web certificate.
 */

// A BMC profile ID the test daemon has no profile for.
const UNKNOWN_PROFILE_ID = '999999';

interface Capability {
  op: string;
  enabled?: boolean;
}

// The body is read inside the waitForResponse chain, the moment the response
// arrives: once the page moves on the browser may drop it, and a later
// r.json() fails with "No resource with given identifier found".
function capabilitiesResponse(page: Page): Promise<{ ok: boolean; status: number; body: unknown }> {
  return page
    .waitForResponse(
      (r) => r.request().method() === 'GET' && new URL(r.url()).pathname === '/api/v1/capabilities',
    )
    .then(async (r) => ({ ok: r.ok(), status: r.status(), body: await r.json() }));
}

async function openBMCPage(page: Page): Promise<Map<string, boolean>> {
  const answer = capabilitiesResponse(page);
  await page.goto('/devices/bmc');
  await expect(page.getByRole('heading', { name: 'BMC', exact: true })).toBeVisible();
  // The page asks for its capabilities only once a profile is entered, so the
  // fill comes first; the body is already read inside capabilitiesResponse.
  await page.getByLabel('BMC profile ID').fill(UNKNOWN_PROFILE_ID);
  const r = await answer;
  expect(r.ok, `GET /api/v1/capabilities answered ${r.status}`).toBe(true);
  const payload = unwrapPayload<{ capabilities?: Capability[] }>(r.body);
  return new Map((payload.capabilities ?? []).map((c) => [c.op, c.enabled === true]));
}

test.describe('BMC page', () => {
  test('each write control is gated as the server answers its op', async ({ adminPage }) => {
    const enabled = await openBMCPage(adminPage);

    const controls = adminPage.locator('[data-capability-op]');
    await expect(controls.first()).toBeVisible();
    const count = await controls.count();
    expect(count, 'the BMC cards carry gated write controls').toBeGreaterThan(0);

    const ops = new Set<string>();
    for (let i = 0; i < count; i++) {
      const control = controls.nth(i);
      const op = await control.getAttribute('data-capability-op');
      expect(op, `control ${i} names its op`).toBeTruthy();
      ops.add(op as string);
      // An op the server leaves out of its answer is disabled.
      const want = enabled.get(op as string) === true;
      await expect(control, `${op} gate`).toHaveAttribute('data-capability-enabled', String(want));
    }

    for (const op of [
      'POST /api/v1/bmc/{profileID:[0-9]+}/power',
      'POST /api/v1/bmc/{profileID:[0-9]+}/boot-device',
      'POST /api/v1/bmc/{profileID:[0-9]+}/virtual-media',
      // Unmount renders only with media mounted; the component test covers its gate.
      'POST /api/v1/bmc/{profileID:[0-9]+}/provision',
    ]) {
      expect(ops.has(op), `a control is gated on ${op}`).toBe(true);
    }
  });

  test('the power state shows the server refusal for an unknown profile', async ({ adminPage }) => {
    await openBMCPage(adminPage);
    await expect(adminPage.getByTestId('bmc-power-state')).toContainText('Power state unavailable:');
  });

  test('every read card shows the server refusal for an unknown profile', async ({ adminPage }) => {
    await openBMCPage(adminPage);

    await expect(adminPage.getByTestId('bmc-system-card')).toContainText('System info unavailable:');
    await expect(adminPage.getByTestId('bmc-sensors-card')).toContainText('Sensors unavailable:');
    await expect(adminPage.getByText('Web certificate unavailable:')).toBeVisible();
    await expect(adminPage.getByTestId('bmc-boot-current')).toContainText('unknown');
    await expect(adminPage.getByTestId('bmc-media-status')).toContainText('Virtual media status unavailable');
    await expect(adminPage.getByTestId('bmc-provision-status')).toContainText('No provision:');

    // With the media status unknown the mount stays disabled, even with a URL.
    await adminPage.getByLabel('ISO URL', { exact: true }).fill('https://images.example/os.iso');
    await expect(adminPage.getByRole('button', { name: 'Mount ISO' })).toBeDisabled();
  });

  test('the users card shows the server refusal for an unknown profile', async ({ adminPage }) => {
    const enabled = await openBMCPage(adminPage);

    // Every op the users card gates is one the server answers for.
    for (const op of [
      'GET /api/v1/bmc/{profileID:[0-9]+}/users',
      'POST /api/v1/bmc/{profileID:[0-9]+}/users',
      'DELETE /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}',
      'PUT /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}/password',
      'PUT /api/v1/bmc/{profileID:[0-9]+}/users/{slot:[0-9]+}/privilege',
    ]) {
      expect(enabled.has(op), `GET /api/v1/capabilities answers ${op}`).toBe(true);
    }

    // The list read is refused for a profile the daemon does not have: the
    // card shows the refusal, never a spinner. No user is created or deleted.
    const listOp = 'GET /api/v1/bmc/{profileID:[0-9]+}/users';
    if (enabled.get(listOp) === true) {
      await expect(adminPage.getByRole('alert').filter({ hasText: 'Users unavailable:' })).toBeVisible();
    } else {
      await expect(adminPage.getByTestId('bmc-users-status')).toContainText('Users list not fetched:');
    }
    await expect(adminPage.getByText('Reading users')).toHaveCount(0);
    await expect(adminPage.getByTestId('bmc-users')).toHaveCount(0);
  });

  test('the certificate writes are gated as the server answers their ops', async ({ adminPage }) => {
    const enabled = await openBMCPage(adminPage);

    // Gate only: Restore changes the BMC's certificate, so it is never
    // clicked here. The card offers no Enroll and no Replace control.
    for (const [name, op] of [
      ['Restore factory certificate', 'POST /api/v1/bmc/{profileID:[0-9]+}/cert/restore'],
    ] as const) {
      expect(enabled.has(op), `GET /api/v1/capabilities answers ${op}`).toBe(true);
      const button = adminPage.getByRole('button', { name, exact: true });
      await expect(button, `${name} names its op`).toHaveAttribute('data-capability-op', op);
      await expect(button, `${op} gate`).toHaveAttribute('data-capability-enabled', String(enabled.get(op) === true));
      if (enabled.get(op) !== true) {
        await expect(button).toBeDisabled();
      }
    }
    await expect(adminPage.getByRole('button', { name: 'Replace certificate', exact: true })).toHaveCount(0);
    await expect(adminPage.getByRole('button', { name: 'Enroll BMC', exact: true })).toHaveCount(0);
  });
});
