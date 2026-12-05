import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * Overlay VTEPs page against the real platformd (#2059, epic #1665).
 *
 * The page reads every OverlayService view (status, VTEPs, VNIs, tunnels,
 * remote MACs) and gates Delete VNI / Forget MAC on GET /api/v1/capabilities.
 * The test daemon runs a loopback overlay controller (platformd.test.yaml
 * `sdn.overlay`), so the overlay routes answer 200 with one VTEP (this node)
 * and no VNI, tunnel or MAC. The refusal branches remain for a daemon
 * without a controller, where the routes answer 503. No spec here clicks a
 * confirm button: the daemon is shared by every spec, so nothing is deleted.
 */

type AdminPage = Parameters<Parameters<typeof test>[2]>[0]['adminPage'];
type ApiResponse = Awaited<ReturnType<AdminPage['waitForResponse']>>;

const PAGE = '/networking/overlays/vteps';

/** Waits for the page's own GET of exactly `path`. */
function ownGet(page: AdminPage, path: string): Promise<ApiResponse> {
  return page.waitForResponse(
    (r) => r.request().method() === 'GET' && new URL(r.url()).pathname === path,
  );
}

/** The refusal text of a server JSON error envelope; fails on anything else. */
async function refusalText(r: ApiResponse): Promise<string> {
  const status = r.status();
  expect(status, `${r.url()} must not refuse the admin`).not.toBe(401);
  expect(status, `${r.url()} must not refuse the admin`).not.toBe(403);
  expect(status, `${r.url()} must be a served route`).not.toBe(404);
  expect(status, `${r.url()} must be a served route`).not.toBe(405);
  expect(status, `${r.url()} without an overlay controller`).toBe(503);
  return errorText(r);
}

/** The message of a server JSON error envelope; fails when it has none. */
async function errorText(r: Pick<ApiResponse, 'status' | 'url' | 'json'>): Promise<string> {
  const status = r.status();
  const body = (await r.json()) as { error?: unknown; message?: unknown };
  const err = body.error;
  const text =
    typeof err === 'string' && err !== ''
      ? err
      : typeof err === 'object' && err !== null && typeof (err as { message?: unknown }).message === 'string'
        ? (err as { message: string }).message
        : typeof body.message === 'string'
          ? body.message
          : '';
  expect(text, `${r.url()} answered ${status} with ${JSON.stringify(body)}`).not.toBe('');
  return text;
}

test.describe('Overlay VTEPs (real server)', () => {
  test('the status section shows what GET /api/v1/overlay/status answered', async ({ adminPage }) => {
    const statusRes = ownGet(adminPage, '/api/v1/overlay/status');
    const [res] = await Promise.all([statusRes, adminPage.goto(PAGE)]);

    const section = adminPage.getByTestId('overlay-status');
    await expect(section).toBeVisible();
    if (res.ok()) {
      const payload = unwrapPayload<{ status?: { nodeId?: string }; nodeId?: string }>(await res.json());
      const nodeId = payload.status?.nodeId ?? payload.nodeId ?? '';
      await expect(section).toContainText(nodeId || '-');
      await expect(adminPage.getByTestId('overlay-status-error')).toHaveCount(0);
    } else {
      const text = await refusalText(res);
      const error = adminPage.getByTestId('overlay-status-error');
      await expect(error).toBeVisible();
      await expect(error).toContainText(text);
    }
  });

  test('each list shows its rows or the server refusal', async ({ adminPage }) => {
    const lists = [
      ['/api/v1/overlay/vteps', 'vteps-table', 'vteps-list-error'],
      ['/api/v1/overlay/vnis', 'vnis-table', 'vnis-list-error'],
      ['/api/v1/overlay/tunnels', 'tunnels-table', 'tunnels-list-error'],
      ['/api/v1/overlay/macs', 'macs-table', 'macs-list-error'],
    ] as const;
    const pending = lists.map(([path]) => ownGet(adminPage, path));
    const [responses] = await Promise.all([Promise.all(pending), adminPage.goto(PAGE)]);

    for (const [i, [path, table, errorCell]] of lists.entries()) {
      const res = responses[i];
      await expect(adminPage.getByTestId(table), path).toBeVisible();
      if (res.ok()) {
        unwrapPayload<unknown>(await res.json());
        await expect(adminPage.getByTestId(errorCell), path).toHaveCount(0);
      } else {
        const text = await refusalText(res);
        const cell = adminPage.getByTestId(errorCell);
        await expect(cell, path).toBeVisible();
        await expect(cell, path).toContainText(text);
      }
    }
  });

  test('the VTEP detail and tunnel stats routes answer from the overlay controller', async ({ adminPage }) => {
    const [res] = await Promise.all([ownGet(adminPage, '/api/v1/overlay/vteps'), adminPage.goto(PAGE)]);
    expect(res.status(), 'the harness configures an overlay controller').toBe(200);
    const { vteps = [] } = unwrapPayload<{ vteps?: Array<{ nodeId: string; ip: string }> }>(await res.json());
    expect(vteps.length, 'the controller registers this node as its VTEP').toBeGreaterThan(0);
    const local = vteps[0];

    // GetVTEP: the registered route answers the local node and refuses an
    // unknown one with its own NotFound (the 503 catch-all cannot).
    const found = await adminPage.request.get(`/api/v1/overlay/vteps/${encodeURIComponent(local.nodeId)}`);
    expect(found.status(), 'GET /api/v1/overlay/vteps/{nodeId}').toBe(200);
    const { vtep } = unwrapPayload<{ vtep?: { nodeId?: string } }>(await found.json());
    expect(vtep?.nodeId).toBe(local.nodeId);

    const missing = await adminPage.request.get('/api/v1/overlay/vteps/e2e-no-such-node');
    expect(missing.status(), 'an unknown node id').toBe(404);
    expect(await errorText(missing)).toContain('VTEP not found');

    // GetTunnelStats: the daemon adds no tunnel, so the registered route
    // answers its handler's NotFound for the local VTEP address.
    const stats = await adminPage.request.get(
      `/api/v1/overlay/tunnels/stats?remote_vtep=${encodeURIComponent(local.ip)}&vni=1`,
    );
    expect(stats.status(), 'GET /api/v1/overlay/tunnels/stats').toBe(404);
    expect(await errorText(stats)).toContain('tunnel not found');

    // The row's Details button opens the VTEP dialog from GET .../vteps/{nodeId}.
    const detail = ownGet(adminPage, `/api/v1/overlay/vteps/${local.nodeId}`);
    const [detailRes] = await Promise.all([
      detail,
      adminPage
        .getByTestId('vteps-table')
        .getByRole('button', { name: `Details ${local.nodeId}`, exact: true })
        .click(),
    ]);
    expect(detailRes.status()).toBe(200);
    const dialog = adminPage.getByRole('dialog');
    await expect(dialog.getByRole('heading', { name: `VTEP ${local.nodeId}` })).toBeVisible();
    await expect(dialog).toContainText(local.ip);
    await adminPage.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);

    // No tunnel row, so no Stats button: the daemon adds no tunnel (no API
    // seeds one). The Stats dialog is covered by vteps/page.test.tsx.
    await expect(adminPage.getByTestId('tunnels-table').getByRole('button', { name: /^Stats / })).toHaveCount(0);
  });

  test('delete and forget follow the server capability and send nothing', async ({ adminPage }) => {
    const sent: string[] = [];
    adminPage.on('request', (req) => {
      sent.push(`${req.method()} ${new URL(req.url()).pathname}`);
    });

    const capsRes = ownGet(adminPage, '/api/v1/capabilities');
    const [res] = await Promise.all([capsRes, adminPage.goto(PAGE)]);
    expect(res.ok(), `capabilities answered ${res.status()}`).toBeTruthy();
    const { capabilities = [] } = unwrapPayload<{
      capabilities?: Array<{ op: string; enabled: boolean; reason?: string }>;
    }>(await res.json());
    const answer = (op: string) => {
      const cap = capabilities.find((c) => c.op === op);
      return cap
        ? { enabled: cap.enabled === true, reason: cap.reason }
        : { enabled: false, reason: 'not offered by this server' };
    };

    await expect(adminPage.getByTestId('overlay-admin-note')).toHaveCount(0);

    const forgetOp = 'DELETE /api/v1/overlay/macs';
    const forget = answer(forgetOp);
    const button = adminPage
      .getByTestId('overlay-forget-mac')
      .getByRole('button', { name: 'Forget MAC', exact: true });
    await expect(button).toHaveAttribute('data-capability-op', forgetOp);
    await expect(button).toHaveAttribute('data-capability-enabled', String(forget.enabled));
    if (!forget.enabled) {
      await expect(button).toBeDisabled();
      if (forget.reason) {
        await expect(button).toHaveAttribute('title', forget.reason);
      }
    }

    // Row controls (Delete VNI, Forget on a MAC row) carry the same gate.
    const rowControls = adminPage.locator('[data-capability-op^="DELETE /api/v1/overlay/"]');
    for (const control of await rowControls.all()) {
      const op = (await control.getAttribute('data-capability-op')) ?? '';
      await expect(control, op).toHaveAttribute('data-capability-enabled', String(answer(op).enabled));
    }

    await adminPage.waitForLoadState('networkidle');
    expect(sent.filter((s) => s.startsWith('DELETE /api/v1/overlay/'))).toEqual([]);
  });

  // Ported from the mocked web/e2e/overlay.spec.ts ListVTEPs, ListTunnels,
  // ListRemoteMACs and "a denied list shows an error, not an empty inventory":
  // each row the server answered is on the page, and a refused list never
  // reads as an empty one.
  test('the rows the server answered are listed, and a refused list is not an empty inventory', async ({
    adminPage,
  }) => {
    const paths = ['/api/v1/overlay/vteps', '/api/v1/overlay/tunnels', '/api/v1/overlay/macs'] as const;
    const [responses] = await Promise.all([Promise.all(paths.map((p) => ownGet(adminPage, p))), adminPage.goto(PAGE)]);
    const [vtepsRes, tunnelsRes, macsRes] = responses;

    if (vtepsRes.ok()) {
      const { vteps = [] } = unwrapPayload<{ vteps?: Array<{ nodeId: string; ip?: string }> }>(await vtepsRes.json());
      const table = adminPage.getByTestId('vteps-table');
      for (const v of vteps) {
        await expect(table.getByRole('cell', { name: v.nodeId, exact: true }).first(), v.nodeId).toBeVisible();
      }
    } else {
      await refusalText(vtepsRes);
      await expect(adminPage.getByTestId('vteps-list-error')).toBeVisible();
      await expect(adminPage.getByText('No VTEPs found')).toHaveCount(0);
    }

    if (tunnelsRes.ok()) {
      const { tunnels = [] } = unwrapPayload<{ tunnels?: Array<{ remoteVtep: string; vni: number }> }>(
        await tunnelsRes.json(),
      );
      for (const t of tunnels) {
        const name = `Stats ${t.remoteVtep} ${t.vni}`;
        await expect(adminPage.getByRole('button', { name }), name).toBeVisible();
      }
    } else {
      await refusalText(tunnelsRes);
      await expect(adminPage.getByTestId('tunnels-list-error')).toBeVisible();
    }

    if (macsRes.ok()) {
      const { macs = [] } = unwrapPayload<{ macs?: Array<{ mac: string }> }>(await macsRes.json());
      const table = adminPage.getByTestId('macs-table');
      for (const m of macs) {
        await expect(table.getByRole('cell', { name: m.mac, exact: true }).first(), m.mac).toBeVisible();
      }
    } else {
      await refusalText(macsRes);
      await expect(adminPage.getByTestId('macs-list-error')).toBeVisible();
    }
  });

  // Ported from the mocked GetVTEP and GetTunnelStats: the Details and Stats
  // buttons of the first listed row open the server's answer. With no
  // controller the lists are refused and there is no row to open.
  test('Details and Stats open the first listed VTEP and tunnel', async ({ adminPage }) => {
    const [vtepsRes, tunnelsRes] = await Promise.all([
      ownGet(adminPage, '/api/v1/overlay/vteps'),
      ownGet(adminPage, '/api/v1/overlay/tunnels'),
      adminPage.goto(PAGE),
    ]);
    const vteps = vtepsRes.ok()
      ? (unwrapPayload<{ vteps?: Array<{ nodeId: string }> }>(await vtepsRes.json()).vteps ?? [])
      : [];
    const tunnels = tunnelsRes.ok()
      ? (unwrapPayload<{ tunnels?: Array<{ remoteVtep: string; vni: number }> }>(await tunnelsRes.json()).tunnels ??
        [])
      : [];

    if (vteps.length === 0) {
      await expect(adminPage.getByRole('button', { name: /^Details / })).toHaveCount(0);
    } else {
      const id = vteps[0].nodeId;
      const one = ownGet(adminPage, `/api/v1/overlay/vteps/${id}`);
      await adminPage.getByRole('button', { name: `Details ${id}` }).click();
      await one;
      const dialog = adminPage.getByRole('dialog');
      await expect(dialog.getByText(`VTEP ${id}`)).toBeVisible();
      await adminPage.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
    }

    if (tunnels.length === 0) {
      await expect(adminPage.getByRole('button', { name: /^Stats / })).toHaveCount(0);
    } else {
      const t = tunnels[0];
      const stats = adminPage.waitForResponse((r) => {
        const u = new URL(r.url());
        return (
          u.pathname === '/api/v1/overlay/tunnels/stats' &&
          u.searchParams.get('remote_vtep') === t.remoteVtep &&
          u.searchParams.get('vni') === String(t.vni)
        );
      });
      await adminPage.getByRole('button', { name: `Stats ${t.remoteVtep} ${t.vni}` }).click();
      await stats;
      await expect(adminPage.getByRole('dialog').getByText('Tunnel statistics')).toBeVisible();
    }
  });

  // Ported from the mocked "DeleteVNI: cancel leaves the VNI in place": when
  // the server lists a VNI and offers its delete, the confirm dialog asks
  // first and Cancel sends nothing. The confirm is never clicked.
  test('Delete VNI asks first and Cancel sends no DELETE', async ({ adminPage }) => {
    const sent: string[] = [];
    adminPage.on('request', (req) => {
      if (req.method() === 'DELETE') sent.push(new URL(req.url()).pathname);
    });
    const [vnisRes] = await Promise.all([ownGet(adminPage, '/api/v1/overlay/vnis'), adminPage.goto(PAGE)]);
    const vnis = vnisRes.ok()
      ? (unwrapPayload<{ vnis?: Array<{ config: { vni: number } }> }>(await vnisRes.json()).vnis ?? [])
      : [];
    const del = vnis.length > 0 ? adminPage.getByRole('button', { name: `Delete VNI ${vnis[0].config.vni}` }) : null;

    if (del && (await del.getAttribute('data-capability-enabled')) === 'true') {
      const vni = vnis[0].config.vni;
      await del.click();
      const dialog = adminPage.getByRole('dialog');
      await expect(dialog.getByText(`Delete VNI ${vni}?`, { exact: false })).toBeVisible();
      await dialog.getByRole('button', { name: 'Cancel' }).click();
      await expect(dialog).toHaveCount(0);
      await expect(adminPage.getByRole('button', { name: `Delete VNI ${vni}` })).toBeVisible();
    } else if (vnis.length === 0) {
      await expect(adminPage.getByRole('button', { name: /^Delete VNI / })).toHaveCount(0);
    }
    await adminPage.waitForLoadState('networkidle');
    expect(sent).toEqual([]);
  });

  // Ported from the mocked "ForgetMAC: an exponential VNI is read whole" and
  // "a fractional VNI is refused before any request": the client reads the
  // VNI input before any request, and only while the server offers the op.
  test('Forget MAC reads the VNI input whole and refuses a fractional one before any request', async ({
    adminPage,
  }) => {
    const sent: string[] = [];
    adminPage.on('request', (req) => {
      if (req.method() === 'DELETE') sent.push(new URL(req.url()).pathname);
    });
    // The branch follows the server's capability answer, not the button's
    // first render: useCapabilities reports enabled=false while it loads.
    const [capsRes] = await Promise.all([ownGet(adminPage, '/api/v1/capabilities'), adminPage.goto(PAGE)]);
    expect(capsRes.ok(), `capabilities answered ${capsRes.status()}`).toBeTruthy();
    const { capabilities = [] } = unwrapPayload<{
      capabilities?: Array<{ op: string; enabled: boolean }>;
    }>(await capsRes.json());
    const enabled = capabilities.find((c) => c.op === 'DELETE /api/v1/overlay/macs')?.enabled === true;
    const form = adminPage.getByTestId('overlay-forget-mac');
    const button = form.getByRole('button', { name: 'Forget MAC', exact: true });
    await expect(button).toHaveAttribute('data-capability-enabled', String(enabled));

    if (!enabled) {
      await expect(button).toBeDisabled();
    } else {
      await adminPage.getByLabel('MAC address').fill('aa:bb:cc:dd:ee:ff');
      await adminPage.getByLabel('VNI', { exact: true }).fill('5001.9');
      await button.click();
      await expect(adminPage.getByText('Enter a MAC address and a whole VNI from 1 to 16777215').first()).toBeVisible();
      await expect(adminPage.getByRole('dialog')).toHaveCount(0);

      await adminPage.getByLabel('VNI', { exact: true }).fill('1e4');
      await button.click();
      const dialog = adminPage.getByRole('dialog');
      await expect(dialog.getByText('Forget MAC aa:bb:cc:dd:ee:ff on VNI 10000?')).toBeVisible();
      await dialog.getByRole('button', { name: 'Cancel' }).click();
      await expect(dialog).toHaveCount(0);
    }
    await adminPage.waitForLoadState('networkidle');
    expect(sent).toEqual([]);
  });
});
