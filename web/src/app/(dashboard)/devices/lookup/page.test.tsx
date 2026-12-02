import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import DeviceLookupPage from './page';

// The device lookup page (#2049) drives the real SDK client through the
// stubbed fetch: the counts come from GET /devices/count and
// GET /device/profiles/count; a serial search reads the device and the
// profile by serial; a MAC search reads the profile by MAC; the match form
// posts mac_address, serial and model; a 404 shows "not found"; every read
// and control is gated on the server's capabilities listing.

const COUNT_DEVICES = 'GET /api/v1/devices/count';
const COUNT_PROFILES = 'GET /api/v1/device/profiles/count';
const DEVICE_SERIAL = 'GET /api/v1/devices/serial/{serial}';
const PROFILE_SERIAL = 'GET /api/v1/device/profiles/serial/{serial}';
const PROFILE_MAC = 'GET /api/v1/device/profiles/mac/{mac}';
const PROFILE_MATCH = 'POST /api/v1/device/profiles/match';
const CAPS_PATH = 'GET /api/v1/capabilities';

const FIND_CONFIG = 'GET /api/v1/device/profiles/find-config';
const ASSIGN = 'POST /api/v1/device/profiles/{id:[0-9]+}/assign';
const UNASSIGN = 'POST /api/v1/device/profiles/{id:[0-9]+}/unassign';

const OPS = [
  COUNT_DEVICES,
  COUNT_PROFILES,
  DEVICE_SERIAL,
  PROFILE_SERIAL,
  PROFILE_MAC,
  PROFILE_MATCH,
  FIND_CONFIG,
  ASSIGN,
  UNASSIGN,
];

async function findToast(title: string) {
  await waitFor(() =>
    expect(screen.getAllByTestId('toast').some((t) => t.textContent?.startsWith(`${title}:`))).toBe(true),
  );
}

function caps(off: string[] = []): Answer {
  const capabilities = OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: device' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const device = { id: 'd1', serial: 'SN1', model: 'm1' };
const profile = { id: 'p1', name: 'worker-profile' };

function renderPage() {
  render(withControlPlane(<DeviceLookupPage />));
}

function inputOf(label: string): HTMLInputElement {
  return screen.getByLabelText(label) as HTMLInputElement;
}

async function click(name: string) {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }));
  });
}

async function waitEnabled(name: string) {
  await waitFor(() =>
    expect(screen.getByRole('button', { name }).getAttribute('data-capability-enabled')).toBe('true'),
  );
}

describe('DeviceLookupPage', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the device and profile counts', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ['GET /api/v1/devices/count']: ok({ count: 7 }),
      ['GET /api/v1/device/profiles/count']: ok({ count: 3 }),
    });
    renderPage();

    await waitFor(() => expect(screen.getByTestId('device-count').textContent).toBe('7'));
    expect(screen.getByTestId('profile-count').textContent).toBe('3');
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/devices/count')).toBe(true);
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/device/profiles/count')).toBe(true);
  });

  it('finds the device and the profile by serial', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ['GET /api/v1/devices/serial/SN1']: ok(device),
      ['GET /api/v1/device/profiles/serial/SN1']: ok(profile),
    });
    renderPage();

    fireEvent.change(inputOf('Serial number'), { target: { value: 'SN1' } });
    await waitEnabled('Find by serial');
    await click('Find by serial');

    const deviceLink = await screen.findByRole('link', { name: 'd1' });
    expect(deviceLink.getAttribute('href')).toBe('/devices/d1');
    expect((await screen.findByTestId('serial-profile-name')).textContent).toBe('worker-profile');
    expect(sent.some((r) => r.path === '/api/v1/devices/serial/SN1')).toBe(true);
    expect(sent.some((r) => r.path === '/api/v1/device/profiles/serial/SN1')).toBe(true);
  });

  it('shows not found when the serial is unknown', async () => {
    stubControlPlane({
      [CAPS_PATH]: caps(),
      ['GET /api/v1/devices/serial/NOPE']: refused(404, 'device not found'),
      ['GET /api/v1/device/profiles/serial/NOPE']: refused(404, 'profile not found'),
    });
    renderPage();

    fireEvent.change(inputOf('Serial number'), { target: { value: 'NOPE' } });
    await waitEnabled('Find by serial');
    await click('Find by serial');

    expect((await screen.findByTestId('serial-device-result')).textContent).toContain('not found');
    expect((await screen.findByTestId('serial-profile-result')).textContent).toContain('not found');
    expect(screen.queryByTestId('lookup-loading')).toBeNull();
  });

  it('finds the profile by MAC address', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ['GET /api/v1/device/profiles/mac/aa%3Abb%3Acc%3Add%3Aee%3Aff']: ok(profile),
      ['GET /api/v1/device/profiles/mac/aa:bb:cc:dd:ee:ff']: ok(profile),
    });
    renderPage();

    fireEvent.change(inputOf('MAC address'), { target: { value: 'aa:bb:cc:dd:ee:ff' } });
    await waitEnabled('Find by MAC');
    await click('Find by MAC');

    expect((await screen.findByTestId('mac-profile-name')).textContent).toBe('worker-profile');
    expect(sent.some((r) => r.method === 'GET' && r.path.startsWith('/api/v1/device/profiles/mac/'))).toBe(true);
  });

  it('matches a profile with mac_address, serial and model', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [PROFILE_MATCH]: ok(profile),
    });
    renderPage();

    fireEvent.change(inputOf('Match MAC address'), { target: { value: 'aa:bb:cc:dd:ee:ff' } });
    fireEvent.change(inputOf('Match serial number'), { target: { value: 'SN1' } });
    fireEvent.change(inputOf('Model'), { target: { value: 'm1' } });
    await waitEnabled('Match profile');
    await click('Match profile');

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/device/profiles/match',
        body: { mac_address: 'aa:bb:cc:dd:ee:ff', serial: 'SN1', model: 'm1' },
      }),
    );
    expect((await screen.findByTestId('match-profile-name')).textContent).toBe('worker-profile');
  });

  it('withholds the controls and reads the server does not offer', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(OPS),
      ['GET /api/v1/devices/count']: ok({ count: 7 }),
      ['GET /api/v1/device/profiles/count']: ok({ count: 3 }),
      ['GET /api/v1/devices/serial/SN1']: ok(device),
      [PROFILE_MATCH]: ok(profile),
    });
    renderPage();

    fireEvent.change(inputOf('Serial number'), { target: { value: 'SN1' } });
    fireEvent.change(inputOf('MAC address'), { target: { value: 'aa:bb:cc:dd:ee:ff' } });
    fireEvent.change(inputOf('Match serial number'), { target: { value: 'SN1' } });

    for (const name of ['Find by serial', 'Find by MAC', 'Match profile']) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe('not-configured: device');
        expect(button.disabled).toBe(true);
      });
      await click(name);
    }

    await waitFor(() => expect(screen.getByTestId('device-count').getAttribute('title')).toBe('not-configured: device'));
    expect(screen.getByTestId('profile-count').getAttribute('title')).toBe('not-configured: device');
    expect(sent.some((r) => r.path.startsWith('/api/v1/device'))).toBe(false);
  });

  const configProfile = { id: '7', name: 'config-profile' };
  // The SDK and page pass the certificate through; the server parses it.
  const PEM = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----';
  const certProfile = { ...configProfile, ek_cert: PEM };

  async function findConfig(
    sentRoutes: Record<string, Answer>,
    inputs: { ek?: string; mac?: string } = { ek: 'EK1', mac: 'aa:bb:cc:dd:ee:ff' },
  ) {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [`GET /api/v1/device/profiles/find-config`]: ok(configProfile), ...sentRoutes });
    renderPage();
    const card = await screen.findByTestId('device-config-card');
    if (inputs.ek) fireEvent.change(inputOf('EK serial'), { target: { value: inputs.ek } });
    if (inputs.mac) fireEvent.change(inputOf('Config MAC address'), { target: { value: inputs.mac } });
    await waitEnabled('Find config');
    await click('Find config');
    expect((await screen.findByTestId('device-config-result')).textContent).toContain('config-profile');
    return { sent, card };
  }

  it('finds the config profile for an EK serial and MAC address', async () => {
    const { sent } = await findConfig({});

    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/device/profiles/find-config')).toBe(true);
  });

  it('assigns the found profile after a confirm and toasts', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const { sent } = await findConfig({ ['POST /api/v1/device/profiles/7/assign']: ok(certProfile) });

    await waitEnabled('Assign');
    fireEvent.change(inputOf('Device ID'), { target: { value: '12' } });
    await waitFor(() => expect(button('Assign').disabled).toBe(false));
    await click('Assign');

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/device/profiles/7/assign',
        body: { ek_serial: 'EK1', mac_address: 'aa:bb:cc:dd:ee:ff', device_id: '12' },
      }),
    );
    expect(window.confirm).toHaveBeenCalled();
    await findToast('Profile assigned');
  });

  it('unassigns the found profile after a confirm and toasts', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const { sent } = await findConfig({ ['POST /api/v1/device/profiles/7/unassign']: ok(configProfile) });

    await waitEnabled('Unassign');
    await click('Unassign');

    await waitFor(() =>
      expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/device/profiles/7/unassign')).toBe(true),
    );
    await findToast('Profile unassigned');
  });

  // pkg/device/wire_id.go emits uint64 ids as decimal strings; Number()
  // would round this one to ...992 and name another profile (#2515).
  it('assigns and unassigns a profile id above 2^53 by its exact decimal string', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const bigProfile = { id: '9007199254740993', name: 'config-profile', ek_cert: PEM };
    const { sent } = await findConfig({
      [FIND_CONFIG]: ok(bigProfile),
      ['POST /api/v1/device/profiles/9007199254740993/assign']: ok(bigProfile),
      ['POST /api/v1/device/profiles/9007199254740993/unassign']: ok(bigProfile),
    });

    await waitEnabled('Assign');
    await click('Assign');
    await findToast('Profile assigned');
    await waitEnabled('Unassign');
    await click('Unassign');
    await findToast('Profile unassigned');

    const posts = sent.filter((r) => r.method === 'POST' && /\/(un)?assign$/.test(r.path)).map((r) => r.path);
    expect(posts).toEqual([
      '/api/v1/device/profiles/9007199254740993/assign',
      '/api/v1/device/profiles/9007199254740993/unassign',
    ]);
  });

  function button(name: string): HTMLButtonElement {
    return screen.getByRole('button', { name }) as HTMLButtonElement;
  }

  // Codex round 3 (#2515): a found profile belongs to the identifiers it was
  // found for; Assign must not send it with another device's EK serial or MAC.
  it('editing the EK serial after Find config disables Assign and clears the result', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const { sent } = await findConfig({
      [FIND_CONFIG]: ok(certProfile),
      ['POST /api/v1/device/profiles/7/assign']: ok(certProfile),
    });
    await waitEnabled('Assign');
    await waitFor(() => expect(button('Assign').disabled).toBe(false));

    fireEvent.change(inputOf('EK serial'), { target: { value: 'EK2' } });

    await waitFor(() => expect(button('Assign').disabled).toBe(true));
    expect(button('Unassign').disabled).toBe(true);
    expect(screen.queryByTestId('device-config-result')).toBeNull();
    await click('Assign');
    expect(sent.some((r) => r.method === 'POST' && /\/assign$/.test(r.path))).toBe(false);
  });

  it('a config reply for superseded identifiers does not enable Assign', async () => {
    stubControlPlane({ [CAPS_PATH]: caps(), [FIND_CONFIG]: ok(configProfile) });
    const answer = globalThis.fetch;
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let findConfigDone = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(input instanceof Request ? input.url : String(input));
        if (url.pathname !== '/api/v1/device/profiles/find-config') return answer(input, init);
        await gate;
        const resp = await answer(input, init);
        findConfigDone = true;
        return resp;
      }),
    );
    renderPage();
    await screen.findByTestId('device-config-card');
    fireEvent.change(inputOf('EK serial'), { target: { value: 'EK1' } });
    await waitEnabled('Find config');
    await click('Find config');

    fireEvent.change(inputOf('EK serial'), { target: { value: 'EK2' } });
    await act(async () => {
      release();
    });
    await waitFor(() => expect(findConfigDone).toBe(true));
    await waitFor(() => expect(screen.queryByTestId('lookup-loading')).toBeNull());

    expect(screen.queryByTestId('device-config-result')).toBeNull();
    expect(button('Assign').disabled).toBe(true);
    expect(button('Unassign').disabled).toBe(true);
  });

  it('refuses Assign when the found profile is bound to another device', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const bound = { id: '7', name: 'config-profile', assigned: true, ek_serial: 'EK-A', mac_address: 'aa:bb:cc:00:00:01' };
    const { sent } = await findConfig({
      ['GET /api/v1/device/profiles/find-config']: ok(bound),
      ['POST /api/v1/device/profiles/7/assign']: ok(bound),
    });

    await waitEnabled('Unassign');
    expect(button('Assign').disabled).toBe(true);
    const conflict = await screen.findByTestId('device-config-conflict');
    expect(conflict.textContent).toContain('config-profile');
    expect(conflict.textContent).toContain('EK-A');
    await click('Assign');

    expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/device/profiles/7/assign')).toBe(false);
    expect(button('Unassign').disabled).toBe(false);
  });

  it('after Unassign clears a conflicting binding, Assign binds the profile to the looked-up identifiers', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const bound = { id: '7', name: 'config-profile', assigned: true, ek_serial: 'EK1', mac_address: 'aa:bb:cc:00:00:01' };
    const unassigned = { id: '7', name: 'config-profile', assigned: false };
    const { sent } = await findConfig({
      ['GET /api/v1/device/profiles/find-config']: ok(bound),
      ['POST /api/v1/device/profiles/7/unassign']: ok(unassigned),
      ['POST /api/v1/device/profiles/7/assign']: ok({
        ...unassigned,
        assigned: true,
        ek_serial: 'EK1',
        mac_address: 'aa:bb:cc:dd:ee:ff',
        ek_cert: PEM,
      }),
    });

    await waitEnabled('Unassign');
    expect(button('Assign').disabled).toBe(true);
    await screen.findByTestId('device-config-conflict');
    await click('Unassign');
    await findToast('Profile unassigned');

    // Unassign cleared the prestaged EK certificate: Assign needs the device
    // ID (or the certificate) again before config delivery can verify it.
    await waitFor(() => expect(screen.getByTestId('device-config-needs-ek')).toBeTruthy());
    expect(button('Assign').disabled).toBe(true);
    fireEvent.change(inputOf('Device ID'), { target: { value: '12' } });
    await waitFor(() => expect(button('Assign').disabled).toBe(false));
    expect(screen.queryByTestId('device-config-conflict')).toBeNull();
    expect(inputOf('EK serial').value).toBe('EK1');
    expect(inputOf('Config MAC address').value).toBe('aa:bb:cc:dd:ee:ff');
    expect(screen.getByTestId('device-config-result').textContent).toContain('config-profile');

    await click('Assign');
    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/device/profiles/7/assign',
        body: { ek_serial: 'EK1', mac_address: 'aa:bb:cc:dd:ee:ff', device_id: '12' },
      }),
    );
    await findToast('Profile assigned');
  });

  it('a failed Unassign keeps Assign blocked', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const bound = { id: '7', name: 'config-profile', assigned: true, ek_serial: 'EK1', mac_address: 'aa:bb:cc:00:00:01' };
    await findConfig({
      ['GET /api/v1/device/profiles/find-config']: ok(bound),
      ['POST /api/v1/device/profiles/7/unassign']: refused(500, 'boom'),
    });

    await waitEnabled('Unassign');
    await click('Unassign');
    await findToast('Error unassigning profile');

    await waitEnabled('Unassign');
    expect(button('Assign').disabled).toBe(true);
    expect(screen.getByTestId('device-config-conflict')).toBeTruthy();
  });

  it('keeps Assign for a profile bound to the same identifiers', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const same = { id: '7', name: 'config-profile', assigned: true, ek_serial: 'EK1', mac_address: 'AA:BB:CC:DD:EE:FF', ek_cert: PEM };
    const { sent } = await findConfig({
      ['GET /api/v1/device/profiles/find-config']: ok(same),
      ['POST /api/v1/device/profiles/7/assign']: ok(same),
    });

    await waitEnabled('Assign');
    expect(screen.queryByTestId('device-config-conflict')).toBeNull();
    await click('Assign');
    await waitFor(() =>
      expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/device/profiles/7/assign')).toBe(true),
    );
  });

  it('does not assign or unassign when the confirm is declined', async () => {
    vi.stubGlobal('confirm', vi.fn(() => false));
    const { sent } = await findConfig({ [FIND_CONFIG]: ok(certProfile) });

    await waitEnabled('Assign');
    await click('Assign');
    await click('Unassign');

    expect(sent.some((r) => r.method === 'POST' && /\/(un)?assign$/.test(r.path))).toBe(false);
  });

  // Codex round 6 (#2515): config delivery refuses a profile with no
  // prestaged EK certificate (verifyEKBinding, ErrEKCertRequired).
  it('Assign needs a device ID or an EK certificate when the profile has none', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    await findConfig({});

    await waitEnabled('Assign');
    expect(button('Assign').disabled).toBe(true);
    expect(screen.getByTestId('device-config-needs-ek').textContent).toContain('EK certificate');

    fireEvent.change(inputOf('Device ID'), { target: { value: '12' } });

    await waitFor(() => expect(button('Assign').disabled).toBe(false));
    expect(screen.queryByTestId('device-config-needs-ek')).toBeNull();
    expect(screen.getByTestId('device-config-result').textContent).toContain('config-profile');
  });

  it('Assign sends device_id and ek_cert', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const assign = { ['POST /api/v1/device/profiles/7/assign']: ok(certProfile) };
    let { sent } = await findConfig(assign);
    fireEvent.change(inputOf('Device ID'), { target: { value: '12' } });
    await waitFor(() => expect(button('Assign').disabled).toBe(false));
    await click('Assign');
    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/device/profiles/7/assign',
        body: { ek_serial: 'EK1', mac_address: 'aa:bb:cc:dd:ee:ff', device_id: '12' },
      }),
    );

    cleanup();
    ({ sent } = await findConfig(assign));
    fireEvent.change(inputOf('EK certificate (PEM)'), { target: { value: PEM } });
    await waitFor(() => expect(button('Assign').disabled).toBe(false));
    await click('Assign');
    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/device/profiles/7/assign',
        body: { ek_serial: 'EK1', mac_address: 'aa:bb:cc:dd:ee:ff', ek_cert: PEM },
      }),
    );
  });

  it('warns when the assigned profile has no EK certificate', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    // A name of its own: toasts from earlier cases stay in the shared store.
    const bare = { id: '7', name: 'bare-config-profile' };
    await findConfig({ [FIND_CONFIG]: ok(bare), ['POST /api/v1/device/profiles/7/assign']: ok(bare) });
    fireEvent.change(inputOf('Device ID'), { target: { value: '12' } });
    await waitFor(() => expect(button('Assign').disabled).toBe(false));
    await click('Assign');

    await findToast('Profile assigned without an EK certificate');
    expect(
      screen
        .getAllByTestId('toast')
        .some((t) => t.textContent?.startsWith('Profile assigned:') && t.textContent.includes('bare-config-profile')),
    ).toBe(false);
  });

  const boundHere = {
    id: '7',
    name: 'config-profile',
    assigned: true,
    ek_serial: 'EK1',
    mac_address: 'aa:bb:cc:00:00:01',
    ek_cert: PEM,
  };

  it('an EK-only lookup of a bound profile keeps Assign', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const { sent } = await findConfig(
      { [FIND_CONFIG]: ok(boundHere), ['POST /api/v1/device/profiles/7/assign']: ok(boundHere) },
      { ek: 'EK1' },
    );

    await waitFor(() => expect(button('Assign').disabled).toBe(false));
    expect(screen.queryByTestId('device-config-conflict')).toBeNull();
    await click('Assign');
    await waitFor(() =>
      expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/device/profiles/7/assign', body: { ek_serial: 'EK1' } }),
    );
  });

  it('a MAC-only lookup of a bound profile keeps Assign', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const { sent } = await findConfig(
      { [FIND_CONFIG]: ok(boundHere), ['POST /api/v1/device/profiles/7/assign']: ok(boundHere) },
      { mac: 'AA:BB:CC:00:00:01' },
    );

    await waitFor(() => expect(button('Assign').disabled).toBe(false));
    expect(screen.queryByTestId('device-config-conflict')).toBeNull();
    await click('Assign');
    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/device/profiles/7/assign',
        body: { ek_serial: 'EK1', mac_address: 'AA:BB:CC:00:00:01' },
      }),
    );
  });

  it('a device ID whose EK differs from the bound profile is refused by the server', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const { sent } = await findConfig(
      {
        [FIND_CONFIG]: ok(boundHere),
        ['POST /api/v1/device/profiles/7/assign']: refused(
          400,
          'device: device 12 has EK serial EK2, not EK1; unassign the profile before binding other hardware',
        ),
      },
      { mac: 'AA:BB:CC:00:00:01' },
    );
    fireEvent.change(inputOf('Device ID'), { target: { value: '12' } });
    await waitFor(() => expect(button('Assign').disabled).toBe(false));
    await click('Assign');

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/device/profiles/7/assign',
        body: { ek_serial: 'EK1', mac_address: 'AA:BB:CC:00:00:01', device_id: '12' },
      }),
    );
    await findToast('Error assigning profile');
  });

  it('EK serial compares case-insensitively', async () => {
    await findConfig({ [FIND_CONFIG]: ok(boundHere) }, { ek: 'ek1', mac: 'aa:bb:cc:00:00:01' });

    await waitFor(() => expect(button('Assign').disabled).toBe(false));
    expect(screen.queryByTestId('device-config-conflict')).toBeNull();
  });

  it('withholds the device config controls the server does not offer', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps([FIND_CONFIG, ASSIGN, UNASSIGN]),
      ['GET /api/v1/device/profiles/find-config']: ok(configProfile),
    });
    renderPage();

    await screen.findByTestId('device-config-card');
    fireEvent.change(inputOf('EK serial'), { target: { value: 'EK1' } });

    for (const name of ['Find config', 'Assign', 'Unassign']) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe('not-configured: device');
        expect(button.disabled).toBe(true);
      });
      await click(name);
    }

    expect(sent.some((r) => r.path === '/api/v1/device/profiles/find-config')).toBe(false);
  });
});
