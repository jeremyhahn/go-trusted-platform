import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer, type SentRequest } from '@/test/control-plane-fetch';
import PXEBootPage from './page';

// #2062: the PXE page reaches Authorize, Quarantine, Retry, RemoveDevice,
// StartService and StopService through the SDK client on client.pxe; each
// control is gated on the server's capability answer, and a refusal reaches
// the operator without changing the list.

const MAC = '02:00:00:00:20:62';
const REASON = 'not-configured: pxe';

const PXE_OPS = [
  'POST /api/v1/pxe/start',
  'POST /api/v1/pxe/stop',
  'POST /api/v1/pxe/devices',
  'GET /api/v1/pxe/devices/{id}',
  'GET /api/v1/pxe/devices/mac/{mac}',
  'DELETE /api/v1/pxe/devices/{id}',
  'PUT /api/v1/pxe/devices/{id}/state',
  'POST /api/v1/pxe/devices/{id}/enrolled',
  'POST /api/v1/pxe/devices/{id}/authorize',
  'POST /api/v1/pxe/devices/{id}/quarantine',
  'POST /api/v1/pxe/devices/{id}/retry',
  'GET /api/v1/pxe/devices/{id}/events',
] as const;

// The server's capabilities listing: every PXE op enabled except those in off.
function caps(off: string[] = []): Answer {
  const capabilities = PXE_OPS.map((op) =>
    off.includes(op) ? { op, kind: 'route', enabled: false, reason: REASON } : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const DEVICE = { id: 'd1', macAddress: MAC, state: 'FAILED' };

function shared(): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': caps(),
    'GET /api/v1/pxe/status': ok({ status: { running: true, deviceCount: 1 } }),
    'GET /api/v1/pxe/devices': ok({ devices: [DEVICE], totalCount: 1 }),
  };
}

function count(sent: SentRequest[], method: string, path: string): number {
  return sent.filter((r) => r.method === method && r.path === path).length;
}

async function renderLoaded() {
  render(withControlPlane(<PXEBootPage />));
  await screen.findByRole('button', { name: `Authorize ${MAC}` }, { timeout: 5000 });
  await waitFor(() => expect(screen.queryAllByTitle('checking server capabilities')).toHaveLength(0), {
    timeout: 5000,
  });
}

async function click(name: string) {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }));
  });
}

function dialogButton(name: string): HTMLElement {
  return within(screen.getByRole('dialog')).getByRole('button', { name });
}

async function typeInDialog(label: string, value: string) {
  const dialog = within(await screen.findByRole('dialog', {}, { timeout: 5000 }));
  await act(async () => {
    fireEvent.change(dialog.getByLabelText(label), { target: { value } });
  });
}

async function confirm(name: string) {
  const dialog = within(await screen.findByRole('dialog', {}, { timeout: 5000 }));
  await act(async () => {
    fireEvent.click(dialog.getByRole('button', { name }));
  });
}

async function toastContains(text: string) {
  await waitFor(() => {
    expect(screen.getAllByTestId('toast').map((t) => t.textContent).join('\n')).toContain(text);
  });
}

describe('PXEBootPage device and service actions', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('authorizes a device and re-reads the list', async () => {
    const sent = stubControlPlane({
      ...shared(),
      'POST /api/v1/pxe/devices/d1/authorize': ok({ device: { ...DEVICE, state: 'AUTHORIZED' } }),
    });
    await renderLoaded();

    await click(`Authorize ${MAC}`);
    await screen.findByText(`Authorize device ${MAC}?`, { exact: false }, { timeout: 5000 });
    await typeInDialog('Target VLAN *', '0');
    expect(dialogButton('Authorize').hasAttribute('disabled')).toBe(true);
    await typeInDialog('Target VLAN *', '100');
    await confirm('Authorize');

    await toastContains('Device authorized');
    expect(count(sent, 'POST', '/api/v1/pxe/devices/d1/authorize')).toBe(1);
    expect(sent.find((r) => r.path === '/api/v1/pxe/devices/d1/authorize')?.body).toEqual({ targetVlan: 100 });
    await waitFor(() => expect(count(sent, 'GET', '/api/v1/pxe/devices')).toBe(2));
  });

  it('quarantines a device only after the confirm', async () => {
    const sent = stubControlPlane({
      ...shared(),
      'POST /api/v1/pxe/devices/d1/quarantine': ok({ device: { ...DEVICE, state: 'QUARANTINED' } }),
    });
    await renderLoaded();

    await click(`Quarantine ${MAC}`);
    await screen.findByText(`Quarantine device ${MAC}?`, { exact: false }, { timeout: 5000 });
    await confirm('Cancel');
    expect(count(sent, 'POST', '/api/v1/pxe/devices/d1/quarantine')).toBe(0);

    await click(`Quarantine ${MAC}`);
    await screen.findByRole('dialog', {}, { timeout: 5000 });
    expect(dialogButton('Quarantine').hasAttribute('disabled')).toBe(true);
    await typeInDialog('Reason *', '  lost on the bench  ');
    await confirm('Quarantine');

    await toastContains('Device quarantined');
    expect(count(sent, 'POST', '/api/v1/pxe/devices/d1/quarantine')).toBe(1);
    expect(sent.find((r) => r.path === '/api/v1/pxe/devices/d1/quarantine')?.body).toEqual({
      reason: 'lost on the bench',
    });
  });

  it('retries a device', async () => {
    const sent = stubControlPlane({
      ...shared(),
      'POST /api/v1/pxe/devices/d1/retry': ok({ device: { ...DEVICE, state: 'DISCOVERED' } }),
    });
    await renderLoaded();

    await click(`Retry ${MAC}`);

    await toastContains('Provisioning retried');
    expect(count(sent, 'POST', '/api/v1/pxe/devices/d1/retry')).toBe(1);
  });

  it('removes a device only after the confirm', async () => {
    const sent = stubControlPlane({
      ...shared(),
      'DELETE /api/v1/pxe/devices/d1': ok({ status: { success: true } }),
    });
    await renderLoaded();

    await click(`Remove ${MAC}`);
    await screen.findByText(`Remove device ${MAC}?`, { exact: false }, { timeout: 5000 });
    expect(count(sent, 'DELETE', '/api/v1/pxe/devices/d1')).toBe(0);
    await confirm('Remove');

    await toastContains('Device removed');
    expect(count(sent, 'DELETE', '/api/v1/pxe/devices/d1')).toBe(1);
  });

  it('starts the service and stops it after the confirm', async () => {
    const sent = stubControlPlane({
      ...shared(),
      'POST /api/v1/pxe/start': ok({ status: { success: true } }),
      'POST /api/v1/pxe/stop': ok({ status: { success: true } }),
    });
    await renderLoaded();

    await click('Start service');
    await toastContains('PXE service started');
    expect(count(sent, 'POST', '/api/v1/pxe/start')).toBe(1);
    await waitFor(() => expect(count(sent, 'GET', '/api/v1/pxe/status')).toBe(2));

    await click('Stop service');
    expect(count(sent, 'POST', '/api/v1/pxe/stop')).toBe(0);
    await confirm('Stop');
    await toastContains('PXE service stopped');
    expect(count(sent, 'POST', '/api/v1/pxe/stop')).toBe(1);
  });

  it('withholds the controls the server does not offer, with its reason', async () => {
    stubControlPlane({
      ...shared(),
      'GET /api/v1/capabilities': caps([
        'POST /api/v1/pxe/devices/{id}/authorize',
        'POST /api/v1/pxe/devices/{id}/quarantine',
        'POST /api/v1/pxe/devices/{id}/retry',
        'DELETE /api/v1/pxe/devices/{id}',
        'POST /api/v1/pxe/start',
        'POST /api/v1/pxe/stop',
      ]),
    });
    await renderLoaded();

    for (const name of [
      `Authorize ${MAC}`,
      `Quarantine ${MAC}`,
      `Retry ${MAC}`,
      `Remove ${MAC}`,
      'Start service',
      'Stop service',
    ]) {
      const button = screen.getByRole('button', { name }) as HTMLButtonElement;
      expect(button.disabled).toBe(true);
      expect(button.getAttribute('data-capability-enabled')).toBe('false');
      expect(button.getAttribute('title')).toBe(REASON);
    }
    const register = screen.getByRole('button', { name: 'Register Device' }) as HTMLButtonElement;
    expect(register.getAttribute('data-capability-enabled')).toBe('true');
  });

  it('keeps the list and shows the server error on a refused call', async () => {
    const sent = stubControlPlane({
      ...shared(),
      'POST /api/v1/pxe/devices/d1/authorize': refused(409, 'pxe: device d1 is quarantined'),
    });
    await renderLoaded();

    await click(`Authorize ${MAC}`);
    await screen.findByRole('dialog', {}, { timeout: 5000 });
    await typeInDialog('Target VLAN *', '100');
    await confirm('Authorize');

    await waitFor(() => {
      const destructive = screen
        .getAllByTestId('toast')
        .filter((t) => t.getAttribute('data-variant') === 'destructive');
      expect(destructive.map((t) => t.textContent).join('\n')).toContain('pxe: device d1 is quarantined');
    });
    expect(count(sent, 'GET', '/api/v1/pxe/devices')).toBe(1);
    await confirm('Cancel');
    expect(screen.getByRole('button', { name: `Authorize ${MAC}` })).toBeTruthy();
  });
});
