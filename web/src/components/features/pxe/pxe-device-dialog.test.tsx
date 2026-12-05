import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer, type SentRequest } from '@/test/control-plane-fetch';
import { PXEDeviceDialog } from './pxe-device-dialog';
import { PXE_OPS } from './ops';
import { toWireState } from '@/hooks/use-pxe-device-detail';

// #2062: the device dialog reaches GetDevice, GetDeviceByMAC, GetEvents,
// UpdateState and SetDeviceEnrolled through the SDK client; both writes wait
// for a confirmation.

const MAC = '02:00:00:00:20:62';
const DEVICE = { id: 'd1', macAddress: MAC, state: 'FAILED', stateReason: 'install timed out' };

function caps(off: string[] = []): Answer {
  const capabilities = Object.values(PXE_OPS).map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: pxe' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function shared(): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': caps(),
    'GET /api/v1/pxe/devices/d1': ok({ device: DEVICE }),
    'GET /api/v1/pxe/devices/d1/events': ok({
      events: [
        { id: 'e1', deviceId: 'd1', timestamp: '2026-11-30T10:00:00Z', eventType: 'INSTALL_FAILED', fromState: 'INSTALLING', toState: 'FAILED' },
      ],
    }),
  };
}

function count(sent: SentRequest[], method: string, path: string): number {
  return sent.filter((r) => r.method === method && r.path === path).length;
}

async function renderDialog(props: { deviceId?: string; mac?: string }) {
  const onChanged = vi.fn();
  render(withControlPlane(<PXEDeviceDialog {...props} open onOpenChange={() => {}} onChanged={onChanged} />));
  const dialog = await screen.findByRole('dialog', {}, { timeout: 5000 });
  await within(dialog).findByText('INSTALL_FAILED', {}, { timeout: 5000 });
  await waitFor(() => expect(screen.queryAllByTitle('checking server capabilities')).toHaveLength(0), {
    timeout: 5000,
  });
  return { dialog: within(dialog), onChanged };
}

async function click(name: string) {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }));
  });
}

describe('PXEDeviceDialog', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the device and its events by id', async () => {
    const sent = stubControlPlane(shared());
    const { dialog } = await renderDialog({ deviceId: 'd1' });

    expect(dialog.getByText(MAC)).toBeTruthy();
    expect(dialog.getByText('install timed out')).toBeTruthy();
    expect(dialog.getByText('INSTALLING → FAILED')).toBeTruthy();
    expect(count(sent, 'GET', '/api/v1/pxe/devices/d1')).toBe(1);
    expect(count(sent, 'GET', '/api/v1/pxe/devices/d1/events')).toBe(1);
  });

  it('finds a device by MAC', async () => {
    const sent = stubControlPlane({
      ...shared(),
      // The SDK encodes the path segment, so the colons arrive as %3A.
      [`GET /api/v1/pxe/devices/mac/${encodeURIComponent(MAC)}`]: ok({ device: DEVICE }),
    });
    const { dialog } = await renderDialog({ mac: MAC });

    expect(dialog.getByText('d1')).toBeTruthy();
    expect(sent.some((r) => r.method === 'GET' && decodeURIComponent(r.path) === `/api/v1/pxe/devices/mac/${MAC}`)).toBe(
      true,
    );
    expect(count(sent, 'GET', '/api/v1/pxe/devices/d1/events')).toBe(1);
  });

  it('sets the state only after the confirm', async () => {
    const sent = stubControlPlane({
      ...shared(),
      'PUT /api/v1/pxe/devices/d1/state': ok({ device: { ...DEVICE, state: 'DISCOVERED' } }),
    });
    const { onChanged } = await renderDialog({ deviceId: 'd1' });

    fireEvent.change(screen.getByLabelText('New state'), { target: { value: 'DISCOVERED' } });
    await click('Set state');
    expect(count(sent, 'PUT', '/api/v1/pxe/devices/d1/state')).toBe(0);
    await screen.findByText('Set device d1 to DISCOVERED?', { exact: false });
    await click('Confirm');

    await waitFor(() => expect(count(sent, 'PUT', '/api/v1/pxe/devices/d1/state')).toBe(1));
    const put = sent.find((r) => r.method === 'PUT' && r.path === '/api/v1/pxe/devices/d1/state');
    expect(put?.body).toMatchObject({ state: 'PROVISIONING_STATE_DISCOVERED' });
    await waitFor(() => expect(onChanged).toHaveBeenCalled());
  });

  it('sends the same wire state name as the device page', async () => {
    const sent = stubControlPlane({
      ...shared(),
      'PUT /api/v1/pxe/devices/d1/state': ok({ device: { ...DEVICE, state: 'FAILED' } }),
    });
    await renderDialog({ deviceId: 'd1' });

    fireEvent.change(screen.getByLabelText('New state'), { target: { value: 'FAILED' } });
    await click('Set state');
    await click('Confirm');

    await waitFor(() => expect(count(sent, 'PUT', '/api/v1/pxe/devices/d1/state')).toBe(1));
    const put = sent.find((r) => r.method === 'PUT' && r.path === '/api/v1/pxe/devices/d1/state');
    expect((put?.body as { state?: string } | undefined)?.state).toBe(toWireState('FAILED'));
    expect(toWireState('FAILED')).toBe('PROVISIONING_STATE_FAILED');
  });

  it('marks the device enrolled only after the confirm', async () => {
    const sent = stubControlPlane({
      ...shared(),
      'POST /api/v1/pxe/devices/d1/enrolled': ok({ device: { ...DEVICE, state: 'ENROLLED' } }),
    });
    await renderDialog({ deviceId: 'd1' });

    fireEvent.change(screen.getByLabelText('Certificate serial'), { target: { value: '0a1b2c' } });
    await click('Mark enrolled');
    expect(count(sent, 'POST', '/api/v1/pxe/devices/d1/enrolled')).toBe(0);
    await screen.findByText('Mark device d1 enrolled', { exact: false });
    await click('Confirm');

    await waitFor(() => expect(count(sent, 'POST', '/api/v1/pxe/devices/d1/enrolled')).toBe(1));
    const post = sent.find((r) => r.method === 'POST' && r.path === '/api/v1/pxe/devices/d1/enrolled');
    expect(post?.body).toEqual({ certificateSerial: '0a1b2c' });
  });

  it('withholds the writes the server does not offer', async () => {
    stubControlPlane({
      ...shared(),
      'GET /api/v1/capabilities': caps([PXE_OPS.updateState, PXE_OPS.setEnrolled]),
    });
    await renderDialog({ deviceId: 'd1' });

    for (const name of ['Set state', 'Mark enrolled']) {
      const button = screen.getByRole('button', { name }) as HTMLButtonElement;
      expect(button.disabled).toBe(true);
      expect(button.getAttribute('title')).toBe('not-configured: pxe');
    }
  });
});
