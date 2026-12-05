import { act, cleanup, fireEvent, render, renderHook, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { useToast } from '@/hooks/use-toast';
import { ok, refused, stubControlPlane, withControlPlane, type Answer, type SentRequest } from '@/test/control-plane-fetch';
import { DeviceActivateCard } from './device-activate-card';

// #2048: the device page activates a device through the SDK activateDevice
// (POST /api/v1/device/activate-json, serial and mac_address on the wire),
// capability-gated; the flat answer's VLAN is shown.

const ACTIVATE_OP = 'POST /api/v1/device/activate-json';

// The server's capabilities listing for the activation op.
function caps(off = false): Answer {
  const capabilities = [
    off
      ? { op: ACTIVATE_OP, kind: 'route', enabled: false, reason: 'not-configured: device' }
      : { op: ACTIVATE_OP, kind: 'route', enabled: true },
  ];
  return ok({ capabilities, total: 1, enabled: off ? 0 : 1 });
}

function routes(overrides: Record<string, Answer> = {}): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': caps(),
    'POST /api/v1/device/activate-json': ok({ status: 'activated', vlan: 101, transitioned_at: '2026-01-01T00:00:00Z' }),
    ...overrides,
  };
}

const activate = () => screen.getByRole('button', { name: 'Check activation' });

async function typeMacAndActivate() {
  fireEvent.change(await screen.findByLabelText('MAC address'), { target: { value: '02:00:00:00:00:01' } });
  await waitFor(() => expect(activate().hasAttribute('disabled')).toBe(false));
  await act(async () => {
    fireEvent.click(activate());
  });
}

const posts = (sent: SentRequest[]) =>
  sent.filter((r) => r.method === 'POST' && r.path === '/api/v1/device/activate-json');

describe('DeviceActivateCard', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    // #2677: toasts live in a module-wide store for 5 s; drop them so one
    // test's toast is never read by the next test's findByTestId('toast').
    const { result, unmount } = renderHook(() => useToast());
    act(() => {
      for (const t of result.current.toasts) result.current.dismiss(t.id);
    });
    unmount();
  });

  it('checks the activation with the serial and MAC', async () => {
    const sent = stubControlPlane(routes());
    const onChecked = vi.fn();
    render(withControlPlane(<DeviceActivateCard serial="SN-1" onChecked={onChecked} />));

    await typeMacAndActivate();

    await waitFor(() => expect(onChecked).toHaveBeenCalledTimes(1));
    const sentPosts = posts(sent);
    expect(sentPosts).toHaveLength(1);
    expect(sentPosts[0]).toEqual({
      method: 'POST',
      path: '/api/v1/device/activate-json',
      body: { serial: 'SN-1', mac_address: '02:00:00:00:00:01' },
    });
    const result = (await screen.findByTestId('device-activate-result')).textContent ?? '';
    expect(result).toContain('Profile matched');
    expect(result).toContain('admitted VLAN 101');
    expect(result).not.toContain('activated');
    const toast = await screen.findByTestId('toast');
    expect(toast.getAttribute('data-variant')).not.toBe('destructive');
    expect(toast.textContent).toContain('Activation check');
    expect(toast.textContent).toContain('Admitted VLAN 101');
    expect(toast.textContent).not.toContain('Device activated');
  });

  it('never claims the device was activated', async () => {
    stubControlPlane(
      routes({
        'POST /api/v1/device/activate-json': ok({ status: 'activated', vlan: 101, transitioned_at: '2026-01-01T00:00:00Z' }),
      })
    );
    const onChecked = vi.fn();
    render(withControlPlane(<DeviceActivateCard serial="SN-1" onChecked={onChecked} />));

    await typeMacAndActivate();

    await waitFor(() => expect(onChecked).toHaveBeenCalledTimes(1));
    await screen.findByTestId('device-activate-result');
    expect(screen.queryByText(/Device activated/)).toBeNull();
    expect(screen.getByTestId('device-activate-card').textContent).not.toMatch(/\bactivated\b/i);
    expect(screen.getByTestId('device-activate-card').textContent).toContain('does not activate the device');
  });

  it('withholds the control the server does not offer', async () => {
    const sent = stubControlPlane(routes({ 'GET /api/v1/capabilities': caps(true) }));
    const onChecked = vi.fn();
    render(withControlPlane(<DeviceActivateCard serial="SN-1" onChecked={onChecked} />));

    fireEvent.change(await screen.findByLabelText('MAC address'), { target: { value: '02:00:00:00:00:01' } });
    await waitFor(() => expect(activate().getAttribute('title')).toBe('not-configured: device'));
    expect(activate().hasAttribute('disabled')).toBe(true);
    expect(activate().getAttribute('data-capability-enabled')).toBe('false');
    expect(posts(sent)).toHaveLength(0);
    expect(onChecked).not.toHaveBeenCalled();
  });

  it('shows a refused activation as a destructive toast', async () => {
    stubControlPlane(routes({ 'POST /api/v1/device/activate-json': refused(404, 'no matching profile') }));
    const onChecked = vi.fn();
    render(withControlPlane(<DeviceActivateCard serial="SN-1" onChecked={onChecked} />));

    await typeMacAndActivate();

    const toast = await screen.findByTestId('toast');
    expect(toast.getAttribute('data-variant')).toBe('destructive');
    expect(toast.textContent).toContain('Activation check failed');
    expect(toast.textContent).toContain('no matching profile');
    expect(onChecked).not.toHaveBeenCalled();
  });

  // Codex round 4 (#2364): a result belongs to the serial and MAC it checked.
  it('clears the result when the serial prop changes', async () => {
    stubControlPlane(routes());
    const onChecked = vi.fn();
    const { rerender } = render(withControlPlane(<DeviceActivateCard serial="SN-1" onChecked={onChecked} />));

    await typeMacAndActivate();
    await screen.findByTestId('device-activate-result');

    rerender(withControlPlane(<DeviceActivateCard serial="SN-2" onChecked={onChecked} />));

    await waitFor(() => expect((screen.getByLabelText('Serial') as HTMLInputElement).value).toBe('SN-2'));
    expect(screen.queryByTestId('device-activate-result')).toBeNull();
  });

  it('clears the result when the MAC is edited, and drops a reply for superseded inputs', async () => {
    stubControlPlane(routes());
    const answered = globalThis.fetch;
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    let calls = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(input instanceof Request ? input.url : String(input));
        if ((init?.method ?? 'GET').toUpperCase() === 'POST' && url.pathname === '/api/v1/device/activate-json') {
          calls += 1;
          if (calls === 2) await held;
        }
        return answered(input, init);
      })
    );
    const onChecked = vi.fn();
    render(withControlPlane(<DeviceActivateCard serial="SN-1" onChecked={onChecked} />));

    // A first check shows a result; editing the MAC clears it.
    await typeMacAndActivate();
    await screen.findByTestId('device-activate-result');
    fireEvent.change(screen.getByLabelText('MAC address'), { target: { value: '02:00:00:00:00:02' } });
    expect(screen.queryByTestId('device-activate-result')).toBeNull();

    // A second check is held; the MAC changes before its answer arrives.
    await waitFor(() => expect(activate().hasAttribute('disabled')).toBe(false));
    await act(async () => {
      fireEvent.click(activate());
    });
    await waitFor(() => expect(calls).toBe(2));
    fireEvent.change(screen.getByLabelText('MAC address'), { target: { value: '02:00:00:00:00:03' } });
    await act(async () => {
      release();
      await held;
    });

    await waitFor(() => expect(activate().hasAttribute('disabled')).toBe(false));
    expect(screen.queryByTestId('device-activate-result')).toBeNull();
  });

  // Codex round 5 (#2364): a result belongs to the device state and model it
  // was checked under; a disable or a model edit changes what the server admits.
  it('clears the result when the device state or model changes', async () => {
    stubControlPlane(routes());
    const onChecked = vi.fn();
    const card = (state: string, model: string) =>
      withControlPlane(<DeviceActivateCard serial="SN-1" state={state} model={model} onChecked={onChecked} />);
    const { rerender } = render(card('attested', 'm1'));

    await typeMacAndActivate();
    await screen.findByTestId('device-activate-result');

    // The page re-reads the device after the check: same state and model keep the result.
    rerender(card('attested', 'm1'));
    expect(screen.getByTestId('device-activate-result')).toBeDefined();

    rerender(card('suspended', 'm1'));
    await waitFor(() => expect(screen.queryByTestId('device-activate-result')).toBeNull());
    // A state change keeps what the operator typed.
    expect((screen.getByLabelText('MAC address') as HTMLInputElement).value).toBe('02:00:00:00:00:01');
    expect((screen.getByLabelText('Serial') as HTMLInputElement).value).toBe('SN-1');

    await waitFor(() => expect(activate().hasAttribute('disabled')).toBe(false));
    await act(async () => {
      fireEvent.click(activate());
    });
    await screen.findByTestId('device-activate-result');

    rerender(card('suspended', 'm2'));
    await waitFor(() => expect(screen.queryByTestId('device-activate-result')).toBeNull());
  });

  it('drops a reply that lands after the state changed', async () => {
    stubControlPlane(routes());
    const answered = globalThis.fetch;
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    let calls = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(input instanceof Request ? input.url : String(input));
        if ((init?.method ?? 'GET').toUpperCase() === 'POST' && url.pathname === '/api/v1/device/activate-json') {
          calls += 1;
          await held;
        }
        return answered(input, init);
      })
    );
    const onChecked = vi.fn();
    const card = (state: string) =>
      withControlPlane(<DeviceActivateCard serial="SN-1" state={state} model="m1" onChecked={onChecked} />);
    const { rerender } = render(card('attested'));

    await typeMacAndActivate();
    await waitFor(() => expect(calls).toBe(1));
    rerender(card('suspended'));
    await act(async () => {
      release();
      await held;
    });

    await waitFor(() => expect(activate().hasAttribute('disabled')).toBe(false));
    expect(screen.queryByTestId('device-activate-result')).toBeNull();
    expect(onChecked).not.toHaveBeenCalled();
  });
});
