import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import { BMCSystemCard, powerStateLabel } from './bmc-system-card';

// #2039: the BMC system card reads PowerStatus and GetSystemInfo through the
// useBMCStatus hook on the SDK API client, on mount and on Refresh, and shows
// a refusal verbatim.

const POWER = 'GET /api/v1/bmc/42/power';
const SYSTEM_INFO = 'GET /api/v1/bmc/42/system-info';

function systemInfo(overrides: Record<string, string> = {}): Answer {
  return ok({
    manufacturer: 'Example Corp',
    product: 'X100',
    serial_number: 'SN-0001',
    firmware_version: '2.10',
    bios_version: '1.4.2',
    power_state: 'on',
    ...overrides,
  });
}

function baseRoutes(): Record<string, Answer> {
  return { [POWER]: ok({ state: 'on' }), [SYSTEM_INFO]: systemInfo() };
}

function renderCard() {
  render(withControlPlane(<BMCSystemCard profileID="42" />));
}

async function click(name: string) {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }));
  });
}

function count(sent: { method: string; path: string }[], method: string, path: string) {
  return sent.filter((r) => r.method === method && r.path === path).length;
}

describe('BMCSystemCard', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the power state and the system info on mount', async () => {
    stubControlPlane(baseRoutes());
    renderCard();

    await waitFor(() => expect(screen.getByTestId('bmc-power-state').textContent).toContain('On'));
    await waitFor(() => expect(screen.getByTestId('bmc-system-info')).toBeDefined());
    const info = within(screen.getByTestId('bmc-system-info'));
    for (const text of ['Example Corp', 'X100', 'SN-0001', '2.10', '1.4.2']) {
      expect(info.getByText(text)).toBeDefined();
    }
    expect(screen.getByText('BMC system')).toBeDefined();
    expect(screen.getByText('BMC profile 42')).toBeDefined();
  });

  it('shows an off host', async () => {
    stubControlPlane({ ...baseRoutes(), [POWER]: ok({ state: 'off' }) });
    renderCard();

    await waitFor(() => expect(screen.getByTestId('bmc-power-state').textContent).toContain('Off'));
  });

  it('re-reads both on Refresh', async () => {
    const sent = stubControlPlane(baseRoutes());
    renderCard();
    await waitFor(() => expect(screen.getByTestId('bmc-system-info')).toBeDefined());
    await waitFor(() => expect((screen.getByRole('button', { name: 'Refresh' }) as HTMLButtonElement).disabled).toBe(false));

    await click('Refresh');

    await waitFor(() => {
      expect(count(sent, 'GET', '/api/v1/bmc/42/power')).toBe(2);
      expect(count(sent, 'GET', '/api/v1/bmc/42/system-info')).toBe(2);
    });
  });

  it('re-reads power when the refresh key changes and marks the old reading stale until the reply', async () => {
    // One fetch stub for the whole test (the SDK client keeps the fetch it
    // saw at mount): answers come at once until `gate` is set, then wait on it.
    const sent: { method: string; path: string }[] = [];
    let answers: Record<string, Answer> = baseRoutes();
    let gate: Promise<void> | null = null;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(input instanceof Request ? input.url : String(input));
        const method = (init?.method ?? 'GET').toUpperCase();
        sent.push({ method, path: url.pathname });
        const route = `${method} ${url.pathname}`;
        if (gate !== null) {
          await gate;
        }
        const answer = answers[route] ?? refused(404, `no route for ${route}`);
        return new Response(JSON.stringify(answer.body), {
          status: answer.status,
          headers: { 'Content-Type': 'application/json' },
        });
      })
    );
    function Harness() {
      const [key, setKey] = useState(0);
      return (
        <>
          <button type="button" onClick={() => setKey((k) => k + 1)}>
            Bump
          </button>
          <BMCSystemCard profileID="42" refreshKey={key} />
        </>
      );
    }
    render(withControlPlane(<Harness />));
    await waitFor(() => expect(screen.getByTestId('bmc-power-state').textContent).toContain('On'));
    await waitFor(() => expect(count(sent, 'GET', '/api/v1/bmc/42/power')).toBe(1));
    expect(screen.queryByTestId('bmc-power-stale')).toBeNull();

    // Hold the next replies until the test releases them.
    let release: () => void = () => {};
    gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    answers = { [POWER]: ok({ state: 'off' }), [SYSTEM_INFO]: systemInfo() };

    await click('Bump');

    await waitFor(() => expect(count(sent, 'GET', '/api/v1/bmc/42/power')).toBe(2));
    expect(screen.getByTestId('bmc-power-state').textContent).toContain('On');
    expect(screen.getByTestId('bmc-power-stale')).toBeDefined();

    await act(async () => {
      release();
    });

    await waitFor(() => expect(screen.getByTestId('bmc-power-state').textContent).toContain('Off'));
    expect(screen.queryByTestId('bmc-power-stale')).toBeNull();
  });

  it('keeps the newer reading when an older overlapping read resolves last', async () => {
    // Every request is held until the test releases it, with the answer it
    // would get at the time it was sent.
    const sent: { method: string; path: string }[] = [];
    let answers: Record<string, Answer> = baseRoutes();
    const held: { release: () => void }[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(input instanceof Request ? input.url : String(input));
        const method = (init?.method ?? 'GET').toUpperCase();
        sent.push({ method, path: url.pathname });
        const route = `${method} ${url.pathname}`;
        const answer = answers[route] ?? refused(404, `no route for ${route}`);
        await new Promise<void>((resolve) => {
          held.push({ release: resolve });
        });
        return new Response(JSON.stringify(answer.body), {
          status: answer.status,
          headers: { 'Content-Type': 'application/json' },
        });
      })
    );
    function Harness() {
      const [key, setKey] = useState(0);
      return (
        <>
          <button type="button" onClick={() => setKey((k) => k + 1)}>
            Bump
          </button>
          <BMCSystemCard profileID="42" refreshKey={key} />
        </>
      );
    }
    render(withControlPlane(<Harness />));
    // The mount read (power on) is pending.
    await waitFor(() => expect(held.length).toBe(2));

    answers = { [POWER]: ok({ state: 'off' }), [SYSTEM_INFO]: systemInfo() };
    await click('Bump');
    // The post-action read (power off) is pending too.
    await waitFor(() => expect(held.length).toBe(4));

    // The newer read resolves first.
    await act(async () => {
      held[2].release();
      held[3].release();
    });
    await waitFor(() => expect(screen.getByTestId('bmc-power-state').textContent).toContain('Off'));
    expect(screen.queryByTestId('bmc-power-stale')).toBeNull();

    // The older read resolves last and must not overwrite it.
    await act(async () => {
      held[0].release();
      held[1].release();
    });
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
    expect(screen.getByTestId('bmc-power-state').textContent).toContain('Off');
    expect(screen.queryByTestId('bmc-power-stale')).toBeNull();
  });

  it('shows an unknown profile verbatim', async () => {
    stubControlPlane({
      [POWER]: refused(404, 'bmc: profile not found: 42'),
      [SYSTEM_INFO]: refused(404, 'bmc: profile not found: 42'),
    });
    renderCard();

    await waitFor(() =>
      expect(screen.getByTestId('bmc-power-state').textContent).toContain(
        'Power state unavailable: bmc: profile not found: 42'
      )
    );
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('System info unavailable: bmc: profile not found: 42');
    expect(screen.queryByTestId('bmc-system-info')).toBeNull();
  });

  it('shows a blank field as a dash', async () => {
    stubControlPlane({ ...baseRoutes(), [SYSTEM_INFO]: systemInfo({ bios_version: '' }) });
    renderCard();

    await waitFor(() => expect(screen.getByTestId('bmc-system-info')).toBeDefined());
    const bios = within(screen.getByTestId('bmc-system-info')).getByText('BIOS');
    expect(bios.nextElementSibling?.textContent).toBe('-');
  });

  it('labels the power states', () => {
    expect(powerStateLabel('on')).toBe('On');
    expect(powerStateLabel('off')).toBe('Off');
    expect(powerStateLabel('unknown')).toBe('Unknown');
    expect(powerStateLabel('')).toBe('Unknown');
  });
});
