import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import DeviceVerdictsPage from './page';

// #2038: the device verdicts page polls PollDeviceVerdicts
// (GET /api/v1/attestation/verdicts) through the real SDK client on
// client.attestation, only when the server offers the route, and each
// further poll continues from the cursor of the previous answer.

vi.mock('next/navigation', () => ({
  useParams: () => ({}),
  usePathname: () => '/attestation/verdicts',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const OP = 'GET /api/v1/attestation/verdicts';

// The server's capabilities listing: the verdict poll op, off when off is set.
function caps(off = false): Answer {
  const capabilities = [
    off ? { op: OP, kind: 'route', enabled: false, reason: 'not-configured: attestation' } : { op: OP, kind: 'route', enabled: true },
  ];
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function count(sent: { method: string; path: string }[], method: string, path: string) {
  return sent.filter((r) => r.method === method && r.path === path).length;
}

// The URLs of every verdict poll the stubbed fetch received, in order.
function pollUrls(): URL[] {
  return vi
    .mocked(fetch)
    .mock.calls.map(([input]) => new URL(input instanceof Request ? input.url : String(input)))
    .filter((u) => u.pathname === '/api/v1/attestation/verdicts');
}

function verdict(eventId: string, serial: string, passed: boolean, cryptographic: boolean, reason: string) {
  return {
    eventId,
    recordedAt: '2026-11-01T00:00:00Z',
    deviceId: eventId,
    tenantId: 't1',
    hostId: 'h1',
    serial,
    passed,
    cryptographic,
    reason,
  };
}

describe('DeviceVerdictsPage', () => {
  it('lists the verdicts the first poll answers', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      [OP]: ok({
        cursor: 'c1',
        verdicts: [
          { eventId: 'e1', recordedAt: '2026-11-01T00:00:00Z', deviceId: '7', tenantId: 't1', hostId: 'h1', serial: 'SN-1', passed: true, cryptographic: false, reason: '' },
          { eventId: 'e2', recordedAt: '2026-11-01T00:01:00Z', deviceId: '8', tenantId: 't1', hostId: 'h1', serial: 'SN-2', passed: false, cryptographic: true, reason: 'pcr mismatch' },
        ],
      }),
    });
    render(withControlPlane(<DeviceVerdictsPage />));

    const first = (await screen.findByText('SN-1')).closest('tr') as HTMLElement;
    expect(first.textContent).toContain('Passed');
    const second = screen.getByText('SN-2').closest('tr') as HTMLElement;
    expect(second.textContent).toContain('Failed');
    expect(second.textContent).toContain('Compromise');
    expect(second.textContent).toContain('pcr mismatch');
    expect(screen.getByTestId('verdicts-table')).toBeTruthy();
    expect(screen.getByTestId('verdict-e1').textContent).toContain('SN-1');
    expect(screen.getByTestId('verdict-e2').textContent).toContain('SN-2');
  });

  it('appends the next poll from the previous cursor', async () => {
    const routes: Record<string, Answer> = {
      'GET /api/v1/capabilities': caps(),
      [OP]: ok({ cursor: 'c1', verdicts: [verdict('e1', 'SN-1', true, false, '')] }),
    };
    stubControlPlane(routes);
    render(withControlPlane(<DeviceVerdictsPage />));

    expect(await screen.findByText('SN-1')).toBeTruthy();
    routes[OP] = ok({ cursor: 'c2', verdicts: [verdict('e3', 'SN-3', false, false, 'stale quote')] });
    fireEvent.click(screen.getByRole('button', { name: 'Check for new verdicts' }));

    expect(await screen.findByText('SN-3')).toBeTruthy();
    expect(screen.getByText('SN-1')).toBeTruthy();
    const urls = pollUrls();
    expect(urls.length).toBe(2);
    expect(urls[1].searchParams.get('cursor')).toBe('c1');
    expect(urls[1].searchParams.get('wait_ms')).toBe('0');
  });

  it('shows a not-enabled card and sends no poll when the server does not offer the route', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(true),
      [OP]: ok({ cursor: 'c1', verdicts: [] }),
    });
    render(withControlPlane(<DeviceVerdictsPage />));

    expect((await screen.findByTestId('verdicts-not-enabled')).textContent).toContain('not-configured: attestation');
    expect(count(sent, 'GET', '/api/v1/attestation/verdicts')).toBe(0);
    const button = screen.getByRole('button', { name: 'Check for new verdicts' });
    await waitFor(() => expect(button.getAttribute('data-capability-enabled')).toBe('false'));
    expect(button.getAttribute('data-capability-op')).toBe(OP);
  });

  it('shows the server refusal', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      // 400, not the server's 503: the SDK retries 5xx with backoff (retryableStatuses).
      [OP]: refused(400, 'no verdict poller'),
    });
    render(withControlPlane(<DeviceVerdictsPage />));

    const card = await screen.findByTestId('verdicts-error');
    expect(card.textContent).toContain('no verdict poller');
    expect(screen.queryByRole('button', { name: 'Resynchronize' })).toBeNull();
  });

  it('offers Resynchronize when the server has dropped the cursor, and restarts from a new head cursor', async () => {
    // ErrMissedVerdicts is ResourceExhausted, HTTP 429; the SDK retries 429 with backoff first.
    const routes: Record<string, Answer> = {
      'GET /api/v1/capabilities': caps(),
      [OP]: ok({ cursor: 'c1', verdicts: [verdict('e1', 'SN-1', true, false, '')] }),
    };
    stubControlPlane(routes);
    render(withControlPlane(<DeviceVerdictsPage />));

    expect(await screen.findByText('SN-1')).toBeTruthy();
    routes[OP] = refused(429, 'attestation: the device verdict follower fell behind and missed verdicts');
    fireEvent.click(screen.getByRole('button', { name: 'Check for new verdicts' }));

    const missed = await screen.findByTestId('verdicts-missed', {}, { timeout: 15000 });
    expect(missed.textContent).toContain('missed');
    const resync = await screen.findByRole('button', { name: 'Resynchronize' });
    const link = screen.getByRole('link', { name: 'Device reports' });
    expect(link.getAttribute('href')).toBe('/devices');
    expect(screen.getByText('SN-1')).toBeTruthy();
    expect(screen.queryByTestId('verdicts-error')).toBeNull();

    routes[OP] = ok({ cursor: 'h1', verdicts: [] });
    await waitFor(() => expect((resync as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(resync);
    const gap = await screen.findByTestId('verdicts-gap', {}, { timeout: 15000 });
    expect(gap.textContent).toContain('verdicts recorded before this point may be missing from this list');
    let urls = pollUrls();
    expect(urls[urls.length - 1].searchParams.get('cursor')).toBeNull();
    expect(screen.queryByTestId('verdicts-missed')).toBeNull();
    expect(screen.getByText('SN-1')).toBeTruthy();

    routes[OP] = ok({ cursor: 'h2', verdicts: [verdict('e9', 'SN-9', true, false, '')] });
    const check = screen.getByRole('button', { name: 'Check for new verdicts' });
    await waitFor(() => expect((check as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(check);
    expect(await screen.findByText('SN-9')).toBeTruthy();
    urls = pollUrls();
    expect(urls[urls.length - 1].searchParams.get('cursor')).toBe('h1');
  }, 20000);

  // docs/attestation/architecture.md: the console renders the baseline
  // provenance beside every verdict, so a TOFU pass never looks identical to
  // a signed-manifest pass.
  it('shows the baseline provenance beside each verdict', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      [OP]: ok({
        cursor: 'c1',
        verdicts: [
          { ...verdict('tofu', 'SN-T', true, false, ''), baselineSource: 'tofu' },
          { ...verdict('signed', 'SN-S', true, false, ''), baselineSource: 'signed' },
          verdict('unknown', 'SN-U', true, false, ''),
        ],
      }),
    });
    render(withControlPlane(<DeviceVerdictsPage />));

    await screen.findByText('SN-T');
    const tofu = screen.getByTestId('verdict-tofu').textContent;
    expect(tofu).toContain('TOFU baseline');
    expect(tofu).not.toContain('Signed baseline');
    const signed = screen.getByTestId('verdict-signed').textContent;
    expect(signed).toContain('Signed baseline');
    expect(signed).not.toContain('TOFU baseline');
    expect(screen.getByTestId('verdict-unknown').textContent).toContain('Baseline unknown');
  });
});

// attestation.spec.ts (real server): the verdicts page reads the caller
// policy (GET /api/v1/attestation/callers) beside the verdicts and shows it
// in the caller-policy card; the verdict list sits in the device-verdicts
// card and says "No verdicts yet." when the server answers none.
describe('DeviceVerdictsPage caller policy', () => {
  const CALLERS = 'GET /api/v1/attestation/callers';

  function bothCaps(): Answer {
    const capabilities = [
      { op: OP, kind: 'route', enabled: true },
      { op: CALLERS, kind: 'route', enabled: true },
    ];
    return ok({ capabilities, total: capabilities.length, enabled: capabilities.length });
  }

  it('loads the caller policy and the verdicts on mount and shows both cards', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': bothCaps(),
      [CALLERS]: ok({ strategy: 'allowlist', identities: [], list_valid: true, anchors_configured: false, attested_peers_available: false, admits_nobody: false }),
      [OP]: ok({ cursor: 'c1', verdicts: [] }),
    });
    render(withControlPlane(<DeviceVerdictsPage />));

    const policy = await screen.findByTestId('caller-policy');
    await waitFor(() => expect(policy.textContent).toContain('allowlist'));
    const card = screen.getByTestId('device-verdicts');
    await waitFor(() => expect(card.textContent).toContain('No verdicts yet.'));
    expect(count(sent, 'GET', '/api/v1/attestation/callers')).toBe(1);
    expect(count(sent, 'GET', '/api/v1/attestation/verdicts')).toBe(1);
  });

  it('sends no caller policy read when the server does not offer it', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      [OP]: ok({ cursor: 'c1', verdicts: [] }),
    });
    render(withControlPlane(<DeviceVerdictsPage />));

    expect(await screen.findByTestId('caller-policy-not-enabled')).toBeTruthy();
    expect(screen.queryByTestId('caller-policy')).toBeNull();
    expect(count(sent, 'GET', '/api/v1/attestation/callers')).toBe(0);
  });
});
