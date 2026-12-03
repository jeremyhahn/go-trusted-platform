import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import { PlatformClient, PlatformProvider } from 'trusted-platform-sdk';
import APIGatewayPage from './page';

// The gateway page drives the real SDK client through the stubbed fetch
// (#2051): it lists the BGP peers, announces and withdraws prefixes
// (withdraw after confirm), and lists, allocates and releases IPs in the
// pool the operator picks (release after confirm). Every control is gated
// on the server's capabilities listing, and a read whose op is off is not
// fetched.

vi.mock('@/components/features/networking/gateway-snapshot-detail', () => ({
  GatewaySnapshotDetail: () => null,
}));

const PEERS = 'GET /api/v1/gateway/bgp/peers';
const ANNOUNCE = 'POST /api/v1/gateway/bgp/prefixes';
const WITHDRAW = 'DELETE /api/v1/gateway/bgp/prefixes';
const ALLOCATIONS = 'GET /api/v1/gateway/ipam/allocations';
const ALLOCATE = 'POST /api/v1/gateway/ipam/allocations';
const RELEASE = 'DELETE /api/v1/gateway/ipam/allocations';
const CAPS = 'GET /api/v1/capabilities';

const OPS = [PEERS, ANNOUNCE, WITHDRAW, ALLOCATIONS, ALLOCATE, RELEASE];
const REASON = 'not-configured: gateway';

function caps(off: string[] = []): Answer {
  const capabilities = OPS.map((op) =>
    off.includes(op) ? { op, kind: 'route', enabled: false, reason: REASON } : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const operationOK = ok({ status: { success: true, message: 'ok' } });

function routes(off: string[] = []): Record<string, Answer> {
  return {
    [CAPS]: caps(off),
    'GET /api/v1/gateway/state': ok({ gateways: [] }),
    'GET /api/v1/gateway/status': ok({ status: { id: 'gw', healthy: true, uptimeSeconds: 7200 } }),
    'GET /api/v1/gateway/bgp/status': ok({
      status: { localAsn: 65001, routerId: '192.0.2.1', peerCount: 1, establishedPeers: 1, prefixesAnnounced: 1 },
    }),
    'GET /api/v1/gateway/bgp/prefixes': ok({
      prefixes: [{ prefix: '198.51.100.0/24', nextHop: '192.0.2.1', announcedAt: '2026-11-01T00:00:00Z' }],
    }),
    'GET /api/v1/gateway/ipam/pools': ok({
      pools: [
        { id: 'pool-a', cidr: '10.0.0.0/24', total: 254, allocated: 1, available: 253 },
        { id: 'pool-b', cidr: '10.1.0.0/24', total: 254, allocated: 0, available: 254 },
      ],
    }),
    [PEERS]: ok({
      peers: [{ address: '192.0.2.2', asn: 65002, state: 'Established', prefixesReceived: 3, prefixesSent: 1 }],
    }),
    [ALLOCATIONS]: ok({
      allocations: [{ ip: '10.0.0.5', poolId: 'pool-a', hostname: 'web-1', allocatedAt: '2026-11-01T00:00:00Z' }],
    }),
    [ANNOUNCE]: operationOK,
    [WITHDRAW]: operationOK,
    [ALLOCATE]: ok({ status: { success: true, message: 'ok' }, allocation: { ip: '10.0.0.6', poolId: 'pool-a' } }),
    [RELEASE]: operationOK,
  };
}

// urls lists "METHOD url" for every request the SDK sent, query included.
function urls(): string[] {
  const calls = (fetch as unknown as { mock: { calls: [RequestInfo | URL, RequestInit | undefined][] } }).mock.calls;
  return calls.map(([input, init]) => {
    const url = new URL(input instanceof Request ? input.url : String(input), 'https://control-plane.test');
    return `${(init?.method ?? 'GET').toUpperCase()} ${url.pathname}${url.search}`;
  });
}

function renderPage() {
  render(withControlPlane(<APIGatewayPage />));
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

describe('APIGatewayPage BGP peers and IP allocations', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('lists the BGP peers from GET /gateway/bgp/peers', async () => {
    stubControlPlane(routes());
    renderPage();

    const table = await screen.findByTestId('bgp-peers-table');
    await waitFor(() => expect(table.textContent).toContain('192.0.2.2'));
    expect(table.textContent).toContain('65002');
    expect(table.textContent).toContain('Established');
  });

  it('announces a prefix through POST /gateway/bgp/prefixes and reads the list again', async () => {
    const sent = stubControlPlane(routes());
    renderPage();

    // The page holds its local controls until the first status answer.
    fireEvent.change(await screen.findByLabelText('Prefix (CIDR)'), { target: { value: '203.0.113.0/24' } });
    fireEvent.change(screen.getByLabelText('Next hop (optional)'), { target: { value: '192.0.2.1' } });
    await waitEnabled('Announce prefix');
    const before = sent.filter((r) => r.method === 'GET' && r.path === '/api/v1/gateway/bgp/prefixes').length;
    await click('Announce prefix');

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/gateway/bgp/prefixes',
        body: { prefix: '203.0.113.0/24', nextHop: '192.0.2.1' },
      }),
    );
    await waitFor(() =>
      expect(sent.filter((r) => r.method === 'GET' && r.path === '/api/v1/gateway/bgp/prefixes').length).toBeGreaterThan(
        before,
      ),
    );
  });

  it('says the BGP speaker is not configured and offers no announce or withdraw when the peers read answers the typed 503', async () => {
    const notConfigured: Answer = {
      status: 503,
      body: {
        code: 503,
        success: false,
        error: 'BGP speaker not configured on this node',
        reason: 'SERVICE_NOT_CONFIGURED',
        service: 'gateway',
      },
    };
    const sent = stubControlPlane({
      ...routes(),
      [PEERS]: notConfigured,
      'GET /api/v1/gateway/bgp/prefixes': notConfigured,
      'GET /api/v1/gateway/bgp/status': notConfigured,
    });
    // The SDK retries a GET 503 with backoff; the typed not-configured
    // answer is final, so this client does not retry.
    const client = new PlatformClient({ baseUrl: 'https://control-plane.test/api', retry: { maxRetries: 0 } });
    render(
      <PlatformProvider client={client}>
        <APIGatewayPage />
      </PlatformProvider>,
    );

    expect((await screen.findByTestId('bgp-not-configured')).textContent).toContain(
      'BGP speaker not configured on this platform; peers, announce and withdraw are unavailable.',
    );
    expect(screen.queryByTestId('bgp-peers-error')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Announce prefix' })).toBeNull();
    expect(screen.queryByRole('button', { name: /^Withdraw/ })).toBeNull();
    expect(
      sent.filter(
        (r) => (r.method === 'POST' || r.method === 'DELETE') && r.path === '/api/v1/gateway/bgp/prefixes',
      ),
    ).toEqual([]);
  });

  it('withdraws an announced prefix only after confirm', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    stubControlPlane(routes());
    renderPage();

    const name = 'Withdraw 198.51.100.0/24';
    await screen.findByRole('button', { name });
    await waitEnabled(name);
    await click(name);
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(urls().some((u) => u.startsWith('DELETE /api/v1/gateway/bgp/prefixes'))).toBe(false);

    confirm.mockReturnValue(true);
    await click(name);
    await waitFor(() =>
      expect(urls()).toContain('DELETE /api/v1/gateway/bgp/prefixes?prefix=198.51.100.0%2F24'),
    );
  });

  it('lists the allocations of the picked pool', async () => {
    stubControlPlane(routes());
    renderPage();

    const table = await screen.findByTestId('ip-allocations-table');
    await waitFor(() => expect(table.textContent).toContain('10.0.0.5'));
    expect(table.textContent).toContain('web-1');
    expect(urls()).toContain('GET /api/v1/gateway/ipam/allocations?poolId=pool-a');

    fireEvent.change(screen.getByLabelText('Pool'), { target: { value: 'pool-b' } });
    await waitFor(() => expect(urls()).toContain('GET /api/v1/gateway/ipam/allocations?poolId=pool-b'));
  });

  it('allocates an IP with the device ID the operator enters', async () => {
    const sent = stubControlPlane(routes());
    renderPage();

    await screen.findByTestId('ip-allocations-table');
    await waitEnabled('Allocate IP');
    expect((screen.getByRole('button', { name: 'Allocate IP' }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText('Device ID'), { target: { value: 'dev-7' } });
    fireEvent.change(screen.getByLabelText('Hostname (optional)'), { target: { value: 'db-1' } });
    await waitFor(() =>
      expect((screen.getByRole('button', { name: 'Allocate IP' }) as HTMLButtonElement).disabled).toBe(false),
    );
    await click('Allocate IP');

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/gateway/ipam/allocations',
        body: { poolId: 'pool-a', deviceId: 'dev-7', hostname: 'db-1' },
      }),
    );
  });

  it("shows a pool's allocations only after that pool answers and drops a late answer from the old pool", async () => {
    stubControlPlane(routes());
    const stubbed = fetch as unknown as (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
    let releasePoolA: () => void = () => {};
    const poolAHeld = new Promise<void>((resolve) => {
      releasePoolA = resolve;
    });
    const respond = (answer: Answer) =>
      new Response(JSON.stringify(answer.body), {
        status: answer.status,
        headers: { 'Content-Type': 'application/json' },
      });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input);
        if (url.includes('/gateway/ipam/allocations') && url.includes('poolId=pool-a') && (init?.method ?? 'GET') === 'GET') {
          await poolAHeld;
          return respond(routes()[ALLOCATIONS]);
        }
        if (url.includes('/gateway/ipam/allocations') && url.includes('poolId=pool-b') && (init?.method ?? 'GET') === 'GET') {
          return respond(ok({ allocations: [{ ip: '10.1.0.9', poolId: 'pool-b' }] }));
        }
        return stubbed(input, init);
      }),
    );
    renderPage();

    await waitFor(() => expect(urls()).toContain('GET /api/v1/gateway/ipam/allocations?poolId=pool-a'));
    fireEvent.change(screen.getByLabelText('Pool'), { target: { value: 'pool-b' } });
    const table = await screen.findByTestId('ip-allocations-table');
    await waitFor(() => expect(table.textContent).toContain('10.1.0.9'));

    await act(async () => {
      releasePoolA();
      await poolAHeld;
    });
    await waitFor(() => expect(screen.getByTestId('ip-allocations-table').textContent).toContain('10.1.0.9'));
    expect(screen.queryByRole('button', { name: 'Release 10.0.0.5' })).toBeNull();
  });

  it('lists every announced prefix with a Withdraw button', async () => {
    const all = routes();
    all['GET /api/v1/gateway/bgp/prefixes'] = ok({
      prefixes: [0, 1, 2, 3, 4, 5, 6].map((n) => ({ prefix: `198.51.${100 + n}.0/24`, nextHop: '192.0.2.1' })),
    });
    stubControlPlane(all);
    renderPage();

    await screen.findByRole('button', { name: 'Withdraw 198.51.106.0/24' });
    expect(screen.getAllByRole('button', { name: /^Withdraw / })).toHaveLength(7);
  });

  it('releases an IP only after confirm', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    stubControlPlane(routes());
    renderPage();

    const name = 'Release 10.0.0.5';
    await screen.findByRole('button', { name });
    await waitEnabled(name);
    await click(name);
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(urls().some((u) => u.startsWith('DELETE /api/v1/gateway/ipam/allocations'))).toBe(false);

    confirm.mockReturnValue(true);
    await click(name);
    await waitFor(() => expect(urls()).toContain('DELETE /api/v1/gateway/ipam/allocations?ip=10.0.0.5'));
  });

  it('withholds every control and read the server does not offer', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    stubControlPlane(routes(OPS));
    renderPage();

    // The page holds its local controls until the first status answer.
    fireEvent.change(await screen.findByLabelText('Prefix (CIDR)'), { target: { value: '203.0.113.0/24' } });
    for (const name of ['Announce prefix', 'Withdraw 198.51.100.0/24', 'Allocate IP']) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe(REASON);
        expect(button.disabled).toBe(true);
      });
      await click(name);
    }

    expect((await screen.findByTestId('bgp-peers-withheld')).textContent).toContain(REASON);
    expect((await screen.findByTestId('ip-allocations-withheld')).textContent).toContain(REASON);
    expect(confirm).not.toHaveBeenCalled();
    const writesOrGatedReads = urls().filter(
      (u) =>
        u.startsWith('GET /api/v1/gateway/bgp/peers') ||
        u.startsWith('POST /api/v1/gateway/bgp/prefixes') ||
        u.startsWith('DELETE ') ||
        u.includes('/api/v1/gateway/ipam/allocations'),
    );
    expect(writesOrGatedReads).toEqual([]);
  });

  it('Refresh reads the BGP peers and the allocations again and shows the new answers', async () => {
    const all = routes();
    stubControlPlane(all);
    renderPage();

    await waitFor(() => expect(screen.getByTestId('bgp-peers-table').textContent).toContain('Established'));
    await waitFor(() => expect(screen.getByTestId('ip-allocations-table').textContent).toContain('10.0.0.5'));

    all[PEERS] = ok({
      peers: [{ address: '192.0.2.2', asn: 65002, state: 'Idle', prefixesReceived: 0, prefixesSent: 0 }],
    });
    all[ALLOCATIONS] = ok({
      allocations: [{ ip: '10.0.0.7', poolId: 'pool-a', hostname: 'web-2', allocatedAt: '2026-11-02T00:00:00Z' }],
    });

    // The Refresh button has no accessible name: it is the first button.
    const refresh = screen.getAllByRole('button')[0] as HTMLButtonElement;
    await waitFor(() => expect(refresh.disabled).toBe(false));
    await act(async () => {
      fireEvent.click(refresh);
    });

    await waitFor(() => expect(screen.getByTestId('bgp-peers-table').textContent).toContain('Idle'));
    await waitFor(() => {
      const text = screen.getByTestId('ip-allocations-table').textContent;
      expect(text).toContain('10.0.0.7');
      expect(text).not.toContain('10.0.0.5');
    });
  });
});
