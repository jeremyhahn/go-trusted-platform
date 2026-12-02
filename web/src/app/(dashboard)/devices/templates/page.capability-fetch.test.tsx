// #2033 (PR #2540 Codex P1): the device templates list page must not ask the
// server for the template list while the list op is off. The real SDK hook
// runs against a fetch mock inside a PlatformProvider, so the test counts the
// requests the page actually sends.
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { PlatformClient, PlatformProvider } from 'trusted-platform-sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import DeviceTemplatesPage from './page';

const router = vi.hoisted(() => ({ push: vi.fn(), back: vi.fn() }));
vi.mock('next/navigation', () => ({
  usePathname: () => '/devices/templates',
  useRouter: () => router,
}));

const LIST_OP = 'GET /api/v1/device/templates';
const OPS = [
  LIST_OP,
  'POST /api/v1/device/templates',
  'PUT /api/v1/device/templates/{id:[0-9]+}',
  'DELETE /api/v1/device/templates/{id:[0-9]+}',
];
const reason = 'not-configured: device';

const template = {
  id: 7,
  name: 'tmpl-one',
  description: 'first template',
  role: 'server',
  config: {},
  match_rules: [],
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
};

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function ok(payload: unknown): Response {
  return jsonResponse(200, { code: 200, error: '', success: true, payload });
}

function caps(off: string[]): Response {
  const capabilities = OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function routes(off: string[]) {
  return (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const key = `${init?.method ?? 'GET'} ${url.pathname}`;
    switch (key) {
      case 'GET /api/v1/capabilities':
        return Promise.resolve(caps(off));
      case 'GET /api/v1/device/templates':
        return Promise.resolve(ok({ templates: [template], pagination: { total: 1 } }));
      default:
        return Promise.resolve(jsonResponse(404, { code: 404, error: `no route ${key}`, success: false }));
    }
  };
}

describe('DeviceTemplatesPage list fetch follows its capability', () => {
  const fetchMock = vi.fn<typeof fetch>();

  function renderPage(off: string[]) {
    fetchMock.mockImplementation(routes(off));
    const client = new PlatformClient({
      baseUrl: 'https://platform.test/api',
      fetch: fetchMock,
      retry: { maxRetries: 0 },
    });
    return render(
      <PlatformProvider client={client}>
        <DeviceTemplatesPage />
      </PlatformProvider>,
    );
  }

  function callsTo(method: string, path: string) {
    return fetchMock.mock.calls.filter(([input, init]) => {
      return (init?.method ?? 'GET') === method && new URL(String(input)).pathname === path;
    });
  }

  beforeEach(() => {
    fetchMock.mockReset();
    router.push.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it('does not request the template list while its op is off', async () => {
    renderPage([LIST_OP]);
    await waitFor(() => expect(callsTo('GET', '/api/v1/capabilities').length).toBeGreaterThan(0));
    const card = await screen.findByTestId('templates-not-enabled');
    expect(card.textContent).toContain(reason);
    expect(callsTo('GET', '/api/v1/device/templates')).toHaveLength(0);
    expect(screen.queryByText('tmpl-one')).toBeNull();
  });

  it('requests the template list once the op is on', async () => {
    renderPage([]);
    await screen.findByText('tmpl-one');
    expect(callsTo('GET', '/api/v1/device/templates')).toHaveLength(1);
    expect(screen.queryByTestId('templates-not-enabled')).toBeNull();
  });
});
