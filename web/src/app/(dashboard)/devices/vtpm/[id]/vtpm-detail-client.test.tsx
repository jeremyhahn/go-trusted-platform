import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import VTPMDetailPage from './vtpm-detail-client';

// #2071: the vTPM detail page reads the bundle only when the server lists
// GetBundle on, validates it through a gated Validate button, and shows the
// bundle, TPM socket and NVRAM paths, each read behind its own capability.

vi.mock('next/navigation', () => ({
  useParams: () => ({ id: 'b-1' }),
  usePathname: () => '/devices/vtpm/b-1',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const GET_OP = 'GET /api/v1/vtpm/bundles/{id}';
const VALIDATE_OP = 'POST /api/v1/vtpm/bundles/{id}/validate';
const PATH_OP = 'GET /api/v1/vtpm/bundles/{id}/path';
const SOCKET_OP = 'GET /api/v1/vtpm/bundles/{id}/tpm-socket';
const NVRAM_OP = 'GET /api/v1/vtpm/bundles/{id}/nvram';
const DELETE_OP = 'DELETE /api/v1/vtpm/bundles/{id}';
const VTPM_OPS = [GET_OP, VALIDATE_OP, PATH_OP, SOCKET_OP, NVRAM_OP, DELETE_OP] as const;

const BUNDLE = '/api/v1/vtpm/bundles/b-1';

function caps(off: string[] = []): Answer {
  const capabilities = VTPM_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: `not-configured: ${op}` }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function routes(off: string[] = []): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': caps(off),
    [`GET ${BUNDLE}`]: ok({
      id: 'b-1',
      name: 'bundle-one',
      state: 'active',
      vmId: 'vm-1',
      vmName: 'web-1',
      pcrProfile: 'default',
      createdAt: '2026-11-01T00:00:00Z',
      pcrValues: [],
      sealedData: [],
      migrations: [],
    }),
    [`POST ${BUNDLE}/validate`]: ok({ status: { code: 0, message: 'ok' }, valid: false, errors: ['nvram missing'] }),
    [`GET ${BUNDLE}/path`]: ok({ path: '/var/lib/vtpm/b-1' }),
    [`GET ${BUNDLE}/tpm-socket`]: ok({ path: '/run/vtpm/b-1.sock' }),
    [`GET ${BUNDLE}/nvram`]: ok({ path: '/var/lib/vtpm/b-1/nvram' }),
  };
}

async function renderPage() {
  render(withControlPlane(<VTPMDetailPage />));
  await screen.findByRole('heading', { level: 1, name: 'bundle-one' });
}

describe('VTPMDetailPage GetBundle gate', () => {
  it('sends no bundle read when GetBundle is off and shows its reason', async () => {
    const sent = stubControlPlane(routes([GET_OP]));
    render(withControlPlane(<VTPMDetailPage />));

    expect(await screen.findByText(`not-configured: ${GET_OP}`)).toBeDefined();
    expect(sent.some((r) => r.method === 'GET' && r.path === BUNDLE)).toBe(false);
    expect(screen.queryAllByTestId('toast').some((t) => t.getAttribute('data-variant') === 'destructive')).toBe(false);
  });

  it('reads the bundle when GetBundle is on', async () => {
    const sent = stubControlPlane(routes());
    await renderPage();
    expect(sent.some((r) => r.method === 'GET' && r.path === BUNDLE)).toBe(true);
  });
});

describe('VTPMDetailPage server bundle shape', () => {
  it('renders the REST BundleResponse (id, mode, createdAt) without the detail fields', async () => {
    const r = routes();
    r[`GET ${BUNDLE}`] = ok({ id: 'b-1', mode: 'persistent', createdAt: '2026-11-01T00:00:00Z' });
    stubControlPlane(r);
    render(withControlPlane(<VTPMDetailPage />));

    expect(await screen.findByRole('heading', { level: 1, name: 'b-1' })).toBeDefined();
    expect(screen.getByText('No sealed data found')).toBeDefined();
    expect(screen.getByRole('button', { name: 'Validate' })).toBeDefined();
  });
});

describe('VTPMDetailPage Validate', () => {
  it('sends POST /vtpm/bundles/{id}/validate and shows valid and errors', async () => {
    const sent = stubControlPlane(routes());
    await renderPage();

    const button = screen.getByRole('button', { name: 'Validate' });
    expect(button.getAttribute('data-capability-op')).toBe(VALIDATE_OP);
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    await act(async () => {
      fireEvent.click(button);
    });

    expect(sent).toContainEqual({ method: 'POST', path: `${BUNDLE}/validate`, body: {} });
    const result = await screen.findByTestId('vtpm-validate-result');
    expect(result.textContent).toContain('invalid');
    expect(result.textContent).toContain('nvram missing');
  });

  it('shows valid with no errors when the server reports the bundle valid', async () => {
    stubControlPlane({
      ...routes(),
      [`POST ${BUNDLE}/validate`]: ok({ status: { code: 0, message: 'ok' }, valid: true, errors: [] }),
    });
    await renderPage();

    const button = screen.getByRole('button', { name: 'Validate' });
    await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
    await act(async () => {
      fireEvent.click(button);
    });

    const result = await screen.findByTestId('vtpm-validate-result');
    expect(result.textContent).toContain('valid');
    expect(result.textContent).not.toContain('invalid');
    expect(result.querySelectorAll('li')).toHaveLength(0);
  });

  it('holds Validate disabled when its op is off', async () => {
    stubControlPlane(routes([VALIDATE_OP]));
    await renderPage();
    const button = screen.getByRole('button', { name: 'Validate' }) as HTMLButtonElement;
    await waitFor(() => expect(button.getAttribute('data-capability-enabled')).toBe('false'));
    expect(button.disabled).toBe(true);
  });
});

describe('VTPMDetailPage Paths card', () => {
  it('shows the bundle, TPM socket and NVRAM paths', async () => {
    stubControlPlane(routes());
    await renderPage();

    await waitFor(() => {
      expect(screen.getByTestId('vtpm-path-bundle').textContent).toContain('/var/lib/vtpm/b-1');
      expect(screen.getByTestId('vtpm-path-tpm-socket').textContent).toContain('/run/vtpm/b-1.sock');
      expect(screen.getByTestId('vtpm-path-nvram').textContent).toContain('/var/lib/vtpm/b-1/nvram');
    });
  });

  it.each([
    [PATH_OP, '/path', 'vtpm-path-bundle'],
    [SOCKET_OP, '/tpm-socket', 'vtpm-path-tpm-socket'],
    [NVRAM_OP, '/nvram', 'vtpm-path-nvram'],
  ])('skips %s when off and shows its reason', async (op, suffix, testId) => {
    const sent = stubControlPlane(routes([op]));
    await renderPage();

    await waitFor(() => expect(screen.getByTestId(testId).textContent).toContain(`not-configured: ${op}`));
    // The other two paths still load.
    await waitFor(() => {
      for (const other of ['/path', '/tpm-socket', '/nvram'].filter((s) => s !== suffix)) {
        expect(sent.some((r) => r.path === `${BUNDLE}${other}`)).toBe(true);
      }
    });
    expect(sent.some((r) => r.path === `${BUNDLE}${suffix}`)).toBe(false);
  });

  // Codex P1 (#2527): the SDK resolves a failed read with success:false and an
  // error instead of throwing, so the row must show the server's reason.
  const PATH_ROWS: Array<[string, string, string]> = [
    ['/path', 'vtpm-path-bundle', '/var/lib/vtpm/b-1'],
    ['/tpm-socket', 'vtpm-path-tpm-socket', '/run/vtpm/b-1.sock'],
    ['/nvram', 'vtpm-path-nvram', '/var/lib/vtpm/b-1/nvram'],
  ];

  it.each(PATH_ROWS.map(([suffix, testId]) => [suffix, testId]))(
    'shows the server refusal when %s fails and no blank path',
    async (suffix, testId) => {
      stubControlPlane({ ...routes(), [`GET ${BUNDLE}${suffix}`]: refused(403, 'vtpm path read refused') });
      await renderPage();

      await waitFor(() => expect(screen.getByTestId(testId).textContent).toContain('vtpm path read refused'));
      expect(screen.getByTestId(testId).textContent).not.toContain('…');
      await waitFor(() => {
        for (const [otherSuffix, otherId, otherPath] of PATH_ROWS) {
          if (otherSuffix === suffix) continue;
          expect(screen.getByTestId(otherId).textContent).toContain(otherPath);
        }
      });
    },
  );

  it('shows a read failure when the path payload has no path', async () => {
    stubControlPlane({ ...routes(), [`GET ${BUNDLE}/path`]: ok({}) });
    await renderPage();

    await waitFor(() => expect(screen.getByTestId('vtpm-path-bundle').textContent).toContain('No path returned'));
  });
});
