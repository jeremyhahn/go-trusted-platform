import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import TenantDirectoryPage from './page';

// #2067: the directory card is keyed by the authenticated principal and tenant,
// so rows read under one session never stay on screen under the next.

const auth = vi.hoisted(() => ({
  user: { id: 'system-admin' } as { id: string } | null,
  tenantId: undefined as string | undefined,
}));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => auth }));

const LIST = 'GET /api/v1/tenants';

function caps(): Answer {
  const capabilities = [LIST].map((op) => ({ op, kind: 'route', enabled: true }));
  return ok({ capabilities, total: 1, enabled: 1 });
}

describe('TenantDirectoryPage', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    auth.user = { id: 'system-admin' };
    auth.tenantId = undefined;
  });

  it('drops the system-wide rows when the session changes to a tenant session', async () => {
    const routes: Record<string, Answer> = {
      'GET /api/v1/capabilities': caps(),
      [LIST]: ok({
        tenants: [
          { id: 't1', name: 'acme', state: 'TENANT_STATE_ACTIVE' },
          { id: 't2', name: 'globex', state: 'TENANT_STATE_ACTIVE' },
        ],
        total: 2,
      }),
    };
    const sent = stubControlPlane(routes);
    const view = render(withControlPlane(<TenantDirectoryPage />));
    await screen.findByTestId('tenant-row-t2');

    // The tenant session may not list the directory.
    routes[LIST] = refused(403, 'forbidden');
    auth.user = { id: 'tenant-user' };
    auth.tenantId = 't1';
    view.rerender(withControlPlane(<TenantDirectoryPage />));

    await waitFor(() =>
      expect(sent.filter((r) => r.method === 'GET' && r.path === '/api/v1/tenants').length).toBe(2)
    );
    expect(screen.queryByTestId('tenant-row-t1')).toBeNull();
    expect(screen.queryByTestId('tenant-row-t2')).toBeNull();
  });
});
