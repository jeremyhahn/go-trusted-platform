import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane } from '@/test/control-plane-fetch';
import TenantBarrierPage from './page';

// #2067: a tenant switch remounts the page's cards, so a DEK rotate dialog
// opened for one tenant can never confirm a rotate of the next.

const auth = vi.hoisted(() => ({ tenantId: 't1' }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => auth }));

const STATUS = 'GET /api/v1/tenants/{id}/dek';
const ROTATE = 'POST /api/v1/tenants/{id}/dek/rotate';

function dek(tenantId: string) {
  return ok({ dekStatus: { tenantId, version: 1, algorithm: 'AES-256-GCM', status: 'active' } });
}

describe('TenantBarrierPage', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    auth.tenantId = 't1';
  });

  it('closes an open DEK rotate dialog when the tenant changes', async () => {
    const capabilities = [STATUS, ROTATE].map((op) => ({ op, kind: 'route', enabled: true }));
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': ok({ capabilities, total: 2, enabled: 2 }),
      'GET /api/v1/tenants/t1/dek': dek('t1'),
      'GET /api/v1/tenants/t2/dek': dek('t2'),
    });
    const view = render(withControlPlane(<TenantBarrierPage />));

    const rotate = screen.getByRole('button', { name: 'Rotate DEK' });
    await waitFor(() => expect((rotate as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(rotate);
    await screen.findByText('Rotate the tenant DEK?');

    auth.tenantId = 't2';
    view.rerender(withControlPlane(<TenantBarrierPage />));

    await waitFor(() => expect(screen.queryByText('Rotate the tenant DEK?')).toBeNull());
    await waitFor(() =>
      expect(sent).toContainEqual(expect.objectContaining({ method: 'GET', path: '/api/v1/tenants/t2/dek' }))
    );
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });
});
