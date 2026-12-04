import { cleanup, renderHook } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane } from '@/test/control-plane-fetch';
import { useTenantBarrier } from './use-tenant-barrier';

// #2067: useTenantBarrier reads and drives a tenant's barrier on the server's tenant paths.

function renderBarrier() {
  return renderHook(() => useTenantBarrier(), {
    wrapper: ({ children }: { children: ReactNode }) => withControlPlane(children),
  }).result.current;
}

describe('useTenantBarrier', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('reads the status on the tenant path, escaping the id', async () => {
    const barrierStatus = { tenantId: 't/1', sealed: true, initialized: true, strategy: 'shamir' };
    const sent = stubControlPlane({
      'GET /api/v1/tenants/t%2F1/barrier': ok({ barrierStatus }),
    });

    const res = await renderBarrier().getStatus('t/1');

    expect(sent).toContainEqual({ method: 'GET', path: '/api/v1/tenants/t%2F1/barrier', body: undefined });
    expect(res.success).toBe(true);
    expect(res.data?.barrierStatus).toEqual(barrierStatus);
  });

  it('initializes with the operator passphrase', async () => {
    const sent = stubControlPlane({
      'POST /api/v1/tenants/t1/barrier/init': ok({ status: { code: 0 } }),
    });

    const res = await renderBarrier().init('t1', 'pw');

    expect(res.success).toBe(true);
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/tenants/t1/barrier/init', body: { passphrase: 'pw' } });
  });

  it('unseals with the passphrase UTF-8 bytes, base64-encoded for the bytes key field', async () => {
    const sent = stubControlPlane({
      'POST /api/v1/tenants/t1/barrier/unseal': ok({ status: { code: 0 } }),
    });

    const ascii = await renderBarrier().unseal('t1', 'key');
    const utf8 = await renderBarrier().unseal('t1', 'pässwörd ✓');

    expect(ascii.success).toBe(true);
    expect(utf8.success).toBe(true);
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/tenants/t1/barrier/unseal', body: { key: 'a2V5' } });
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/tenants/t1/barrier/unseal', body: { key: Buffer.from('pässwörd ✓', 'utf8').toString('base64') } });
  });

  it('seals with an empty body', async () => {
    const sent = stubControlPlane({
      'POST /api/v1/tenants/t1/barrier/seal': ok({ status: { code: 0 } }),
    });

    const res = await renderBarrier().seal('t1');

    expect(res.success).toBe(true);
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/tenants/t1/barrier/seal', body: {} });
  });

  it('sends each barrier POST once: a lost response is not replayed', async () => {
    // A network failure after the request left may still have changed the
    // barrier, so the client must not send it again.
    const sent: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        sent.push(new URL(input instanceof Request ? input.url : String(input)).pathname);
        throw new TypeError('Failed to fetch');
      })
    );
    const barrier = renderBarrier();

    const results = await Promise.allSettled([barrier.init('t1', 'pw'), barrier.unseal('t1', 'pw'), barrier.seal('t1')]);

    for (const res of results) {
      expect(res.status === 'rejected' || !res.value.success).toBe(true);
    }
    for (const op of ['init', 'unseal', 'seal']) {
      expect(sent.filter((p) => p === `/api/v1/tenants/t1/barrier/${op}`)).toHaveLength(1);
    }
  }, 30000);
});
