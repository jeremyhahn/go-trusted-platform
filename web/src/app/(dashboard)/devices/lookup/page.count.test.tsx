import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import DeviceLookupPage from './page';

// A count whose capability goes off and on again re-reads, and a read that
// answers after a failed one shows the count, not the old error (#2515).
// The capabilities hook caches a successful listing per client, so this
// file drives the answers through a mock of it.

const COUNT_DEVICES = 'GET /api/v1/devices/count';
const COUNT_PROFILES = 'GET /api/v1/device/profiles/count';

const enabled = vi.hoisted(() => ({ value: true }));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    reload: () => {},
    capability: () =>
      enabled.value ? { enabled: true } : { enabled: false, reason: 'not-configured: device' },
  }),
}));

describe('DeviceLookupPage counts', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    enabled.value = true;
  });

  it('clears a failed count when a later read of it succeeds', async () => {
    const routes: Record<string, Answer> = {
      [COUNT_DEVICES]: refused(403, 'count failed'),
      [COUNT_PROFILES]: ok({ count: 3 }),
    };
    const sent = stubControlPlane(routes);
    const { rerender } = render(withControlPlane(<DeviceLookupPage />));

    await waitFor(() => expect(screen.getByTestId('device-count').textContent).toBe('count failed'));
    expect(screen.getByTestId('profile-count').textContent).toBe('3');

    enabled.value = false;
    rerender(withControlPlane(<DeviceLookupPage />));
    await waitFor(() => expect(screen.getByTestId('device-count').textContent).toBe('—'));
    const readsWhileOff = sent.filter((r) => r.path === '/api/v1/devices/count').length;

    routes[COUNT_DEVICES] = ok({ count: 7 });
    enabled.value = true;
    rerender(withControlPlane(<DeviceLookupPage />));
    await waitFor(() => expect(screen.getByTestId('device-count').textContent).toBe('7'));
    expect(sent.filter((r) => r.path === '/api/v1/devices/count').length).toBe(readsWhileOff + 1);
  });
});
