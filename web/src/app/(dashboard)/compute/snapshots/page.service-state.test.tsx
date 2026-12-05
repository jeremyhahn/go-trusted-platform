import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import SnapshotsPage from './page';

// #2036: the availability cases of the removed mocked web/e2e/compute.spec.ts.
// The snapshots page reads the VM list first; only a structured 503 carrying
// reason SERVICE_NOT_CONFIGURED is the "Compute is not available" state.

vi.mock('next/navigation', () => ({
  useParams: () => ({}),
  usePathname: () => '/compute/snapshots',
  useRouter: () => ({ push: vi.fn(), back: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const LIST_VMS_OP = 'GET /api/v1/compute/vms';
const LIST_SNAPSHOTS_OP = 'GET /api/v1/compute/vms/{id}/snapshots';
const UNAVAILABLE = 'Compute is not available on this node';

function renderWithVMs(answer: Answer) {
  stubControlPlane({
    'GET /api/v1/capabilities': ok({
      capabilities: [
        { op: LIST_VMS_OP, kind: 'route', enabled: true },
        { op: LIST_SNAPSHOTS_OP, kind: 'route', enabled: true },
      ],
      total: 2,
      enabled: 2,
    }),
    [LIST_VMS_OP]: answer,
  });
  render(withControlPlane(<SnapshotsPage />));
}

describe('SnapshotsPage service-state classification', () => {
  it('shows the unavailable state and no toast for a structured SERVICE_NOT_CONFIGURED 503', async () => {
    renderWithVMs({
      status: 503,
      body: {
        code: 503,
        success: false,
        error: 'compute service not configured by daemon — REST surface is dark',
        reason: 'SERVICE_NOT_CONFIGURED',
        service: 'compute',
      },
    });
    // The SDK retries a 503 three times with backoff before the page sees it.
    await screen.findByText(UNAVAILABLE, {}, { timeout: 15000 });
    expect(screen.queryByTestId('toast')).toBeNull();
  }, 20000);

  it('toasts a transient 503 without the discriminator instead of hiding it as unconfigured', async () => {
    renderWithVMs({ status: 503, body: { error: 'compute backend temporarily unavailable' } });
    const toast = await screen.findByTestId('toast', {}, { timeout: 15000 });
    expect(toast.textContent).toContain('Error loading VMs');
    expect(toast.getAttribute('data-variant')).toBe('destructive');
    expect(screen.queryByText(UNAVAILABLE)).toBeNull();
  }, 20000);
});
