import { act, cleanup, render, renderHook, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { dismissToast, useToast } from '@/hooks/use-toast';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import VMsPage from './page';

// #2036: the classification cases of the removed mocked web/e2e/compute.spec.ts.
// Only a structured 503 carrying reason SERVICE_NOT_CONFIGURED is the
// "Compute is not available" state; every other refusal is an outage the
// operator sees as an error toast.

vi.mock('next/navigation', () => ({
  useParams: () => ({}),
  usePathname: () => '/compute/vms',
  useRouter: () => ({ push: vi.fn(), back: vi.fn(), replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));

// use-toast keeps its toasts in module state for five seconds, past a test's
// cleanup(): dismiss every one before each case, so a case only ever sees the
// toast its own refused request raised.
function dismissAllToasts() {
  const { result, unmount } = renderHook(() => useToast());
  act(() => {
    for (const t of result.current.toasts) dismissToast(t.id);
  });
  expect(result.current.toasts).toHaveLength(0);
  unmount();
}

beforeEach(() => {
  dismissAllToasts();
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const LIST_OP = 'GET /api/v1/compute/vms';
const UNAVAILABLE = 'Compute is not available on this node';

function render503Or(answer: Answer) {
  stubControlPlane({
    'GET /api/v1/capabilities': ok({
      capabilities: [{ op: LIST_OP, kind: 'route', enabled: true }],
      total: 1,
      enabled: 1,
    }),
    [LIST_OP]: answer,
  });
  render(withControlPlane(<VMsPage />));
}

async function expectOutageToast(message: string) {
  // The SDK retries a 503 three times with backoff (1 s, 2 s, 4 s) before it
  // hands the refusal to the page.
  const toast = await screen.findByTestId('toast', {}, { timeout: 15000 });
  expect(screen.getAllByTestId('toast')).toHaveLength(1);
  expect(toast.textContent).toContain(`Failed to fetch VMs: ${message}`);
  expect(toast.getAttribute('data-variant')).toBe('destructive');
  expect(screen.queryByText(UNAVAILABLE)).toBeNull();
}

describe('VMsPage service-state classification', () => {
  it('shows the unavailable state and no toast for a structured SERVICE_NOT_CONFIGURED 503', async () => {
    render503Or({
      status: 503,
      body: {
        code: 503,
        success: false,
        error: 'compute service not configured by daemon — REST surface is dark',
        reason: 'SERVICE_NOT_CONFIGURED',
        service: 'compute',
      },
    });
    await screen.findByText(UNAVAILABLE, {}, { timeout: 15000 });
    expect(screen.queryByTestId('toast')).toBeNull();
  }, 20000);

  it('toasts a transient 503 without the discriminator instead of hiding it as unconfigured', async () => {
    render503Or({ status: 503, body: { error: 'compute backend temporarily unavailable' } });
    await expectOutageToast('compute backend temporarily unavailable');
  }, 20000);

  it('toasts a 500 that carries SERVICE_NOT_CONFIGURED: only a 503 is the unconfigured state', async () => {
    render503Or({
      status: 500,
      body: {
        code: 500,
        success: false,
        error: 'compute service not configured',
        reason: 'SERVICE_NOT_CONFIGURED',
        service: 'compute',
      },
    });
    await expectOutageToast('compute service not configured');
  }, 20000);

  it('toasts a 503 whose prose reads like the unconfigured answer but carries no reason', async () => {
    render503Or({
      status: 503,
      body: {
        code: 503,
        success: false,
        error: 'compute service not configured by daemon — REST surface is dark',
      },
    });
    await expectOutageToast('compute service not configured by daemon — REST surface is dark');
  }, 20000);
});
