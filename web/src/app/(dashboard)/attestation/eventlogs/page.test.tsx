import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import EventLogsPage from './page';

// The event logs page reads ListManifests through the real SDK client only
// when the server's capabilities listing offers the op (#2038); when the op
// is off the list is not fetched and the server's reason is shown instead of
// an error toast, a spinner or an empty table.

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/attestation/eventlogs',
}));

const LIST_PATH = 'GET /api/v1/attestation/manifests';
const CAPS_PATH = 'GET /api/v1/capabilities';
const OFF_REASON = 'not-configured: attestation';

// The server's capabilities listing: the list op enabled unless off.
function caps(off = false): Answer {
  const capabilities = [
    off
      ? { op: LIST_PATH, kind: 'route', enabled: false, reason: OFF_REASON }
      : { op: LIST_PATH, kind: 'route', enabled: true },
  ];
  return ok({ capabilities, total: capabilities.length, enabled: off ? 0 : 1 });
}

const listed = ok({
  manifests: [
    {
      id: 'm-1',
      hostId: 'lab-node-1',
      timestamp: new Date().toISOString(),
      host: { pcrs: [{ index: 0, value: 'AAAA', algorithm: 'SHA256' }] },
    },
  ],
});

describe('EventLogsPage capability gate', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('lists the event log rows from ListManifests when the server offers it', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [LIST_PATH]: listed });
    render(withControlPlane(<EventLogsPage />));

    expect((await screen.findAllByText('lab-node-1')).length).toBeGreaterThan(0);
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/attestation/manifests')).toBe(true);
  });

  it("does not fetch the list and shows the server's reason when the op is off", async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(true), [LIST_PATH]: listed });
    render(withControlPlane(<EventLogsPage />));

    const card = await screen.findByTestId('attestation-eventlogs-not-enabled');
    expect(within(card).getByText(OFF_REASON)).toBeTruthy();
    await waitFor(() => expect(sent.some((r) => r.path === '/api/v1/capabilities')).toBe(true));
    expect(sent.some((r) => r.path === '/api/v1/attestation/manifests')).toBe(false);
    expect(screen.queryByText('Loading event logs...')).toBeNull();
    expect(screen.queryByText('No event logs found')).toBeNull();
    expect(screen.queryByText('Error Loading Event Logs')).toBeNull();
  });
});
