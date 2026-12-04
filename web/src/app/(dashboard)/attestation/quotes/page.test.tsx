import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import QuotesPage from './page';

// The quotes page reads ListManifests through the real SDK client only when
// the server's capabilities listing offers the op (#2038); when the op is off
// the list is not fetched and the server's reason replaces the statistics and
// the table, while the quote card (Get/Verify quote) stays on the page.

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn() }),
  usePathname: () => '/attestation/quotes',
}));

const LIST_PATH = 'GET /api/v1/attestation/manifests';
const CAPS_PATH = 'GET /api/v1/capabilities';
const QUOTE_OP = 'POST /api/v1/attestation/quote';
const VERIFY_OP = 'POST /api/v1/attestation/quote/verify';
const OFF_REASON = 'not-configured: attestation';

// The server's capabilities listing: the quote card's ops enabled, the list
// op enabled unless off.
function caps(off = false): Answer {
  const capabilities = [
    off
      ? { op: LIST_PATH, kind: 'route', enabled: false, reason: OFF_REASON }
      : { op: LIST_PATH, kind: 'route', enabled: true },
    { op: QUOTE_OP, kind: 'route', enabled: true },
    { op: VERIFY_OP, kind: 'route', enabled: true },
  ];
  return ok({
    capabilities,
    total: capabilities.length,
    enabled: capabilities.filter((c) => c.enabled).length,
  });
}

const listed = ok({
  manifests: [
    {
      id: 'm-1',
      hostId: 'lab-node-1',
      timestamp: new Date().toISOString(),
      host: {
        timestamp: new Date().toISOString(),
        hashAlgorithm: 'SHA256',
        pcrs: [{ index: 0, value: 'AAAA', algorithm: 'SHA256' }],
      },
    },
  ],
});

describe('QuotesPage capability gate', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('lists the quotes from ListManifests when the server offers it', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [LIST_PATH]: listed });
    render(withControlPlane(<QuotesPage />));

    expect((await screen.findAllByText('lab-node-1')).length).toBeGreaterThan(0);
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/attestation/manifests')).toBe(true);
  });

  it("does not fetch the list and shows the server's reason when the op is off", async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(true), [LIST_PATH]: listed });
    render(withControlPlane(<QuotesPage />));

    const card = await screen.findByTestId('attestation-quotes-not-enabled');
    expect(within(card).getByText(OFF_REASON)).toBeTruthy();
    await waitFor(() => expect(sent.some((r) => r.path === '/api/v1/capabilities')).toBe(true));
    expect(sent.some((r) => r.path === '/api/v1/attestation/manifests')).toBe(false);
    expect(screen.queryByText('Loading quotes...')).toBeNull();
    expect(screen.queryByText('No quotes found')).toBeNull();
    expect(screen.queryByText('Error Loading Quotes')).toBeNull();

    // The header and the quote card stay: GetAttestationQuote lives on this page.
    expect(screen.getByRole('heading', { name: 'TPM Quotes' })).toBeTruthy();
    expect(screen.getByTestId('attestation-quote-card')).toBeTruthy();
    expect(await screen.findByRole('button', { name: 'Get quote' })).toBeTruthy();
    expect(await screen.findByRole('button', { name: 'Verify quote' })).toBeTruthy();
  });
});
