import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';

// #2060 (DNSService slice 3): the zone detail lists the zone's records with a
// type filter, shows its DNSSEC state and signs the zone, each control behind
// the server's capability gate. The real SDK runs against a stubbed fetch.

vi.mock('next/navigation', () => ({
  useParams: () => ({ zone: 'example.com' }),
  usePathname: () => '/networking/dns/example.com',
  useRouter: () => ({ back: vi.fn(), push: vi.fn() }),
}));

// The record table and form are their own components with their own tests.
vi.mock('@/components/features/networking/dns-record-table', () => ({
  DNSRecordTable: () => <div data-testid="zone-record-table" />,
}));
vi.mock('@/components/features/networking/dns-record-form', () => ({
  DNSRecordForm: () => null,
}));

import DNSZoneDetailPage from './dns-zone-detail-client';

const CAPS_PATH = 'GET /api/v1/capabilities';
const ZONE_PATH = 'GET /api/v1/dns/zones/example.com';
const RECORDS_PATH = 'GET /api/v1/dns/zones/example.com/records';
const DNSSEC_PATH = 'GET /api/v1/dns/zones/example.com/dnssec';
const SIGN_PATH = 'POST /api/v1/dns/zones/example.com/sign';

const RECORDS_OP = 'GET /api/v1/dns/zones/{zone}/records';
const DNSSEC_OP = 'GET /api/v1/dns/zones/{zone}/dnssec';
const SIGN_OP = 'POST /api/v1/dns/zones/{zone}/sign';
const OPS = ['GET /api/v1/dns/zones/{zone}', RECORDS_OP, DNSSEC_OP, SIGN_OP];

function caps(off: string[] = []): Answer {
  const capabilities = OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: dns' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const zone = ok({ zone: { id: 1, name: 'example.com.', ttl: 3600, records: { soa: { serial: 7 } } } });
const records = ok({
  records: [
    { type: 'RECORD_TYPE_A', a: { name: 'www', value: '192.0.2.10', ttl: 300 } },
    { type: 'RECORD_TYPE_MX', mx: { name: '@', value: 'mail.example.com.', priority: 10, ttl: 300 } },
  ],
});
const unsigned = ok({ status: { enabled: false, zoneSigned: false } });
const signed = ok({ status: { enabled: true, zoneSigned: true, algorithm: 'ECDSAP256SHA256' } });

function routes(extra: Record<string, Answer> = {}): Record<string, Answer> {
  return { [CAPS_PATH]: caps(), [ZONE_PATH]: zone, [RECORDS_PATH]: records, [DNSSEC_PATH]: unsigned, ...extra };
}

function fetchedUrls(): string[] {
  return vi.mocked(fetch).mock.calls.map(([input]) => String(input instanceof Request ? input.url : input));
}

function renderPage() {
  render(withControlPlane(<DNSZoneDetailPage />));
}

beforeEach(() => {
  vi.spyOn(window, 'confirm').mockReturnValue(true);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('DNSZoneDetailPage records', () => {
  it('lists the zone records through GET /dns/zones/{zone}/records', async () => {
    const sent = stubControlPlane(routes());
    renderPage();

    const card = await screen.findByTestId('dns-records-card');
    await waitFor(() => expect(within(card).getAllByTestId('dns-record-row')).toHaveLength(2));
    const rows = within(card).getAllByTestId('dns-record-row').map((r) => r.textContent);
    expect(rows[0]).toContain('A');
    expect(rows[0]).toContain('www');
    expect(rows[0]).toContain('192.0.2.10');
    expect(rows[1]).toContain('MX');
    expect(rows[1]).toContain('mail.example.com.');
    expect(sent.some((r) => `${r.method} ${r.path}` === RECORDS_PATH)).toBe(true);
  });

  it('filters the records by type', async () => {
    stubControlPlane(routes());
    renderPage();
    await screen.findByTestId('dns-records-card');
    await waitFor(() => expect(screen.getAllByTestId('dns-record-row')).toHaveLength(2));

    await act(async () => {
      fireEvent.change(screen.getByLabelText('Record type'), { target: { value: 'A' } });
    });

    await waitFor(() =>
      expect(fetchedUrls().some((u) => u.includes('/dns/zones/example.com/records') && u.includes('type=RECORD_TYPE_A'))).toBe(true),
    );
  });

  it("shows the server's reason when the records read is refused", async () => {
    stubControlPlane(routes({ [RECORDS_PATH]: refused(403, 'forbidden') }));
    renderPage();

    const card = await screen.findByTestId('dns-records-card');
    await waitFor(() => expect(card.textContent).toContain('forbidden'));
  });

  it('does not read the records and says why when the op is off', async () => {
    const sent = stubControlPlane({ ...routes(), [CAPS_PATH]: caps([RECORDS_OP]) });
    renderPage();

    const card = await screen.findByTestId('dns-records-card');
    await waitFor(() => expect(card.textContent).toContain('not-configured: dns'));
    const select = screen.getByLabelText('Record type') as HTMLSelectElement;
    expect(select.disabled).toBe(true);
    expect(select.title).toBe('not-configured: dns');
    expect(sent.some((r) => `${r.method} ${r.path}` === RECORDS_PATH)).toBe(false);
  });
});

describe('DNSZoneDetailPage DNSSEC', () => {
  it('shows the DNSSEC state from GET /dns/zones/{zone}/dnssec', async () => {
    stubControlPlane(routes({ [DNSSEC_PATH]: signed }));
    renderPage();

    const card = await screen.findByTestId('dns-dnssec-card');
    await waitFor(() => expect(card.textContent).toContain('Signed'));
    expect(card.textContent).toContain('ECDSAP256SHA256');
  });

  it('signs the zone through POST /dns/zones/{zone}/sign after the confirm', async () => {
    const sent = stubControlPlane(routes({ [SIGN_PATH]: ok({ status: { success: true, message: 'signed' } }) }));
    renderPage();
    const card = await screen.findByTestId('dns-dnssec-card');
    await waitFor(() => expect(card.textContent).toContain('Unsigned'));

    const sign = within(card).getByRole('button', { name: 'Sign zone' });
    await waitFor(() => expect(sign.getAttribute('data-capability-enabled')).toBe('true'));
    await act(async () => {
      fireEvent.click(sign);
    });

    await waitFor(() => expect(sent.some((r) => `${r.method} ${r.path}` === SIGN_PATH)).toBe(true));
    expect(window.confirm).toHaveBeenCalled();
  });

  it('sends nothing when the sign confirm is cancelled', async () => {
    vi.mocked(window.confirm).mockReturnValue(false);
    const sent = stubControlPlane(routes({ [SIGN_PATH]: ok({ status: { success: true } }) }));
    renderPage();
    const card = await screen.findByTestId('dns-dnssec-card');
    const sign = within(card).getByRole('button', { name: 'Sign zone' });
    await waitFor(() => expect(sign.getAttribute('data-capability-enabled')).toBe('true'));
    await act(async () => {
      fireEvent.click(sign);
    });

    expect(sent.some((r) => `${r.method} ${r.path}` === SIGN_PATH)).toBe(false);
  });

  it('withholds Sign zone and the DNSSEC read with the reason when their ops are off', async () => {
    const sent = stubControlPlane({ ...routes(), [CAPS_PATH]: caps([DNSSEC_OP, SIGN_OP]) });
    renderPage();

    const card = await screen.findByTestId('dns-dnssec-card');
    await waitFor(() => expect(card.textContent).toContain('not-configured: dns'));
    const sign = within(card).getByRole('button', { name: 'Sign zone' }) as HTMLButtonElement;
    await waitFor(() => expect(sign.getAttribute('data-capability-enabled')).toBe('false'));
    expect(sign.disabled).toBe(true);
    expect(sign.title).toBe('not-configured: dns');
    expect(sent.some((r) => `${r.method} ${r.path}` === DNSSEC_PATH)).toBe(false);
  });
});
