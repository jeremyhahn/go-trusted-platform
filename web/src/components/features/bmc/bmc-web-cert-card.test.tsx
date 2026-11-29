import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import { BMCWebCertCard, certExpiryText } from './bmc-web-cert-card';

// #2039: the BMC web certificate card reads GetWebCertificate through
// useBMCStatus on the real SDK client, words the days remaining and warns
// under 30 days; a refusal reaches the operator verbatim.

const CERT_PATH = 'GET /api/v1/bmc/42/cert';
const CERT_ROUTE = '/api/v1/bmc/42/cert';
const CAPS_PATH = 'GET /api/v1/capabilities';

const REPLACE_OP = 'PUT /api/v1/bmc/{profileID:[0-9]+}/cert';
const ENROLL_OP = 'POST /api/v1/bmc/{profileID:[0-9]+}/enroll';
const RESTORE_OP = 'POST /api/v1/bmc/{profileID:[0-9]+}/cert/restore';
const CERT_OPS = [REPLACE_OP, ENROLL_OP, RESTORE_OP];

function caps(off: string[] = []): Answer {
  const capabilities = CERT_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: bmc' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

async function click(button: HTMLElement) {
  await act(async () => {
    fireEvent.click(button);
  });
}

async function enabledButton(name: string) {
  let button!: HTMLButtonElement;
  await waitFor(() => {
    button = screen.getByRole('button', { name }) as HTMLButtonElement;
    expect(button.getAttribute('data-capability-enabled')).toBe('true');
  });
  return button;
}

function cert(daysRemaining: number): Answer {
  return ok({
    subject: 'CN=bmc.example',
    issuer: 'CN=Example CA',
    serial_number: '0A1B2C',
    not_before: '2026-01-01T00:00:00Z',
    not_after: '2027-01-01T00:00:00Z',
    days_remaining: daysRemaining,
  });
}

async function renderCard(answer: Answer) {
  stubControlPlane({ [CERT_PATH]: answer });
  render(withControlPlane(<BMCWebCertCard profileID="42" />));
}

async function expiryText(): Promise<string> {
  const expiry = await screen.findByTestId('bmc-cert-expiry');
  return expiry.textContent ?? '';
}

describe('BMCWebCertCard', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the certificate on mount', async () => {
    await renderCard(cert(90));

    await waitFor(() => {
      const list = within(screen.getByTestId('bmc-web-cert'));
      expect(list.getByText('CN=bmc.example')).toBeDefined();
      expect(list.getByText('CN=Example CA')).toBeDefined();
      expect(list.getByText('0A1B2C')).toBeDefined();
      expect(list.getByText('2027-01-01T00:00:00Z')).toBeDefined();
    });
    expect(await expiryText()).toBe('Expires in 90 days');
    expect(screen.queryByTestId('bmc-cert-warning')).toBeNull();
  });

  it('warns under 30 days', async () => {
    await renderCard(cert(12));

    const warning = await screen.findByTestId('bmc-cert-warning');
    expect(warning.textContent).toContain('expires in fewer than 30 days');
    expect(await expiryText()).toBe('Expires in 12 days');
  });

  it('does not warn at 30 days', async () => {
    await renderCard(cert(30));

    expect(await expiryText()).toBe('Expires in 30 days');
    expect(screen.queryByTestId('bmc-cert-warning')).toBeNull();
  });

  it('says an expired certificate expired', async () => {
    await renderCard(cert(-3));

    const warning = await screen.findByTestId('bmc-cert-warning');
    expect(warning.textContent).toContain('has expired');
    expect(await expiryText()).toBe('Expired 3 days ago');
  });

  it('says a certificate expired earlier today expired', async () => {
    // days_remaining is a whole-day count, so a certificate whose not_after
    // passed a few hours ago still reports 0: expiry comes from not_after.
    await renderCard(
      ok({
        subject: 'CN=bmc.example',
        issuer: 'CN=Example CA',
        serial_number: '0A1B2C',
        not_before: '2026-01-01T00:00:00Z',
        not_after: new Date(Date.now() - 6 * 3600 * 1000).toISOString(),
        days_remaining: 0,
      }),
    );

    const warning = await screen.findByTestId('bmc-cert-warning');
    expect(warning.textContent).toContain('has expired');
    expect(await expiryText()).toBe('Expired today');
  });

  it('shows an unknown profile verbatim', async () => {
    await renderCard(refused(404, 'bmc: profile not found: 42'));

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Web certificate unavailable: bmc: profile not found: 42');
    expect(screen.queryByTestId('bmc-web-cert')).toBeNull();
  });

  it('replaces the certificate and key after a confirm and clears the key', async () => {
    const confirm = vi.fn(() => true);
    vi.stubGlobal('confirm', confirm);
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [CERT_PATH]: cert(90),
      [`PUT ${CERT_ROUTE}`]: ok({ status: 'ok' }),
    });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');

    fireEvent.change(screen.getByLabelText('Certificate PEM'), { target: { value: 'CERT' } });
    const key = screen.getByLabelText('Private key PEM') as HTMLTextAreaElement;
    expect(key.tagName).toBe('TEXTAREA');
    fireEvent.change(key, { target: { value: 'KEY' } });
    await click(await enabledButton('Replace certificate'));

    await waitFor(() =>
      expect(sent).toContainEqual({ method: 'PUT', path: CERT_ROUTE, body: { cert_pem: 'CERT', key_pem: 'KEY' } }),
    );
    expect(confirm).toHaveBeenCalledTimes(1);
    await waitFor(() => expect((screen.getByLabelText('Private key PEM') as HTMLTextAreaElement).value).toBe(''));
    // reload() reads the certificate again after the replace.
    await waitFor(() => expect(sent.filter((r) => r.method === 'GET' && r.path === CERT_ROUTE).length).toBe(2));
  });

  it('enrolls the BMC after a confirm and shows each step', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [CERT_PATH]: cert(90),
      [`POST ${CERT_ROUTE.replace('/cert', '/enroll')}`]: ok({
        device_id: '42',
        steps: [
          { name: 'capture-factory-cert', ok: true },
          { name: 'dns-register', ok: false, detail: 'no zone' },
        ],
      }),
    });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');

    await click(await enabledButton('Enroll BMC'));

    await waitFor(() => expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/bmc/42/enroll', body: {} }));
    const steps = within(await screen.findByTestId('bmc-enroll-steps'));
    expect(steps.getByText(/capture-factory-cert/).textContent).toContain('ok');
    expect(steps.getByText(/dns-register/).textContent).toContain('failed');
  });

  it('restores the factory certificate after a confirm and shows each step', async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [CERT_PATH]: cert(90),
      [`POST ${CERT_ROUTE}/restore`]: ok({ device_id: '42', steps: [{ name: 'upload-factory-cert', ok: true }] }),
    });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');

    await click(await enabledButton('Restore factory certificate'));

    await waitFor(() => expect(sent.some((r) => r.method === 'POST' && r.path === `${CERT_ROUTE}/restore`)).toBe(true));
    const steps = within(await screen.findByTestId('bmc-restore-steps'));
    expect(steps.getByText(/upload-factory-cert/).textContent).toContain('ok');
  });

  it('sends nothing when the confirm is declined', async () => {
    vi.stubGlobal('confirm', vi.fn(() => false));
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [CERT_PATH]: cert(90) });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');

    fireEvent.change(screen.getByLabelText('Certificate PEM'), { target: { value: 'CERT' } });
    fireEvent.change(screen.getByLabelText('Private key PEM'), { target: { value: 'KEY' } });
    await click(await enabledButton('Replace certificate'));
    await click(await enabledButton('Enroll BMC'));
    await click(await enabledButton('Restore factory certificate'));

    expect(sent.some((r) => r.method !== 'GET')).toBe(false);
  });

  it('withholds each control whose op is off, with its reason', async () => {
    const confirm = vi.fn(() => true);
    vi.stubGlobal('confirm', confirm);
    const sent = stubControlPlane({ [CAPS_PATH]: caps(CERT_OPS), [CERT_PATH]: cert(90) });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');

    for (const name of ['Replace certificate', 'Enroll BMC', 'Restore factory certificate']) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe('not-configured: bmc');
        expect(button.disabled).toBe(true);
      });
      await click(screen.getByRole('button', { name }));
    }
    expect(confirm).not.toHaveBeenCalled();
    expect(sent.some((r) => r.method !== 'GET')).toBe(false);
  });

  it("shows the server's 503 verbatim", async () => {
    vi.stubGlobal('confirm', vi.fn(() => true));
    stubControlPlane({
      [CAPS_PATH]: caps(),
      [CERT_PATH]: cert(90),
      [`POST /api/v1/bmc/42/enroll`]: refused(503, 'bmc: enrollment not configured'),
    });
    render(withControlPlane(<BMCWebCertCard profileID="42" />));
    await screen.findByTestId('bmc-web-cert');

    await click(await enabledButton('Enroll BMC'));

    const alert = await screen.findByTestId('bmc-cert-op-error');
    expect(alert.textContent).toContain('bmc: enrollment not configured');
    expect(screen.queryByTestId('bmc-enroll-steps')).toBeNull();
  });

  it('words the expiry', () => {
    expect(certExpiryText(0)).toBe('Expires today');
    expect(certExpiryText(1)).toBe('Expires in 1 day');
    expect(certExpiryText(45)).toBe('Expires in 45 days');
    expect(certExpiryText(-1)).toBe('Expired 1 day ago');
  });
});
