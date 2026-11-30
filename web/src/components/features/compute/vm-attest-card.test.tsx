import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import { VMAttestCard } from './vm-attest-card';

// #2044: the VM detail page's Attest VM control sends AttestVM through the SDK
// client with a fresh nonce, behind the server's capability gate; the quote's
// PCR values are shown, a refusal reaches the operator as a destructive toast.

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const ATTEST_OP = 'POST /api/v1/compute/vms/{id}/attest';
const ATTEST_PATH = 'POST /api/v1/compute/vms/vm-1/attest';
const VERIFY_OP = 'POST /api/v1/compute/vms/{id}/attest/verify';
const VERIFY_PATH = 'POST /api/v1/compute/vms/vm-1/attest/verify';

function caps(off: string[] = []): Answer {
  const capabilities = [ATTEST_OP, VERIFY_OP].map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: compute' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function attested(): Answer {
  return ok({
    status: { success: true, message: 'attested' },
    quote: 'cXVvdGU=',
    signature: 'c2ln',
    akPublic: 'QUtQVUJMSUNLRVlCWVRFU0FLUFVCTElDS0VZQllURVM=',
    signatureAlgorithm: 'SHA256-RSAPSS',
    pcrValues: [{ index: 0, bank: 'PCR_BANK_SHA256', value: 'abcdef0123' }],
  });
}

async function clickAttest() {
  await waitFor(() => {
    expect((screen.getByRole('button', { name: 'Attest VM' }) as HTMLButtonElement).disabled).toBe(false);
  });
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: 'Attest VM' }));
  });
}

describe('VMAttestCard', () => {
  it('attests the VM with a fresh base64 nonce and shows the PCR values', async () => {
    const sent = stubControlPlane({ 'GET /api/v1/capabilities': caps(), [ATTEST_PATH]: attested() });
    render(withControlPlane(<VMAttestCard vmId="vm-1" />));

    await clickAttest();

    const result = await screen.findByTestId('vm-attest-result');
    const post = sent.find((r) => r.method === 'POST' && r.path === '/api/v1/compute/vms/vm-1/attest');
    expect(post).toBeDefined();
    // The SDK carries the VM id in the path (matched above); the body holds the nonce.
    const body = post?.body as { nonce?: string };
    expect(body.nonce).toMatch(/^[A-Za-z0-9+/]+=*$/);
    expect(atob(body.nonce ?? '').length).toBe(32);

    expect(result.textContent).toContain('SHA256-RSAPSS');
    const row = screen.getByRole('row', { name: /abcdef0123/ });
    expect(row.textContent).toContain('0');
    expect(row.textContent).toContain('PCR_BANK_SHA256');
  });

  it('shows a refused attestation as a destructive toast', async () => {
    stubControlPlane({ 'GET /api/v1/capabilities': caps(), [ATTEST_PATH]: refused(409, 'no ak') });
    render(withControlPlane(<VMAttestCard vmId="vm-1" />));

    await clickAttest();

    await waitFor(() => {
      const toast = screen
        .getAllByTestId('toast')
        .find((t) => t.getAttribute('data-variant') === 'destructive');
      expect(toast?.textContent).toContain('Attestation failed');
      expect(toast?.textContent).toContain('no ak');
    });
    expect(screen.queryByTestId('vm-attest-result')).toBeNull();
  });

  it('withholds Attest VM when the server does not offer it', async () => {
    const sent = stubControlPlane({ 'GET /api/v1/capabilities': caps([ATTEST_OP]), [ATTEST_PATH]: attested() });
    render(withControlPlane(<VMAttestCard vmId="vm-1" />));

    await waitFor(() => {
      const attest = screen.getByRole('button', { name: 'Attest VM' }) as HTMLButtonElement;
      expect(attest.getAttribute('data-capability-enabled')).toBe('false');
      expect(attest.disabled).toBe(true);
      expect(attest.title).toBe('not-configured: compute');
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Attest VM' }));
    });
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('verifies the quote it holds and shows the verdict', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      [ATTEST_PATH]: attested(),
      [VERIFY_PATH]: ok({ status: { success: true }, verified: true, message: 'pcrs match' }),
    });
    render(withControlPlane(<VMAttestCard vmId="vm-1" />));

    await clickAttest();
    await screen.findByTestId('vm-attest-result');
    await waitFor(() => {
      expect((screen.getByRole('button', { name: 'Verify' }) as HTMLButtonElement).disabled).toBe(false);
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    });

    const verdict = await screen.findByTestId('vm-verify-result');
    await waitFor(() => expect(verdict.textContent).toContain('Verified'));
    expect(verdict.textContent).toContain('pcrs match');
    const attest = sent.find((r) => r.method === 'POST' && r.path === '/api/v1/compute/vms/vm-1/attest');
    const verify = sent.find((r) => r.method === 'POST' && r.path === '/api/v1/compute/vms/vm-1/attest/verify');
    expect(verify).toBeDefined();
    const body = verify?.body as { quote?: string; signature?: string; nonce?: string; signatureAlgorithm?: string };
    expect(body.quote).toBe('cXVvdGU=');
    expect(body.signature).toBe('c2ln');
    expect(body.signatureAlgorithm).toBe('SHA256-RSAPSS');
    // The verify request carries the nonce the quote was taken over.
    expect(body.nonce).toBe((attest?.body as { nonce?: string }).nonce);
  });

  it('keeps Attest VM disabled while a verification is pending, so a verdict only lands on the quote it checked', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      [ATTEST_PATH]: attested(),
      [VERIFY_PATH]: ok({ status: { success: true }, verified: true, message: 'pcrs match' }),
    });
    const stubbed = globalThis.fetch;
    let release: () => void = () => {};
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(input instanceof Request ? input.url : String(input));
        if (url.pathname === '/api/v1/compute/vms/vm-1/attest/verify') {
          await held;
        }
        return stubbed(input, init);
      }),
    );
    render(withControlPlane(<VMAttestCard vmId="vm-1" />));

    await clickAttest();
    await screen.findByTestId('vm-attest-result');
    await waitFor(() => {
      expect((screen.getByRole('button', { name: 'Verify' }) as HTMLButtonElement).disabled).toBe(false);
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    });

    await waitFor(() => {
      expect((screen.getByRole('button', { name: 'Attest VM' }) as HTMLButtonElement).disabled).toBe(true);
    });
    expect(screen.queryByTestId('vm-verify-result')).toBeNull();

    await act(async () => {
      release();
    });

    const verdict = await screen.findByTestId('vm-verify-result');
    await waitFor(() => expect(verdict.textContent).toContain('Verified'));
    await waitFor(() => {
      expect((screen.getByRole('button', { name: 'Attest VM' }) as HTMLButtonElement).disabled).toBe(false);
    });
  });

  it('shows a failed verification as not verified', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      [ATTEST_PATH]: attested(),
      [VERIFY_PATH]: ok({ status: { success: true }, verified: false, message: 'pcr 0 mismatch' }),
    });
    render(withControlPlane(<VMAttestCard vmId="vm-1" />));

    await clickAttest();
    await screen.findByTestId('vm-attest-result');
    await waitFor(() => {
      expect((screen.getByRole('button', { name: 'Verify' }) as HTMLButtonElement).disabled).toBe(false);
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    });

    const verdict = await screen.findByTestId('vm-verify-result');
    await waitFor(() => expect(verdict.textContent).toContain('Not verified'));
    expect(verdict.textContent).toContain('pcr 0 mismatch');
  });

  it('clears the verdict when a retried verification is refused', async () => {
    const routes: Record<string, Answer> = {
      'GET /api/v1/capabilities': caps(),
      [ATTEST_PATH]: attested(),
      [VERIFY_PATH]: ok({ status: { success: true }, verified: true, message: 'pcrs match' }),
    };
    stubControlPlane(routes);
    render(withControlPlane(<VMAttestCard vmId="vm-1" />));

    await clickAttest();
    await screen.findByTestId('vm-attest-result');
    await waitFor(() => {
      expect((screen.getByRole('button', { name: 'Verify' }) as HTMLButtonElement).disabled).toBe(false);
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    });
    const verdict = await screen.findByTestId('vm-verify-result');
    await waitFor(() => expect(verdict.textContent).toContain('Verified'));

    // The stub reads the routes object per request, so the retry is refused.
    routes[VERIFY_PATH] = refused(409, 'vm stopped');
    await waitFor(() => {
      expect((screen.getByRole('button', { name: 'Verify' }) as HTMLButtonElement).disabled).toBe(false);
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    });

    const error = await screen.findByTestId('vm-verify-error');
    await waitFor(() => expect(error.textContent).toContain('vm stopped'));
    expect(screen.queryByTestId('vm-verify-result')).toBeNull();
  });

  it('withholds Verify when the server does not offer it', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps([VERIFY_OP]),
      [ATTEST_PATH]: attested(),
      [VERIFY_PATH]: ok({ status: { success: true }, verified: true }),
    });
    render(withControlPlane(<VMAttestCard vmId="vm-1" />));

    await clickAttest();
    await screen.findByTestId('vm-attest-result');
    await waitFor(() => {
      const verify = screen.getByRole('button', { name: 'Verify' }) as HTMLButtonElement;
      expect(verify.getAttribute('data-capability-enabled')).toBe('false');
      expect(verify.disabled).toBe(true);
      expect(verify.title).toBe('not-configured: compute');
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    });
    expect(sent.some((r) => r.path === '/api/v1/compute/vms/vm-1/attest/verify')).toBe(false);
    expect(screen.queryByTestId('vm-verify-result')).toBeNull();
  });
});
