import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import { TenantBarrierCard } from './tenant-barrier-card';

// #2067: the tenant barrier card reads the barrier status and offers Initialize, Unseal and Seal, each in the capability gate.

const STATUS = 'GET /api/v1/tenants/{id}/barrier';
const INIT = 'POST /api/v1/tenants/{id}/barrier/init';
const UNSEAL = 'POST /api/v1/tenants/{id}/barrier/unseal';
const SEAL = 'POST /api/v1/tenants/{id}/barrier/seal';
const REASON = 'not-configured: tenant';

function caps(off: string[] = []): Answer {
  const capabilities = [STATUS, INIT, UNSEAL, SEAL].map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: REASON }
      : { op, kind: 'route', enabled: true }
  );
  return ok({
    capabilities,
    total: capabilities.length,
    enabled: capabilities.filter((c) => c.enabled).length,
  });
}

const barrier = (b: object) =>
  ok({ barrierStatus: { tenantId: 't1', strategy: 'shamir', hardwareBacked: false, ...b } });

function renderCard() {
  return render(withControlPlane(<TenantBarrierCard tenantId="t1" />));
}

function statusReads(sent: { method: string; path: string }[]) {
  return sent.filter((r) => r.method === 'GET' && r.path === '/api/v1/tenants/t1/barrier').length;
}

async function enabledButton(name: string) {
  const button = screen.getByRole('button', { name });
  await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
  return button;
}

// holdStatusReads holds each status GET until the test answers it, in the order the card sent them.
function holdStatusReads(): ((answer: Answer) => void)[] {
  const held: ((answer: Answer) => void)[] = [];
  const passOn = globalThis.fetch;
  vi.stubGlobal(
    'fetch',
    vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if ((init?.method ?? 'GET').toUpperCase() === 'GET' && url.pathname === '/api/v1/tenants/t1/barrier') {
        return new Promise<Response>((resolve) => {
          held.push((answer) =>
            resolve(
              new Response(JSON.stringify(answer.body), {
                status: answer.status,
                headers: { 'Content-Type': 'application/json' },
              })
            )
          );
        });
      }
      return passOn(input, init);
    })
  );
  return held;
}

async function answerAndSettle(answerRead: (answer: Answer) => void, answer: Answer) {
  await act(async () => {
    answerRead(answer);
    await new Promise((resolve) => setTimeout(resolve, 20));
  });
}

describe('TenantBarrierCard', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('shows the barrier status the server reports', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: true }),
    });
    renderCard();

    const status = await screen.findByTestId('tenant-barrier-status');
    await waitFor(() => expect(status.textContent).toMatch(/sealed/i));
    expect(status.textContent).toMatch(/initialized/i);
    expect(status.textContent).toContain('shamir');
  });

  it('initializes with the operator passphrase, no threshold or shares, clears it and re-reads the status', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: false }),
      'POST /api/v1/tenants/t1/barrier/init': ok({ status: { code: 0 } }),
    });
    renderCard();

    await waitFor(() => expect(statusReads(sent)).toBe(1));
    expect(screen.queryByLabelText('Threshold')).toBeNull();
    expect(screen.queryByLabelText('Shares')).toBeNull();
    const pass = screen.getByTestId('tenant-barrier-init-passphrase') as HTMLInputElement;
    expect(pass.type).toBe('password');
    fireEvent.change(pass, { target: { value: 'operator-pass' } });
    const confirm = screen.getByTestId('tenant-barrier-init-passphrase-confirm') as HTMLInputElement;
    expect(confirm.type).toBe('password');
    fireEvent.change(confirm, { target: { value: 'operator-pass' } });
    fireEvent.click(await enabledButton('Initialize'));

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/tenants/t1/barrier/init',
        body: { passphrase: 'operator-pass' },
      })
    );
    await waitFor(() => expect(statusReads(sent)).toBe(2));
    expect(pass.value).toBe('');
    expect(confirm.value).toBe('');
  });

  it('keeps Initialize off until a passphrase is typed, since the server refuses an empty one', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: false }),
      'POST /api/v1/tenants/t1/barrier/init': ok({ status: { code: 0 } }),
    });
    renderCard();

    await waitFor(() => expect(statusReads(sent)).toBe(1));
    await enabledButton('Seal');
    const init = screen.getByRole('button', { name: 'Initialize' }) as HTMLButtonElement;
    expect(init.disabled).toBe(true);
    fireEvent.click(init);
    expect(sent.some((r) => r.path === '/api/v1/tenants/t1/barrier/init')).toBe(false);

    fireEvent.change(screen.getByTestId('tenant-barrier-init-passphrase'), { target: { value: 'operator-pass' } });
    fireEvent.change(screen.getByTestId('tenant-barrier-init-passphrase-confirm'), { target: { value: 'operator-pass' } });
    await enabledButton('Initialize');
  });

  it('keeps Initialize off until the confirmation matches the passphrase', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: false }),
      'POST /api/v1/tenants/t1/barrier/init': ok({ status: { code: 0 } }),
    });
    renderCard();
    await waitFor(() => expect(statusReads(sent)).toBe(1));
    await enabledButton('Seal');
    const init = screen.getByRole('button', { name: 'Initialize' }) as HTMLButtonElement;

    fireEvent.change(screen.getByTestId('tenant-barrier-init-passphrase'), { target: { value: 'operator-pass' } });
    fireEvent.change(screen.getByTestId('tenant-barrier-init-passphrase-confirm'), { target: { value: 'operator-pasz' } });
    expect(screen.getByTestId('tenant-barrier-init-mismatch')).toBeTruthy();
    expect(init.disabled).toBe(true);
    fireEvent.click(init);
    expect(sent.some((r) => r.path === '/api/v1/tenants/t1/barrier/init')).toBe(false);

    fireEvent.change(screen.getByTestId('tenant-barrier-init-passphrase-confirm'), { target: { value: 'operator-pass' } });
    expect(screen.queryByTestId('tenant-barrier-init-mismatch')).toBeNull();
    await enabledButton('Initialize');
  });

  it('unseals with the base64 of the passphrase the operator gives', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: true }),
      'POST /api/v1/tenants/t1/barrier/unseal': ok({ status: { code: 0 } }),
    });
    renderCard();

    fireEvent.change(screen.getByLabelText('Unseal passphrase'), { target: { value: 'key' } });
    fireEvent.click(await enabledButton('Unseal'));

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/tenants/t1/barrier/unseal',
        body: { key: 'a2V5' },
      })
    );
  });

  it('masks the unseal key and clears it after a successful unseal', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: true }),
      'POST /api/v1/tenants/t1/barrier/unseal': ok({ status: { code: 0 } }),
    });
    renderCard();

    const key = screen.getByLabelText('Unseal passphrase') as HTMLInputElement;
    expect(key.getAttribute('type')).toBe('password');
    expect(key.getAttribute('autocomplete')).toBe('off');
    fireEvent.change(key, { target: { value: 'a2V5' } });
    expect(key.value).toBe('a2V5');
    fireEvent.click(await enabledButton('Unseal'));

    await waitFor(() => expect(sent.some((r) => r.path === '/api/v1/tenants/t1/barrier/unseal')).toBe(true));
    await waitFor(() => expect(key.value).toBe(''));
  });

  it('keeps Unseal off until a key is typed, since the server refuses an empty key', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: true }),
      'POST /api/v1/tenants/t1/barrier/unseal': ok({ status: { code: 0 } }),
    });
    renderCard();

    await waitFor(() => expect(statusReads(sent)).toBe(1));
    await enabledButton('Seal');
    const unseal = screen.getByRole('button', { name: 'Unseal' }) as HTMLButtonElement;
    expect(unseal.disabled).toBe(true);
    fireEvent.click(unseal);
    expect(sent.some((r) => r.path === '/api/v1/tenants/t1/barrier/unseal')).toBe(false);

    fireEvent.change(screen.getByLabelText('Unseal passphrase'), { target: { value: 'a2V5' } });
    await enabledButton('Unseal');
  });

  it('applies one passphrase rule to Initialize and Unseal: only empty is refused, nothing is trimmed', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: false }),
      'POST /api/v1/tenants/t1/barrier/init': ok({ status: { code: 0 } }),
      'POST /api/v1/tenants/t1/barrier/unseal': ok({ status: { code: 0 } }),
    });
    renderCard();

    // A passphrase of spaces is a passphrase: init stores it as typed, so
    // unseal must accept and send the very same bytes.
    fireEvent.change(screen.getByTestId('tenant-barrier-init-passphrase'), { target: { value: '   ' } });
    fireEvent.change(screen.getByTestId('tenant-barrier-init-passphrase-confirm'), { target: { value: '   ' } });
    fireEvent.click(await enabledButton('Initialize'));
    await waitFor(() =>
      expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/tenants/t1/barrier/init', body: { passphrase: '   ' } })
    );

    fireEvent.change(screen.getByLabelText('Unseal passphrase'), { target: { value: '   ' } });
    fireEvent.click(await enabledButton('Unseal'));
    await waitFor(() =>
      expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/tenants/t1/barrier/unseal', body: { key: 'ICAg' } })
    );
  });

  it('clears the shown status when a mutation starts and shows it unknown, with a retry, until a fresh read answers', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'POST /api/v1/tenants/t1/barrier/seal': ok({ status: { code: 0 } }),
    });
    const held = holdStatusReads();
    renderCard();

    await waitFor(() => expect(held).toHaveLength(1));
    const status = screen.getByTestId('tenant-barrier-status');
    held[0](barrier({ sealed: false, initialized: true }));
    await waitFor(() => expect(status.textContent).toMatch(/^Unsealed/));

    fireEvent.click(await enabledButton('Seal'));
    await waitFor(() => expect(held).toHaveLength(2));
    expect(status.textContent).not.toMatch(/Unsealed/);
    expect(screen.getByTestId('tenant-barrier-status-unknown')).toBeTruthy();

    // The refresh fails: the status stays unknown and the retry reads again.
    await answerAndSettle(held[1], refused(400, 'status unavailable'));
    expect(status.textContent).not.toMatch(/Unsealed|Sealed/);
    expect(screen.getByTestId('tenant-barrier-status-unknown')).toBeTruthy();
    fireEvent.click(await enabledButton('Retry status'));
    await waitFor(() => expect(held).toHaveLength(3));
    await answerAndSettle(held[2], barrier({ sealed: true, initialized: true }));

    expect(status.textContent).toMatch(/^Sealed/);
    expect(screen.queryByTestId('tenant-barrier-status-unknown')).toBeNull();
    expect(screen.queryByRole('button', { name: 'Retry status' })).toBeNull();
  });

  it('seals and shows a refusal in an alert', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: true }),
      'POST /api/v1/tenants/t1/barrier/seal': refused(409, 'barrier already sealed'),
    });
    renderCard();

    fireEvent.click(await enabledButton('Seal'));

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('barrier already sealed');
  });

  it('starts over for a new tenant: typed passphrases, the error and the old status are dropped', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: true }),
      'GET /api/v1/tenants/t2/barrier': barrier({ sealed: false, initialized: false }),
      'POST /api/v1/tenants/t1/barrier/seal': refused(409, 'barrier already sealed'),
    });
    const view = renderCard();

    fireEvent.click(await enabledButton('Seal'));
    await screen.findByRole('alert');
    fireEvent.change(screen.getByLabelText('Barrier passphrase'), { target: { value: 'tenant one secret' } });
    fireEvent.change(screen.getByLabelText('Unseal passphrase'), { target: { value: 'tenant one key' } });

    view.rerender(withControlPlane(<TenantBarrierCard tenantId="t2" />));

    expect((screen.getByLabelText('Barrier passphrase') as HTMLInputElement).value).toBe('');
    expect((screen.getByLabelText('Unseal passphrase') as HTMLInputElement).value).toBe('');
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByTestId('tenant-barrier-status')?.textContent ?? '').not.toMatch(/Sealed/);
    await waitFor(() => expect(screen.getByTestId('tenant-barrier-status').textContent).toMatch(/^Unsealed/));
    expect(sent.some((r) => r.path === '/api/v1/tenants/t2/barrier')).toBe(true);
  });

  it('keeps the latest status when an earlier read answers last', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'POST /api/v1/tenants/t1/barrier/unseal': ok({ status: { code: 0 } }),
    });
    const held = holdStatusReads();
    renderCard();

    await waitFor(() => expect(held).toHaveLength(1));
    fireEvent.change(screen.getByLabelText('Unseal passphrase'), { target: { value: 'a2V5' } });
    fireEvent.click(await enabledButton('Unseal'));
    await waitFor(() => expect(held).toHaveLength(2));

    const status = screen.getByTestId('tenant-barrier-status');
    held[1](barrier({ sealed: false, initialized: true }));
    await waitFor(() => expect(status.textContent).toMatch(/^Unsealed/));
    await answerAndSettle(held[0], barrier({ sealed: true, initialized: true }));
    expect(status.textContent).toMatch(/^Unsealed/);
  });


  it('drops a status read started before a mutation that answers while the mutation is in flight', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'POST /api/v1/tenants/t1/barrier/unseal': ok({ status: { code: 0 } }),
    });
    const held = holdStatusReads();
    // Hold the unseal POST as well, so the first read answers during it.
    let releasePost: () => void = () => {};
    const passOn = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(input instanceof Request ? input.url : String(input));
        if ((init?.method ?? 'GET').toUpperCase() === 'POST' && url.pathname === '/api/v1/tenants/t1/barrier/unseal') {
          return new Promise<Response>((resolve) => {
            releasePost = () => resolve(passOn(input, init));
          });
        }
        return passOn(input, init);
      })
    );
    renderCard();

    await waitFor(() => expect(held).toHaveLength(1));
    fireEvent.change(screen.getByLabelText('Unseal passphrase'), { target: { value: 'a2V5' } });
    fireEvent.click(await enabledButton('Unseal'));
    await waitFor(() => expect(screen.getByTestId('tenant-barrier-status-unknown')).toBeTruthy());

    const status = screen.getByTestId('tenant-barrier-status');
    await answerAndSettle(held[0], barrier({ sealed: true, initialized: true }));
    expect(screen.getByTestId('tenant-barrier-status-unknown')).toBeTruthy();
    expect(status.textContent).not.toMatch(/Sealed/);

    await act(async () => {
      releasePost();
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
    await waitFor(() => expect(held).toHaveLength(2));
    await answerAndSettle(held[1], barrier({ sealed: false, initialized: true }));
    expect(status.textContent).toMatch(/^Unsealed/);
    expect(screen.queryByTestId('tenant-barrier-status-unknown')).toBeNull();
  });

  it('keeps Initialize, Unseal and Seal disabled until the refresh after a mutation answers', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'POST /api/v1/tenants/t1/barrier/seal': ok({ status: { code: 0 } }),
    });
    const held = holdStatusReads();
    renderCard();

    await waitFor(() => expect(held).toHaveLength(1));
    held[0](barrier({ sealed: false, initialized: true }));
    fireEvent.change(screen.getByTestId('tenant-barrier-init-passphrase'), { target: { value: 'operator-pass' } });
    fireEvent.change(screen.getByTestId('tenant-barrier-init-passphrase-confirm'), { target: { value: 'operator-pass' } });
    fireEvent.change(screen.getByLabelText('Unseal passphrase'), { target: { value: 'a2V5' } });
    fireEvent.click(await enabledButton('Seal'));
    await waitFor(() => expect(held).toHaveLength(2));
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 20));
    });

    for (const name of ['Initialize', 'Unseal', 'Seal']) {
      expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(true);
    }
    held[1](barrier({ sealed: true, initialized: true }));
    for (const name of ['Initialize', 'Unseal', 'Seal']) {
      await enabledButton(name);
    }
  });

  it('withholds Initialize, Unseal and Seal with the server reason when their ops are not offered', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps([INIT, UNSEAL, SEAL]),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: true }),
    });
    renderCard();

    for (const [name, op] of [
      ['Initialize', INIT],
      ['Unseal', UNSEAL],
      ['Seal', SEAL],
    ] as const) {
      const button = screen.getByRole('button', { name });
      await waitFor(() => expect(button.getAttribute('title')).toBe(REASON));
      expect((button as HTMLButtonElement).disabled).toBe(true);
      expect(button.getAttribute('data-capability-enabled')).toBe('false');
      expect(button.getAttribute('data-capability-op')).toBe(op);
    }

    fireEvent.click(screen.getByRole('button', { name: 'Seal' }));
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('shows not applicable for a prefix tenant and disables every barrier control', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ isolation: 'prefix', sealed: false, initialized: false, strategy: '' }),
    });
    renderCard();

    const na = await screen.findByTestId('tenant-barrier-not-applicable');
    expect(na.textContent).toBe('Not applicable: prefix isolation');
    const status = screen.getByTestId('tenant-barrier-status');
    expect(status.textContent).not.toMatch(/sealed/i);
    expect(status.textContent).not.toMatch(/initialized/i);

    for (const name of ['Initialize', 'Unseal', 'Seal']) {
      expect((screen.getByRole('button', { name }) as HTMLButtonElement).disabled).toBe(true);
    }
    expect((screen.getByTestId('tenant-barrier-init-passphrase') as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByLabelText('Unseal passphrase') as HTMLInputElement).disabled).toBe(true);

    fireEvent.click(screen.getByRole('button', { name: 'Seal' }));
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('keeps the barrier card for a barrier-isolated tenant', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'GET /api/v1/tenants/t1/barrier': barrier({ isolation: 'barrier', sealed: true, initialized: true }),
    });
    renderCard();

    const status = await screen.findByTestId('tenant-barrier-status');
    await waitFor(() => expect(status.textContent).toMatch(/sealed/i));
    expect(screen.queryByTestId('tenant-barrier-not-applicable')).toBeNull();
    await enabledButton('Seal');
  });

  it('does not read the status when the server does not offer it', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps([STATUS]),
      'GET /api/v1/tenants/t1/barrier': barrier({ sealed: true, initialized: true }),
    });
    renderCard();

    await screen.findByText(REASON);
    expect(statusReads(sent)).toBe(0);
  });
});
