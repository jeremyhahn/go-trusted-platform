import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import { TenantQuotaCheck } from './tenant-quota-check';

// #2067: the quotas page checks a resource amount against the tenant's quota
// through the SDK's TenantService.checkQuota (POST /tenants/{id}/quota-check),
// in the capability gate on that op.

const CHECK = 'POST /api/v1/tenants/{id}/quota-check';
const REASON = 'not-configured: tenant';

function caps(off: string[] = []): Answer {
  const capabilities = [CHECK].map((op) =>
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

function renderCard() {
  return render(withControlPlane(<TenantQuotaCheck tenantId="t1" />));
}

async function enabledButton(name: string) {
  const button = screen.getByRole('button', { name });
  await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
  return button;
}

function fill(resource: string, amount: string) {
  fireEvent.change(screen.getByLabelText('Resource'), { target: { value: resource } });
  fireEvent.change(screen.getByLabelText('Amount'), { target: { value: amount } });
}

describe('TenantQuotaCheck', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('checks a resource amount and shows the answer', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'POST /api/v1/tenants/t1/quota-check': ok({ tenantId: 't1', resource: 'vms', amount: 2, available: true }),
    });
    renderCard();

    fill('vms', '2');
    fireEvent.click(await enabledButton('Check quota'));

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/tenants/t1/quota-check',
        body: { resource: 'vms', amount: 2 },
      })
    );
    const result = await screen.findByTestId('tenant-quota-check-result');
    await waitFor(() => expect(result.textContent).toContain('Available'));
  });

  it('clears the answer when an input changes (F13)', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'POST /api/v1/tenants/t1/quota-check': ok({ tenantId: 't1', resource: 'vms', amount: 2, available: true }),
    });
    renderCard();

    fill('vms', '2');
    fireEvent.click(await enabledButton('Check quota'));
    const result = await screen.findByTestId('tenant-quota-check-result');
    await waitFor(() => expect(result.textContent).toContain('Available'));

    fireEvent.change(screen.getByLabelText('Amount'), { target: { value: '3' } });
    expect(result.textContent).toBe('');
  });

  it('clears a refused answer when an input changes (F13)', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'POST /api/v1/tenants/t1/quota-check': refused(400, 'bad amount'),
    });
    renderCard();

    fill('vms', '2');
    fireEvent.click(await enabledButton('Check quota'));
    await screen.findByRole('alert');

    fireEvent.change(screen.getByLabelText('Amount'), { target: { value: '3' } });
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('drops an answer that arrives after its inputs changed (F13)', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'POST /api/v1/tenants/t1/quota-check': ok({ tenantId: 't1', resource: 'vms', amount: 2, available: true }),
    });
    // Hold the check in flight until the amount has been edited.
    const inner = globalThis.fetch;
    let release: () => void = () => {};
    let posted = false;
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const res = await inner(input, init);
      if ((init?.method ?? 'GET').toUpperCase() === 'POST') {
        posted = true;
        await new Promise<void>((r) => (release = r));
      }
      return res;
    });
    renderCard();

    fill('vms', '2');
    fireEvent.click(await enabledButton('Check quota'));
    await waitFor(() => expect(posted).toBe(true));
    fireEvent.change(screen.getByLabelText('Amount'), { target: { value: '3' } });

    release();
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.getByTestId('tenant-quota-check-result').textContent).toBe('');
    await enabledButton('Check quota');
  });

  it('shows an exceeded quota as the server worded it', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'POST /api/v1/tenants/t1/quota-check': refused(429, 'quota exceeded for vms'),
    });
    renderCard();

    fill('vms', '500');
    fireEvent.click(await enabledButton('Check quota'));

    const result = await screen.findByTestId('tenant-quota-check-result');
    await waitFor(() => expect(result.textContent).toContain('quota exceeded for vms'));
  });

  it('shows an unavailable answer with the server message', async () => {
    stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'POST /api/v1/tenants/t1/quota-check': ok({
        tenantId: 't1',
        resource: 'vcpus',
        amount: 64,
        available: false,
        message: 'quota exceeded',
      }),
    });
    renderCard();

    fill('vcpus', '64');
    fireEvent.click(await enabledButton('Check quota'));

    const result = await screen.findByTestId('tenant-quota-check-result');
    await waitFor(() => expect(result.textContent).toContain('quota exceeded'));
    expect(result.textContent).not.toContain('Available');
  });

  it('never sends an amount past the safe integer range, which a JS number would round', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps(),
      'POST /api/v1/tenants/t1/quota-check': ok({ tenantId: 't1', resource: 'disk', available: true }),
    });
    renderCard();

    fill('disk', String(Number.MAX_SAFE_INTEGER));
    await enabledButton('Check quota');
    expect(screen.queryByTestId('tenant-quota-check-amount-too-large')).toBeNull();

    // 2^53 + 1 would go out as 2^53.
    fill('disk', '9007199254740993');
    const button = screen.getByRole('button', { name: 'Check quota' }) as HTMLButtonElement;
    await waitFor(() => expect(button.disabled).toBe(true));
    expect(screen.getByTestId('tenant-quota-check-amount-too-large')).toBeTruthy();
    fireEvent.click(button);
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });

  it('withholds the check the server does not offer', async () => {
    const sent = stubControlPlane({
      'GET /api/v1/capabilities': caps([CHECK]),
    });
    renderCard();

    const button = screen.getByRole('button', { name: 'Check quota' });
    await waitFor(() => expect(button.getAttribute('title')).toBe(REASON));
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(button.getAttribute('data-capability-enabled')).toBe('false');
    expect(button.getAttribute('data-capability-op')).toBe(CHECK);

    fireEvent.click(button);
    expect(sent.some((r) => r.method === 'POST')).toBe(false);
  });
});
