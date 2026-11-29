import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import EABCredentialsPage from './page';

// The EAB credentials page drives the real SDK client through the stubbed
// fetch (#2050): the list reads GET /eab/credentials, Create posts and shows
// the HMAC key once, a row opens GET /eab/credentials/{id}, Revoke and Delete
// run only after the confirm; every control is gated on the server's
// capabilities listing and a gated read is never fetched.

const LIST_PATH = 'GET /api/v1/eab/credentials';
const CREATE_PATH = 'POST /api/v1/eab/credentials';
const GET_OP = 'GET /api/v1/eab/credentials/{id:[0-9]+}';
const REVOKE_OP = 'POST /api/v1/eab/credentials/{id:[0-9]+}/revoke';
const DELETE_OP = 'DELETE /api/v1/eab/credentials/{id:[0-9]+}';
const CAPS_PATH = 'GET /api/v1/capabilities';

const EAB_OPS = [LIST_PATH, CREATE_PATH, GET_OP, REVOKE_OP, DELETE_OP];

function caps(off: string[] = []): Answer {
  const capabilities = EAB_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: eab' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const credential = {
  id: 5,
  keyId: 'kid-five',
  profileId: 7,
  tenantId: 'acme',
  expiresAt: '2026-12-01T00:00:00Z',
  status: 'ACTIVE',
  createdAt: '2026-11-01T00:00:00Z',
  updatedAt: '2026-11-01T00:00:00Z',
};

const listed = ok({ credentials: [credential], pagination: { page: 1, pageSize: 50, totalItems: 1, totalPages: 1 } });

function routes(extra: Record<string, Answer> = {}, off: string[] = []): Record<string, Answer> {
  return { [CAPS_PATH]: caps(off), [LIST_PATH]: listed, ...extra };
}

function renderPage() {
  render(withControlPlane(<EABCredentialsPage />));
}

async function click(name: string) {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }));
  });
}

async function waitEnabled(name: string) {
  await waitFor(() =>
    expect(screen.getByRole('button', { name }).getAttribute('data-capability-enabled')).toBe('true'),
  );
}

describe('EABCredentialsPage', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('lists the credentials through GET /eab/credentials', async () => {
    const sent = stubControlPlane(routes());
    renderPage();

    expect(await screen.findByText('kid-five')).toBeTruthy();
    expect(screen.getByText('ACTIVE', { selector: 'td' })).toBeTruthy();
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/eab/credentials')).toBe(true);
  });

  it('creates a credential and shows the HMAC key once', async () => {
    const sent = stubControlPlane(
      routes({
        [CREATE_PATH]: ok({
          status: { success: true, message: 'created' },
          credential: { ...credential, id: 6, keyId: 'kid-six', hmacKey: 'aG1hYy1rZXk' },
        }),
      }),
    );
    renderPage();

    await waitEnabled('Create');
    await click('Create');
    fireEvent.change(screen.getByLabelText('Profile ID'), { target: { value: '7' } });
    fireEvent.change(screen.getByLabelText('Expires in (seconds)'), { target: { value: '3600' } });
    await waitEnabled('Create credential');
    await click('Create credential');

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/eab/credentials',
        body: { profileId: 7, tenantId: '', expiresInSeconds: 3600 },
      }),
    );
    expect((await screen.findByTestId('eab-hmac-key')).textContent).toBe('aG1hYy1rZXk');
    expect(screen.getByText(/not shown again/i)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Copy HMAC key' })).toBeTruthy();
  });

  it('opens a credential through GET /eab/credentials/{id}', async () => {
    const sent = stubControlPlane(routes({ 'GET /api/v1/eab/credentials/5': ok({ credential }) }));
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('View kid-five');
    await click('View kid-five');

    await waitFor(() => expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/eab/credentials/5')).toBe(true));
    expect((await screen.findByTestId('eab-detail')).textContent).toContain('kid-five');
  });

  it('revokes a credential after the confirm', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const sent = stubControlPlane(
      routes({ 'POST /api/v1/eab/credentials/5/revoke': ok({ status: { success: true, message: 'revoked' } }) }),
    );
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('Revoke kid-five');
    await click('Revoke kid-five');

    await waitFor(() =>
      expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/eab/credentials/5/revoke')).toBe(true),
    );
    expect(window.confirm).toHaveBeenCalled();
  });

  it('deletes a credential after the confirm, and sends nothing when cancelled', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const sent = stubControlPlane(
      routes({ 'DELETE /api/v1/eab/credentials/5': ok({ status: { success: true, message: 'deleted' } }) }),
    );
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('Delete kid-five');
    await click('Delete kid-five');
    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);

    confirm.mockReturnValue(true);
    await click('Delete kid-five');
    await waitFor(() =>
      expect(sent.some((r) => r.method === 'DELETE' && r.path === '/api/v1/eab/credentials/5')).toBe(true),
    );
  });

  it("shows the server's reason when Create is refused", async () => {
    stubControlPlane(routes({ [CREATE_PATH]: refused(403, 'forbidden') }));
    renderPage();

    await waitEnabled('Create');
    await click('Create');
    fireEvent.change(screen.getByLabelText('Profile ID'), { target: { value: '7' } });
    await waitEnabled('Create credential');
    await click('Create credential');

    const toast = await screen.findByText('CreateCredential failed: forbidden');
    expect(toast.getAttribute('data-variant')).toBe('destructive');
    expect(screen.queryByTestId('eab-hmac-key')).toBeNull();
  });

  it('withholds the controls the server does not offer and fetches no gated read', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    // The list is off, so the row controls come from nowhere; check Create here
    // and the row controls with the list on below.
    const sent = stubControlPlane(routes({}, [LIST_PATH, CREATE_PATH]));
    renderPage();

    await waitFor(() => {
      const button = screen.getByRole('button', { name: 'Create' }) as HTMLButtonElement;
      expect(button.getAttribute('data-capability-enabled')).toBe('false');
      expect(button.getAttribute('title')).toBe('not-configured: eab');
      expect(button.disabled).toBe(true);
    });
    expect(await screen.findByText('not-configured: eab', { selector: '[data-testid="eab-list-withheld"]' })).toBeTruthy();
    expect(sent.some((r) => r.path.startsWith('/api/v1/eab/'))).toBe(false);
    expect(confirm).not.toHaveBeenCalled();
  });

  it('disables the row controls whose op is off', async () => {
    const sent = stubControlPlane(routes({}, [GET_OP, REVOKE_OP, DELETE_OP]));
    renderPage();

    await screen.findByText('kid-five');
    for (const name of ['View kid-five', 'Revoke kid-five', 'Delete kid-five']) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe('not-configured: eab');
        expect(button.disabled).toBe(true);
      });
      await click(name);
    }
    expect(sent.some((r) => r.path.startsWith('/api/v1/eab/credentials/'))).toBe(false);
  });
});
