import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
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
const KEY_OP = 'GET /api/v1/eab/credentials/key/{key}';
const VALIDATE_OP = 'POST /api/v1/eab/credentials/validate';
const QRCODE_OP = 'GET /api/v1/eab/credentials/{id:[0-9]+}/qrcode';
const URL_OP = 'GET /api/v1/eab/credentials/{id:[0-9]+}/url';
const USED_OP = 'POST /api/v1/eab/credentials/{id:[0-9]+}/used';
const CLEANUP_OP = 'POST /api/v1/eab/credentials/cleanup';
const CAPS_PATH = 'GET /api/v1/capabilities';

const EAB_OPS = [
  LIST_PATH,
  CREATE_PATH,
  GET_OP,
  REVOKE_OP,
  DELETE_OP,
  KEY_OP,
  VALIDATE_OP,
  QRCODE_OP,
  URL_OP,
  USED_OP,
  CLEANUP_OP,
];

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
  // The wire values: protojson sends a uint64 as a decimal string and an enum
  // by its full name.
  profileId: '7',
  tenantId: 'acme',
  expiresAt: '2026-12-01T00:00:00Z',
  status: 'EAB_CREDENTIAL_STATUS_ACTIVE',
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

function rowOf(keyId: string): HTMLElement {
  const row = screen.getByText(keyId).closest('tr');
  if (!row) throw new Error(`no table row for ${keyId}`);
  return row;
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
        body: { profileId: '7', tenantId: '', expiresInSeconds: 3600 },
      }),
    );
    expect((await screen.findByTestId('eab-hmac-key')).textContent).toBe('aG1hYy1rZXk');
    expect(screen.getByText(/not shown again/i)).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Copy HMAC key' })).toBeTruthy();
  });

  // Closing the dialog does not cancel the server call, and the HMAC key is
  // returned only once: the dialog must stay open until the answer is shown.
  it('keeps the Create dialog open while creation is pending and shows the HMAC key when it answers', async () => {
    stubControlPlane(
      routes({
        [CREATE_PATH]: ok({
          status: { success: true, message: 'created' },
          credential: { ...credential, id: 6, keyId: 'kid-six', hmacKey: 'aG1hYy1rZXk' },
        }),
      }),
    );
    let release!: () => void;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const answer = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input);
        const method = (input instanceof Request ? input.method : init?.method ?? 'GET').toUpperCase();
        if (method === 'POST' && new URL(url, 'http://localhost').pathname === '/api/v1/eab/credentials') await held;
        return answer(input, init);
      }),
    );
    renderPage();

    await waitEnabled('Create');
    await click('Create');
    fireEvent.change(screen.getByLabelText('Profile ID'), { target: { value: '7' } });
    await waitEnabled('Create credential');
    await click('Create credential');

    await click('Cancel');
    await act(async () => {
      fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
    });
    expect(screen.getByRole('dialog')).toBeTruthy();
    expect((screen.getByRole('button', { name: 'Cancel' }) as HTMLButtonElement).disabled).toBe(true);

    await act(async () => {
      release();
    });
    expect((await screen.findByTestId('eab-hmac-key')).textContent).toBe('aG1hYy1rZXk');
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

  it('revokes a credential after the confirm and shows the status the list answers on refetch', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const answers = routes({
      'POST /api/v1/eab/credentials/5/revoke': ok({ status: { success: true, message: 'revoked' } }),
    });
    const sent = stubControlPlane(answers);
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('Revoke kid-five');
    expect(rowOf('kid-five').textContent).toContain('ACTIVE');
    // From here on the server's list carries the revoked status.
    answers[LIST_PATH] = ok({
      credentials: [{ ...credential, status: 'EAB_CREDENTIAL_STATUS_REVOKED' }],
      pagination: { page: 1, pageSize: 50, totalItems: 1, totalPages: 1 },
    });
    await click('Revoke kid-five');

    await waitFor(() =>
      expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/eab/credentials/5/revoke')).toBe(true),
    );
    expect(window.confirm).toHaveBeenCalled();
    expect((await screen.findByText(/^Credential revoked/)).getAttribute('data-variant')).toBe('success');
    await waitFor(() => expect(rowOf('kid-five').textContent).toContain('REVOKED'));
    expect((screen.getByRole('button', { name: 'Revoke kid-five' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('deletes a credential after the confirm, and sends nothing when cancelled', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const answers = routes({
      'DELETE /api/v1/eab/credentials/5': ok({ status: { success: true, message: 'deleted' } }),
    });
    const sent = stubControlPlane(answers);
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('Delete kid-five');
    await click('Delete kid-five');
    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);
    expect(screen.getByText('kid-five')).toBeTruthy();

    // From here on the server's list no longer carries the deleted credential.
    answers[LIST_PATH] = ok({ credentials: [], pagination: { page: 1, pageSize: 50, totalItems: 0, totalPages: 0 } });
    confirm.mockReturnValue(true);
    await click('Delete kid-five');
    await waitFor(() =>
      expect(sent.some((r) => r.method === 'DELETE' && r.path === '/api/v1/eab/credentials/5')).toBe(true),
    );
    await waitFor(() => expect(screen.queryByText('kid-five')).toBeNull());
    expect(screen.queryByRole('button', { name: 'Delete kid-five' })).toBeNull();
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

  it('looks a credential up by key ID through GET /eab/credentials/key/{key}', async () => {
    const sent = stubControlPlane(routes({ 'GET /api/v1/eab/credentials/key/kid-five': ok({ credential }) }));
    renderPage();

    const lookup = await screen.findByTestId('eab-lookup');
    fireEvent.change(within(lookup).getByLabelText('Key ID'), { target: { value: 'kid-five' } });
    await waitEnabled('Look up');
    await click('Look up');

    await waitFor(() =>
      expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/eab/credentials/key/kid-five')).toBe(true),
    );
    expect((await screen.findByTestId('eab-lookup-result')).textContent).toContain('kid-five');
  });

  it('validates a key ID and HMAC key, showing Valid or the server error', async () => {
    const answers: Answer[] = [
      ok({ valid: true, credential, errorMessage: '', timestamp: '2026-11-29T00:00:00Z' }),
      ok({ valid: false, errorMessage: 'hmac key mismatch', timestamp: '2026-11-29T00:00:00Z' }),
    ];
    const sent = stubControlPlane(routes({ 'POST /api/v1/eab/credentials/validate': answers[0] }));
    renderPage();

    const form = await screen.findByTestId('eab-validate');
    const hmac = within(form).getByLabelText('HMAC key') as HTMLInputElement;
    expect(hmac.type).toBe('password');
    fireEvent.change(within(form).getByLabelText('Key ID'), { target: { value: 'kid-five' } });
    fireEvent.change(hmac, { target: { value: 'c2VjcmV0' } });
    await waitEnabled('Validate');
    await click('Validate');

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/eab/credentials/validate',
        body: { keyId: 'kid-five', hmacKey: 'c2VjcmV0' },
      }),
    );
    expect((await screen.findByTestId('eab-validate-result')).textContent).toBe('Valid');
    expect(screen.queryByText('c2VjcmV0')).toBeNull();

    cleanup();
    vi.unstubAllGlobals();
    stubControlPlane(routes({ 'POST /api/v1/eab/credentials/validate': answers[1] }));
    renderPage();
    const again = await screen.findByTestId('eab-validate');
    fireEvent.change(within(again).getByLabelText('Key ID'), { target: { value: 'kid-five' } });
    fireEvent.change(within(again).getByLabelText('HMAC key'), { target: { value: 'd3Jvbmc' } });
    await waitEnabled('Validate');
    await click('Validate');
    expect((await screen.findByTestId('eab-validate-result')).textContent).toBe('hmac key mismatch');
  });

  it('shows the QR code and the enrollment URL in the detail panel', async () => {
    const sent = stubControlPlane(
      routes({
        'GET /api/v1/eab/credentials/5': ok({ credential }),
        'GET /api/v1/eab/credentials/5/qrcode': ok({ qrCode: 'iVBORw0KGgo', contentType: 'image/png', timestamp: '' }),
        'GET /api/v1/eab/credentials/5/url': ok({ url: 'https://ca.example.test/acme/enroll/kid-five', timestamp: '' }),
      }),
    );
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await screen.findByTestId('eab-detail');

    await waitEnabled('Show QR code');
    await click('Show QR code');
    const img = (await screen.findByTestId('eab-qrcode')) as HTMLImageElement;
    expect(img.getAttribute('src')).toBe('data:image/png;base64,iVBORw0KGgo');
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/eab/credentials/5/qrcode')).toBe(true);

    await waitEnabled('Get enrollment URL');
    await click('Get enrollment URL');
    expect((await screen.findByTestId('eab-enrollment-url')).textContent).toBe(
      'https://ca.example.test/acme/enroll/kid-five',
    );
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/eab/credentials/5/url')).toBe(true);
  });

  it('disables lookup, validate, QR code and URL when their ops are off', async () => {
    const sent = stubControlPlane(
      routes({ 'GET /api/v1/eab/credentials/5': ok({ credential }) }, [KEY_OP, VALIDATE_OP, QRCODE_OP, URL_OP]),
    );
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await screen.findByTestId('eab-detail');
    for (const name of ['Look up', 'Validate', 'Show QR code', 'Get enrollment URL']) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe('not-configured: eab');
        expect(button.disabled).toBe(true);
      });
      await click(name);
    }
    expect(
      sent.some(
        (r) =>
          r.path.startsWith('/api/v1/eab/credentials/key/') ||
          r.path === '/api/v1/eab/credentials/validate' ||
          r.path.endsWith('/qrcode') ||
          r.path.endsWith('/url'),
      ),
    ).toBe(false);
  });

  it('marks the open credential used through POST /eab/credentials/{id}/used after the confirm', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const sent = stubControlPlane(
      routes({
        'GET /api/v1/eab/credentials/5': ok({ credential }),
        'POST /api/v1/eab/credentials/5/used': ok({ status: { success: true, message: 'used' } }),
      }),
    );
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await screen.findByTestId('eab-detail');

    await waitEnabled('Mark used');
    await click('Mark used');
    await waitFor(() =>
      expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/eab/credentials/5/used')).toBe(true),
    );
    expect(window.confirm).toHaveBeenCalled();
    const toast = await screen.findByText(/^Credential marked used/);
    expect(toast.getAttribute('data-variant')).toBe('success');
  });

  it('cleans up expired credentials through POST /eab/credentials/cleanup after the confirm and shows the count', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const sent = stubControlPlane(
      routes({
        [CLEANUP_OP]: ok({ deletedCount: 3, status: { success: true, message: '' } }),
      }),
    );
    renderPage();

    await waitEnabled('Clean up expired');
    await click('Clean up expired');
    expect(sent.some((r) => r.path === '/api/v1/eab/credentials/cleanup')).toBe(false);

    confirm.mockReturnValue(true);
    fireEvent.change(screen.getByLabelText('Cleanup tenant ID (optional)'), { target: { value: 'acme' } });
    await click('Clean up expired');
    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/eab/credentials/cleanup',
        body: { tenantId: 'acme' },
      }),
    );
    expect((await screen.findByTestId('eab-cleanup-result')).textContent).toBe('Removed 3 expired credentials');
  });

  it("shows the server's reason when cleanup is refused", async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    stubControlPlane(routes({ [CLEANUP_OP]: refused(403, 'forbidden') }));
    renderPage();

    await waitEnabled('Clean up expired');
    await click('Clean up expired');

    const toast = await screen.findByText('CleanupExpiredCredentials failed: forbidden');
    expect(toast.getAttribute('data-variant')).toBe('destructive');
    expect(screen.queryByTestId('eab-cleanup-result')).toBeNull();
  });

  it('disables Mark used and Clean up expired when their ops are off', async () => {
    const sent = stubControlPlane(
      routes({ 'GET /api/v1/eab/credentials/5': ok({ credential }) }, [USED_OP, CLEANUP_OP]),
    );
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await screen.findByTestId('eab-detail');
    for (const name of ['Mark used', 'Clean up expired']) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe('not-configured: eab');
        expect(button.disabled).toBe(true);
      });
      await click(name);
    }
    expect(sent.some((r) => r.path.endsWith('/used') || r.path.endsWith('/cleanup'))).toBe(false);
  });

  it('enables Revoke and Mark used for a credential the server reports as EAB_CREDENTIAL_STATUS_ACTIVE', async () => {
    stubControlPlane(routes({ 'GET /api/v1/eab/credentials/5': ok({ credential }) }));
    renderPage();

    await screen.findByText('kid-five');
    expect(screen.getByText('ACTIVE', { selector: 'td' })).toBeTruthy();
    await waitEnabled('Revoke kid-five');
    expect((screen.getByRole('button', { name: 'Revoke kid-five' }) as HTMLButtonElement).disabled).toBe(false);

    await waitEnabled('View kid-five');
    await click('View kid-five');
    await screen.findByTestId('eab-detail');
    await waitEnabled('Mark used');
    expect((screen.getByRole('button', { name: 'Mark used' }) as HTMLButtonElement).disabled).toBe(false);
  });

  it('creates a credential for a profile ID above 2^53 without rounding it', async () => {
    const sent = stubControlPlane(
      routes({
        [CREATE_PATH]: ok({
          status: { success: true, message: 'created' },
          credential: { ...credential, id: 6, keyId: 'kid-six', profileId: '18446744073709551615', hmacKey: 'aG1hYy1rZXk' },
        }),
      }),
    );
    renderPage();

    await waitEnabled('Create');
    await click('Create');
    fireEvent.change(screen.getByLabelText('Profile ID'), { target: { value: '18446744073709551615' } });
    await waitEnabled('Create credential');
    await click('Create credential');

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/eab/credentials',
        body: { profileId: '18446744073709551615', tenantId: '' },
      }),
    );
  });

  it.each(['-1', '0', '1.5'])('refuses the expiry %s instead of creating a credential that never expires', async (value) => {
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
    fireEvent.change(screen.getByLabelText('Expires in (seconds)'), { target: { value } });
    await waitEnabled('Create credential');
    expect((screen.getByRole('button', { name: 'Create credential' }) as HTMLButtonElement).disabled).toBe(true);
    await click('Create credential');

    expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/eab/credentials')).toBe(false);
  });

  // The server turns the seconds into a Go time.Duration (int64 nanoseconds):
  // past 9223372036 s it wraps, 18446744074 s to about 0.29 s.
  it.each(['9223372037', '18446744074', '9007199254740991'])(
    'refuses the expiry %s that would overflow the server duration',
    async (value) => {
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
      fireEvent.change(screen.getByLabelText('Expires in (seconds)'), { target: { value } });
      await waitEnabled('Create credential');
      expect((screen.getByRole('button', { name: 'Create credential' }) as HTMLButtonElement).disabled).toBe(true);
      await click('Create credential');

      expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/eab/credentials')).toBe(false);
    },
  );

  it('sends the longest expiry the server duration holds, 9223372036 seconds', async () => {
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
    fireEvent.change(screen.getByLabelText('Expires in (seconds)'), { target: { value: '9223372036' } });
    await waitEnabled('Create credential');
    await click('Create credential');

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/eab/credentials',
        body: { profileId: '7', tenantId: '', expiresInSeconds: 9223372036 },
      }),
    );
  });

  // A delivery answer (QR code or enrollment URL) for credential 5 that lands
  // after the operator has opened credential 6 must not show under 6.
  async function lateDelivery(suffix: '/5/qrcode' | '/5/url', button: string, testId: string) {
    const six = { ...credential, id: 6, keyId: 'kid-six' };
    stubControlPlane(
      routes({
        [LIST_PATH]: ok({ credentials: [credential, six], pagination: { page: 1, pageSize: 50, totalItems: 2, totalPages: 1 } }),
        'GET /api/v1/eab/credentials/5': ok({ credential }),
        'GET /api/v1/eab/credentials/6': ok({ credential: six }),
        'GET /api/v1/eab/credentials/5/qrcode': ok({ qrCode: 'iVBORw0KGgo', contentType: 'image/png', timestamp: '' }),
        'GET /api/v1/eab/credentials/5/url': ok({ url: 'https://ca.example.test/acme/enroll/kid-five', timestamp: '' }),
      }),
    );
    let release!: () => void;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const answer = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input);
        if (new URL(url, 'http://localhost').pathname.endsWith(suffix)) await held;
        return answer(input, init);
      }),
    );
    renderPage();

    await screen.findByText('kid-six');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-five'));
    await waitEnabled(button);
    await click(button);
    await click('View kid-six');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-six'));

    await act(async () => {
      release();
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expect(screen.queryByTestId(testId)).toBeNull();
  }

  it('shows a QR code only under the credential it was asked for', async () => {
    await lateDelivery('/5/qrcode', 'Show QR code', 'eab-qrcode');
  });

  it('shows an enrollment URL only under the credential it was asked for', async () => {
    await lateDelivery('/5/url', 'Get enrollment URL', 'eab-enrollment-url');
  });

  // The View buttons stay enabled while a request is in flight, so an answer
  // for credential 5 arriving after the operator opened credential 6 must not
  // swap the panel (and the Mark used and delivery targets) back to 5.
  function holdTwoCredentials(suffix: string, extra: Record<string, Answer> = {}, method?: string): () => void {
    const six = { ...credential, id: 6, keyId: 'kid-six' };
    stubControlPlane(
      routes({
        [LIST_PATH]: ok({ credentials: [credential, six], pagination: { page: 1, pageSize: 50, totalItems: 2, totalPages: 1 } }),
        'GET /api/v1/eab/credentials/5': ok({ credential }),
        'GET /api/v1/eab/credentials/6': ok({ credential: six }),
        ...extra,
      }),
    );
    let release!: () => void;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const answer = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input);
        const verb = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
        if (new URL(url, 'http://localhost').pathname.endsWith(suffix) && (!method || verb === method)) await held;
        return answer(input, init);
      }),
    );
    return release;
  }

  async function releaseLate(release: () => void) {
    await act(async () => {
      release();
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
  }

  it('keeps the credential opened last when an earlier View answers late', async () => {
    const release = holdTwoCredentials('/credentials/5');
    renderPage();

    await screen.findByText('kid-six');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await click('View kid-six');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-six'));

    await releaseLate(release);
    expect(screen.getByTestId('eab-detail').textContent).toContain('kid-six');
    expect(screen.getByTestId('eab-detail').textContent).not.toContain('kid-five');
  });

  it('keeps the credential opened last when an earlier Mark used answers late', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const release = holdTwoCredentials('/credentials/5/used', {
      'POST /api/v1/eab/credentials/5/used': ok({ status: { success: true, message: 'used' } }),
    });
    renderPage();

    await screen.findByText('kid-six');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-five'));
    await waitEnabled('Mark used');
    await click('Mark used');
    await click('View kid-six');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-six'));

    await releaseLate(release);
    const detail = screen.getByTestId('eab-detail').textContent;
    expect(detail).toContain('kid-six');
    expect(detail).not.toContain('kid-five');
    expect(detail).not.toContain('USED');
  });

  it('revoking the open credential shows REVOKED in its detail and disables Mark used', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    stubControlPlane(
      routes({
        'GET /api/v1/eab/credentials/5': ok({ credential }),
        'POST /api/v1/eab/credentials/5/revoke': ok({ status: { success: true, message: 'revoked' } }),
      }),
    );
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('ACTIVE'));
    await waitEnabled('Mark used');
    expect((screen.getByRole('button', { name: 'Mark used' }) as HTMLButtonElement).disabled).toBe(false);

    await waitEnabled('Revoke kid-five');
    await click('Revoke kid-five');
    await screen.findByText(/^Credential revoked/);
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('REVOKED'));
    expect((screen.getByRole('button', { name: 'Mark used' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('keeps the credential opened last when an earlier Revoke answers late', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const release = holdTwoCredentials('/credentials/5/revoke', {
      'POST /api/v1/eab/credentials/5/revoke': ok({ status: { success: true, message: 'revoked' } }),
    });
    renderPage();

    await screen.findByText('kid-six');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-five'));
    await waitEnabled('Revoke kid-five');
    await click('Revoke kid-five');
    await click('View kid-six');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-six'));

    await releaseLate(release);
    await screen.findByText(/^Credential revoked/);
    const detail = screen.getByTestId('eab-detail').textContent;
    expect(detail).toContain('kid-six');
    expect(detail).toContain('ACTIVE');
    expect(detail).not.toContain('REVOKED');
    expect((screen.getByRole('button', { name: 'Mark used' }) as HTMLButtonElement).disabled).toBe(false);
  });

  // Holds the write on credential 5 and the View of credential 6 apart, so the
  // write can answer first and the View after it.
  function holdWriteAndViewSix(writeSuffix: string, extra: Record<string, Answer>): {
    releaseWrite: () => void;
    releaseView: () => void;
  } {
    const six = { ...credential, id: 6, keyId: 'kid-six' };
    stubControlPlane(
      routes({
        [LIST_PATH]: ok({ credentials: [credential, six], pagination: { page: 1, pageSize: 50, totalItems: 2, totalPages: 1 } }),
        'GET /api/v1/eab/credentials/5': ok({ credential }),
        'GET /api/v1/eab/credentials/6': ok({ credential: six }),
        ...extra,
      }),
    );
    let releaseWrite!: () => void;
    const heldWrite = new Promise<void>((resolve) => {
      releaseWrite = resolve;
    });
    let releaseView!: () => void;
    const heldView = new Promise<void>((resolve) => {
      releaseView = resolve;
    });
    const answer = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input);
        const verb = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
        const path = new URL(url, 'http://localhost').pathname;
        if (verb === 'POST' && path.endsWith(writeSuffix)) await heldWrite;
        if (verb === 'GET' && path.endsWith('/credentials/6')) await heldView;
        return answer(input, init);
      }),
    );
    return { releaseWrite, releaseView };
  }

  it('opens another credential whose View answers after a Revoke of the open one completed', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const { releaseWrite, releaseView } = holdWriteAndViewSix('/credentials/5/revoke', {
      'POST /api/v1/eab/credentials/5/revoke': ok({ status: { success: true, message: 'revoked' } }),
    });
    renderPage();

    await screen.findByText('kid-six');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-five'));
    await waitEnabled('Revoke kid-five');
    await click('Revoke kid-five');
    await click('View kid-six');

    await releaseLate(releaseWrite);
    await screen.findByText(/^Credential revoked/);
    await releaseLate(releaseView);
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-six'));
    expect(screen.getByTestId('eab-detail').textContent).toContain('ACTIVE');
  });

  it('opens another credential whose View answers after a Mark used of the open one completed', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const { releaseWrite, releaseView } = holdWriteAndViewSix('/credentials/5/used', {
      'POST /api/v1/eab/credentials/5/used': ok({ status: { success: true, message: 'used' } }),
    });
    renderPage();

    await screen.findByText('kid-six');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-five'));
    await waitFor(() =>
      expect((screen.getByRole('button', { name: 'Mark used' }) as HTMLButtonElement).disabled).toBe(false),
    );
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Mark used' }));
    });
    await click('View kid-six');

    await releaseLate(releaseWrite);
    await screen.findByText(/^Credential marked used/);
    await releaseLate(releaseView);
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-six'));
    expect(screen.getByTestId('eab-detail').textContent).toContain('ACTIVE');
  });

  it('clears the verdict when the key ID or HMAC key is edited after validation', async () => {
    stubControlPlane(
      routes({
        'POST /api/v1/eab/credentials/validate': ok({
          valid: true,
          credential,
          errorMessage: '',
          timestamp: '2026-11-29T00:00:00Z',
        }),
      }),
    );
    renderPage();

    const form = await screen.findByTestId('eab-validate');
    const keyId = within(form).getByLabelText('Key ID');
    const hmac = within(form).getByLabelText('HMAC key');
    fireEvent.change(keyId, { target: { value: 'kid-five' } });
    fireEvent.change(hmac, { target: { value: 'c2VjcmV0' } });
    await waitEnabled('Validate');
    await click('Validate');
    expect((await screen.findByTestId('eab-validate-result')).textContent).toBe('Valid');

    fireEvent.change(hmac, { target: { value: 'b3RoZXI' } });
    expect(screen.queryByTestId('eab-validate-result')).toBeNull();
    // Putting the validated pair back does not bring the old verdict back.
    fireEvent.change(hmac, { target: { value: 'c2VjcmV0' } });
    expect(screen.queryByTestId('eab-validate-result')).toBeNull();

    await waitEnabled('Validate');
    await click('Validate');
    expect((await screen.findByTestId('eab-validate-result')).textContent).toBe('Valid');
    fireEvent.change(keyId, { target: { value: 'kid-six' } });
    expect(screen.queryByTestId('eab-validate-result')).toBeNull();
  });

  it('drops a validation answer for a pair edited while the request was pending', async () => {
    stubControlPlane(
      routes({
        'POST /api/v1/eab/credentials/validate': ok({
          valid: true,
          credential,
          errorMessage: '',
          timestamp: '2026-11-29T00:00:00Z',
        }),
      }),
    );
    let release!: () => void;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const answer = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input);
        if (new URL(url, 'http://localhost').pathname.endsWith('/credentials/validate')) await held;
        return answer(input, init);
      }),
    );
    renderPage();

    const form = await screen.findByTestId('eab-validate');
    const hmac = within(form).getByLabelText('HMAC key');
    fireEvent.change(within(form).getByLabelText('Key ID'), { target: { value: 'kid-five' } });
    fireEvent.change(hmac, { target: { value: 'c2VjcmV0' } });
    await waitEnabled('Validate');
    await click('Validate');
    fireEvent.change(hmac, { target: { value: 'b3RoZXI' } });

    await releaseLate(release);
    expect(screen.queryByTestId('eab-validate-result')).toBeNull();
    // Even back on the submitted pair, an answer dropped while edited stays dropped.
    fireEvent.change(hmac, { target: { value: 'c2VjcmV0' } });
    expect(screen.queryByTestId('eab-validate-result')).toBeNull();
  });

  // Answers the first GET /eab/credentials/5 at once and holds the second until
  // released; returns the release and the stub that records every request.
  function holdSecondView(extra: Record<string, Answer>): { release: () => void; calls: string[] } {
    stubControlPlane(routes({ 'GET /api/v1/eab/credentials/5': ok({ credential }), ...extra }));
    let release!: () => void;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    const answer = globalThis.fetch;
    const calls: string[] = [];
    let views = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input);
        const verb = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
        const path = new URL(url, 'http://localhost').pathname;
        calls.push(`${verb} ${path}`);
        if (verb === 'GET' && path.endsWith('/credentials/5') && ++views === 2) await held;
        return answer(input, init);
      }),
    );
    return { release, calls };
  }

  it('a View that answers ACTIVE after Revoke completed leaves the panel REVOKED and Mark used disabled', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const { release, calls } = holdSecondView({
      'POST /api/v1/eab/credentials/5/revoke': ok({ status: { success: true, message: 'revoked' } }),
      'POST /api/v1/eab/credentials/5/used': ok({ status: { success: true, message: 'used' } }),
    });
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('ACTIVE'));
    // The second View captures ACTIVE and is held past the revocation.
    await click('View kid-five');
    await waitEnabled('Revoke kid-five');
    await click('Revoke kid-five');
    await screen.findByText(/^Credential revoked/);
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('REVOKED'));

    await releaseLate(release);
    expect(screen.getByTestId('eab-detail').textContent).toContain('REVOKED');
    expect(screen.getByTestId('eab-detail').textContent).not.toContain('ACTIVE');
    const markUsed = screen.getByRole('button', { name: 'Mark used' }) as HTMLButtonElement;
    expect(markUsed.disabled).toBe(true);
    await act(async () => {
      fireEvent.click(markUsed);
    });
    expect(calls.some((c) => c.endsWith('/used'))).toBe(false);
  });

  // Answers the first GET /eab/credentials/5 at once, holds the POST whose path
  // ends with writeSuffix until releaseWrite and the second GET until
  // releaseView; returns both releases and the stub's record of every request.
  function holdWriteAndSecondView(
    writeSuffix: string,
    extra: Record<string, Answer>,
  ): { releaseWrite: () => void; releaseView: () => void; calls: string[] } {
    stubControlPlane(routes({ 'GET /api/v1/eab/credentials/5': ok({ credential }), ...extra }));
    let releaseWrite!: () => void;
    const heldWrite = new Promise<void>((resolve) => {
      releaseWrite = resolve;
    });
    let releaseView!: () => void;
    const heldView = new Promise<void>((resolve) => {
      releaseView = resolve;
    });
    const answer = globalThis.fetch;
    const calls: string[] = [];
    let views = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input);
        const verb = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
        const path = new URL(url, 'http://localhost').pathname;
        calls.push(`${verb} ${path}`);
        if (verb === 'POST' && path.endsWith(writeSuffix)) await heldWrite;
        if (verb === 'GET' && path.endsWith('/credentials/5') && ++views === 2) await heldView;
        return answer(input, init);
      }),
    );
    return { releaseWrite, releaseView, calls };
  }

  it('a View started while Revoke is pending that answers ACTIVE after it leaves the panel REVOKED and Mark used disabled', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const { releaseWrite, releaseView, calls } = holdWriteAndSecondView('/credentials/5/revoke', {
      'POST /api/v1/eab/credentials/5/revoke': ok({ status: { success: true, message: 'revoked' } }),
      'POST /api/v1/eab/credentials/5/used': ok({ status: { success: true, message: 'used' } }),
    });
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('ACTIVE'));
    await waitEnabled('Revoke kid-five');
    await click('Revoke kid-five');
    // The second View is sent while the revocation is pending and captures ACTIVE.
    await click('View kid-five');
    await waitFor(() => expect(calls.filter((c) => c === 'GET /api/v1/eab/credentials/5').length).toBe(2));

    await releaseLate(releaseWrite);
    await screen.findByText(/^Credential revoked/);
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('REVOKED'));

    await releaseLate(releaseView);
    expect(screen.getByTestId('eab-detail').textContent).toContain('REVOKED');
    expect(screen.getByTestId('eab-detail').textContent).not.toContain('ACTIVE');
    const markUsed = screen.getByRole('button', { name: 'Mark used' }) as HTMLButtonElement;
    expect(markUsed.disabled).toBe(true);
    await act(async () => {
      fireEvent.click(markUsed);
    });
    expect(calls.some((c) => c.endsWith('/used'))).toBe(false);
  });

  it('a View started while Mark used is pending that answers ACTIVE after it leaves the panel USED', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const { releaseWrite, releaseView, calls } = holdWriteAndSecondView('/credentials/5/used', {
      'POST /api/v1/eab/credentials/5/used': ok({ status: { success: true, message: 'used' } }),
    });
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('ACTIVE'));
    await waitEnabled('Mark used');
    await click('Mark used');
    // The second View is sent while Mark used is pending and captures ACTIVE.
    await click('View kid-five');
    await waitFor(() => expect(calls.filter((c) => c === 'GET /api/v1/eab/credentials/5').length).toBe(2));

    await releaseLate(releaseWrite);
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('USED'));

    await releaseLate(releaseView);
    expect(screen.getByTestId('eab-detail').textContent).toContain('USED');
    expect(screen.getByTestId('eab-detail').textContent).not.toContain('ACTIVE');
  });

  it('disables Revoke on the open row while its Mark used is pending', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const release = holdTwoCredentials('/credentials/5/used', {
      'POST /api/v1/eab/credentials/5/used': ok({ status: { success: true, message: 'used' } }),
    });
    renderPage();

    await screen.findByText('kid-five');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-five'));
    await waitEnabled('Revoke kid-five');
    expect((screen.getByRole('button', { name: 'Revoke kid-five' }) as HTMLButtonElement).disabled).toBe(false);
    await waitEnabled('Mark used');
    await click('Mark used');
    await waitFor(() =>
      expect((screen.getByRole('button', { name: 'Revoke kid-five' }) as HTMLButtonElement).disabled).toBe(true),
    );

    await releaseLate(release);
    await screen.findByText(/^Credential marked used/);
  });

  const DELETED_FIVE = { 'DELETE /api/v1/eab/credentials/5': ok({ status: { success: true, message: 'deleted' } }) };

  it('keeps the credential opened last when an earlier Delete answers late', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const release = holdTwoCredentials('/credentials/5', DELETED_FIVE, 'DELETE');
    renderPage();

    await screen.findByText('kid-six');
    await waitEnabled('View kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-five'));
    await waitEnabled('Delete kid-five');
    await click('Delete kid-five');
    await click('View kid-six');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-six'));

    await releaseLate(release);
    await screen.findByText(/^Credential deleted/);
    const detail = screen.getByTestId('eab-detail').textContent;
    expect(detail).toContain('kid-six');
    expect(detail).not.toContain('kid-five');
  });

  it('closes the deleted credential when it is opened while its Delete is pending', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const release = holdTwoCredentials('/credentials/5', DELETED_FIVE, 'DELETE');
    renderPage();

    await screen.findByText('kid-six');
    await waitEnabled('View kid-six');
    await click('View kid-six');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-six'));
    await waitEnabled('Delete kid-five');
    await click('Delete kid-five');
    await click('View kid-five');
    await waitFor(() => expect(screen.getByTestId('eab-detail').textContent).toContain('kid-five'));

    await releaseLate(release);
    await screen.findByText(/^Credential deleted/);
    expect(screen.queryByTestId('eab-detail')?.textContent ?? '').not.toContain('kid-five');
  });
});
