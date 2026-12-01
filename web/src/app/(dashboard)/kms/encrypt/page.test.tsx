import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import KMSCryptoToolsPage from './page';

// The crypto tools page drives the real SDK client through the stubbed fetch
// (#2057): backend status is read on load, hash, random, HMAC compute and
// verify, data key and wrapped data key each call their KMS route; every
// control is gated on the server's capabilities listing.

const STATUS_OP = 'GET /api/v1/kms/backend/status';
const HASH_OP = 'POST /api/v1/kms/hash';
const RANDOM_OP = 'POST /api/v1/kms/random';
const HMAC_OP = 'POST /api/v1/kms/hmac/{name}';
const VERIFY_OP = 'POST /api/v1/kms/hmac/{name}/verify';
const DATA_KEY_OP = 'POST /api/v1/kms/data-keys';
const WRAPPED_OP = 'POST /api/v1/kms/data-keys/wrapped';
const CAPS_PATH = 'GET /api/v1/capabilities';
const VERSIONS_OP = 'GET /api/v1/kms/keys/{name}/versions';
const VERSIONS_PATH = 'GET /api/v1/kms/keys/k1/versions';

const KMS_OPS = [STATUS_OP, HASH_OP, RANDOM_OP, HMAC_OP, VERIFY_OP, DATA_KEY_OP, WRAPPED_OP, VERSIONS_OP];

function caps(off: string[] = []): Answer {
  const capabilities = KMS_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: kms' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const routes = (): Record<string, Answer> => ({
  [CAPS_PATH]: caps(),
  [STATUS_OP]: ok({ backend_type: 'software', status: 'ready' }),
  [HASH_OP]: ok({ hash: 'SHA-256', digest: 'ZGlnZXN0' }),
  [RANDOM_OP]: ok({ bytes: 'AAEC' }),
  'POST /api/v1/kms/hmac/mac-key': ok({ key_id: 'mac-key', hmac: 'bWFj' }),
  'POST /api/v1/kms/hmac/mac-key/verify': ok({ valid: true }),
  [DATA_KEY_OP]: ok({ key_id: 'kek', plaintext_key: 'cGxhaW4=', encrypted_key: 'ZW5j' }),
  [WRAPPED_OP]: ok({ wrapping_key_id: 'wk', wrapped_key: 'd3JhcA==' }),
  [VERSIONS_PATH]: ok({
    versions: [
      {
        version: 1,
        status: 'ENABLED',
        algorithm: 'AES-256-GCM',
        created_at: '2026-01-02T03:04:05Z',
        disabled_at: '0001-01-01T00:00:00Z',
      },
      {
        version: 2,
        status: 'DISABLED',
        algorithm: 'AES-256-GCM',
        created_at: '2026-01-02T03:04:05Z',
        disabled_at: '2026-01-02T03:04:05Z',
      },
    ],
  }),
});

function renderPage() {
  render(withControlPlane(<KMSCryptoToolsPage />));
}

function change(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

async function click(name: string) {
  await waitFor(() =>
    expect(screen.getByRole('button', { name }).getAttribute('data-capability-enabled')).toBe('true'),
  );
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }));
  });
}

describe('KMSCryptoToolsPage', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('reads the backend status on load', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    expect(await screen.findByText('software')).toBeTruthy();
    expect(screen.getByText('ready')).toBeTruthy();
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/kms/backend/status')).toBe(true);
  });

  it('hashes the text through POST /kms/hash and shows the digest in hex', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('Data to hash', 'hello');
    await click('Hash');
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/kms/hash', body: { data: 'aGVsbG8=', hash: 'SHA256' } });
    expect((await screen.findByTestId('hash-digest')).textContent).toBe('646967657374');
  });

  it('offers only the hash algorithms the server honours', async () => {
    stubControlPlane(routes());
    renderPage();
    const select = (await screen.findByLabelText('Hash algorithm')) as HTMLSelectElement;
    expect(Array.from(select.options).map((o) => o.value)).toEqual(['SHA256', 'SHA384', 'SHA512']);
  });

  it('draws random bytes through POST /kms/random', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('Byte count', '3');
    await click('Generate Random');
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/kms/random', body: { num_bytes: 3 } });
    expect((await screen.findByTestId('kms-random-bytes')).textContent).toBe('000102');
  });

  it('computes and verifies an HMAC through /kms/hmac/{name}', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('HMAC key name', 'mac-key');
    change('Message', 'hello');
    await click('Compute HMAC');
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/kms/hmac/mac-key', body: { data: 'aGVsbG8=' } });
    await waitFor(() => expect((screen.getByLabelText('HMAC (base64)') as HTMLInputElement).value).toBe('bWFj'));
    await click('Verify HMAC');
    expect(sent).toContainEqual({
      method: 'POST',
      path: '/api/v1/kms/hmac/mac-key/verify',
      body: { data: 'aGVsbG8=', hmac: 'bWFj' },
    });
    expect((await screen.findByTestId('hmac-verdict')).textContent).toBe('Valid');
  });

  it('hides the HMAC verdict once an input changes', async () => {
    stubControlPlane(routes());
    renderPage();
    change('HMAC key name', 'mac-key');
    change('Message', 'hello');
    change('HMAC (base64)', 'bWFj');
    await click('Verify HMAC');
    expect((await screen.findByTestId('hmac-verdict')).textContent).toBe('Valid');
    change('Message', 'hello again');
    expect(screen.queryByTestId('hmac-verdict')).toBeNull();
  });

  it('never marks new inputs with a late verdict for old ones', async () => {
    stubControlPlane(routes());
    const answerFetch = globalThis.fetch;
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.endsWith('/verify')) await held;
      return answerFetch(input, init);
    });
    renderPage();
    change('HMAC key name', 'mac-key');
    change('Message', 'hello');
    change('HMAC (base64)', 'bWFj');
    await click('Verify HMAC');
    change('HMAC (base64)', 'b3RoZXI=');
    await act(async () => {
      release();
      await held;
    });
    await waitFor(() =>
      expect((screen.getByRole('button', { name: 'Verify HMAC' }) as HTMLButtonElement).disabled).toBe(false),
    );
    expect(screen.queryByTestId('hmac-verdict')).toBeNull();
  });

  it('generates a data key through POST /kms/data-keys and shows both keys', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('Key encryption key name', 'kek');
    await click('Generate Data Key');
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/kms/data-keys', body: { key_id: 'kek' } });
    expect((await screen.findByTestId('data-key-plaintext')).textContent).toBe('cGxhaW4=');
    expect(screen.getByTestId('data-key-encrypted').textContent).toBe('ZW5j');
  });

  it('generates a wrapped data key through POST /kms/data-keys/wrapped', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('Wrapping key name', 'wk');
    await click('Generate Wrapped Key');
    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/kms/data-keys/wrapped', body: { wrapping_key_id: 'wk' } });
    expect((await screen.findByTestId('wrapped-key')).textContent).toBe('d3JhcA==');
  });

  it('hides a data key once the key encryption key name changes', async () => {
    stubControlPlane(routes());
    renderPage();
    change('Key encryption key name', 'kek');
    await click('Generate Data Key');
    expect((await screen.findByTestId('data-key-plaintext')).textContent).toBe('cGxhaW4=');
    change('Key encryption key name', 'other-kek');
    expect(screen.queryByTestId('data-key-plaintext')).toBeNull();
    expect(screen.queryByTestId('data-key-encrypted')).toBeNull();
    change('Key encryption key name', 'kek');
    expect(screen.getByTestId('data-key-plaintext').textContent).toBe('cGxhaW4=');
  });

  it('drops the data key when a later generation is refused', async () => {
    const r = routes();
    stubControlPlane(r);
    renderPage();
    change('Key encryption key name', 'kek');
    await click('Generate Data Key');
    expect((await screen.findByTestId('data-key-plaintext')).textContent).toBe('cGxhaW4=');
    r[DATA_KEY_OP] = refused(403, 'key disabled');
    await click('Generate Data Key');
    expect((await screen.findByTestId('toast')).textContent).toContain('Data key failed');
    expect(screen.queryByTestId('data-key-plaintext')).toBeNull();
    expect(screen.queryByTestId('data-key-encrypted')).toBeNull();
  });

  it('hides a wrapped data key once the wrapping key name changes', async () => {
    stubControlPlane(routes());
    renderPage();
    change('Wrapping key name', 'wk');
    await click('Generate Wrapped Key');
    expect((await screen.findByTestId('wrapped-key')).textContent).toBe('d3JhcA==');
    change('Wrapping key name', 'other-wk');
    expect(screen.queryByTestId('wrapped-key')).toBeNull();
    change('Wrapping key name', 'wk');
    expect(screen.getByTestId('wrapped-key').textContent).toBe('d3JhcA==');
  });

  it('drops the wrapped data key when a later generation is refused', async () => {
    const r = routes();
    stubControlPlane(r);
    renderPage();
    change('Wrapping key name', 'wk');
    await click('Generate Wrapped Key');
    expect((await screen.findByTestId('wrapped-key')).textContent).toBe('d3JhcA==');
    r[WRAPPED_OP] = refused(403, 'key disabled');
    await click('Generate Wrapped Key');
    expect((await screen.findByTestId('toast')).textContent).toContain('Wrapped data key failed');
    expect(screen.queryByTestId('wrapped-key')).toBeNull();
  });

  it('lists the key versions through GET /kms/keys/{name}/versions', async () => {
    const sent = stubControlPlane(routes());
    renderPage();
    change('Key name', 'k1');
    await click('List Versions');
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/kms/keys/k1/versions')).toBe(true);
    await waitFor(() => expect(screen.getAllByTestId('key-version-row')).toHaveLength(2));
    const first = screen.getAllByTestId('key-version-row')[0]?.textContent ?? '';
    expect(first).toContain('1');
    expect(first).toContain('ENABLED');
    expect(first).toContain('AES_256');
    expect(first).not.toContain('GCM');
    expect(first).not.toContain('UNSPECIFIED');
    expect(first).toContain('2026-01-02T03:04:05.000Z');
  });

  it('shows No versions when the key has none', async () => {
    stubControlPlane({ ...routes(), [VERSIONS_PATH]: ok({ versions: [] }) });
    renderPage();
    change('Key name', 'k1');
    await click('List Versions');
    expect((await screen.findByTestId('key-versions-empty')).textContent).toBe('No versions');
  });

  it('shows a versions refusal in the failure toast', async () => {
    stubControlPlane({ ...routes(), [VERSIONS_PATH]: refused(404, 'no such key') });
    renderPage();
    change('Key name', 'k1');
    await click('List Versions');
    const toast = await screen.findByTestId('toast');
    expect(toast.textContent).toContain('Key versions failed');
    expect(toast.textContent).toContain('no such key');
    expect(screen.queryByTestId('key-versions')).toBeNull();
  });

  it('hides the digest once the data or algorithm changes', async () => {
    stubControlPlane(routes());
    renderPage();
    change('Data to hash', 'hello');
    await click('Hash');
    expect(await screen.findByTestId('hash-digest')).toBeTruthy();
    change('Data to hash', 'other');
    expect(screen.queryByTestId('hash-digest')).toBeNull();
    change('Data to hash', 'hello');
    expect(screen.getByTestId('hash-digest')).toBeTruthy();
    change('Hash algorithm', 'SHA384');
    expect(screen.queryByTestId('hash-digest')).toBeNull();
  });

  it('never shows a digest answered late for old data', async () => {
    stubControlPlane(routes());
    const answerFetch = globalThis.fetch;
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.endsWith('/kms/hash')) await held;
      return answerFetch(input, init);
    });
    renderPage();
    change('Data to hash', 'hello');
    await click('Hash');
    change('Data to hash', 'other');
    await act(async () => {
      release();
      await held;
    });
    await waitFor(() => expect((screen.getByRole('button', { name: 'Hash' }) as HTMLButtonElement).disabled).toBe(false));
    expect(screen.queryByTestId('hash-digest')).toBeNull();
  });

  it('hides the key versions once the key name changes', async () => {
    stubControlPlane(routes());
    renderPage();
    change('Key name', 'k1');
    await click('List Versions');
    expect(await screen.findByTestId('key-versions')).toBeTruthy();
    change('Key name', 'k2');
    expect(screen.queryByTestId('key-versions')).toBeNull();
  });

  it('drops the key versions when a later lookup is refused', async () => {
    const r = routes();
    stubControlPlane(r);
    renderPage();
    change('Key name', 'k1');
    await click('List Versions');
    expect(await screen.findByTestId('key-versions')).toBeTruthy();
    r[VERSIONS_PATH] = refused(404, 'no such key');
    await click('List Versions');
    expect((await screen.findByTestId('toast')).textContent).toContain('Key versions failed');
    expect(screen.queryByTestId('key-versions')).toBeNull();
  });

  it('never shows key versions answered late for another key', async () => {
    stubControlPlane(routes());
    const answerFetch = globalThis.fetch;
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.endsWith('/versions')) await held;
      return answerFetch(input, init);
    });
    renderPage();
    change('Key name', 'k1');
    await click('List Versions');
    change('Key name', 'k2');
    await act(async () => {
      release();
      await held;
    });
    await waitFor(() =>
      expect((screen.getByRole('button', { name: 'List Versions' }) as HTMLButtonElement).disabled).toBe(false),
    );
    expect(screen.queryByTestId('key-versions')).toBeNull();
  });

  it('withholds the controls the server does not offer and skips the status read', async () => {
    const sent = stubControlPlane({ ...routes(), [CAPS_PATH]: caps(KMS_OPS) });
    renderPage();
    change('Data to hash', 'hello');
    change('HMAC key name', 'mac-key');
    change('Message', 'hello');
    change('HMAC (base64)', 'bWFj');
    change('Key encryption key name', 'kek');
    change('Wrapping key name', 'wk');
    change('Key name', 'k1');

    for (const name of [
      'Refresh',
      'Hash',
      'Generate Random',
      'Compute HMAC',
      'Verify HMAC',
      'Generate Data Key',
      'Generate Wrapped Key',
      'List Versions',
    ]) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe('not-configured: kms');
        expect(button.disabled).toBe(true);
      });
    }
    expect(sent.filter((r) => r.path.startsWith('/api/v1/kms/'))).toEqual([]);
  });
});
