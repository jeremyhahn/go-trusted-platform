import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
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

const KMS_OPS = [STATUS_OP, HASH_OP, RANDOM_OP, HMAC_OP, VERIFY_OP, DATA_KEY_OP, WRAPPED_OP];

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
  [HASH_OP]: ok({ hash: 'SHA256', digest: 'ZGlnZXN0' }),
  [RANDOM_OP]: ok({ bytes: 'AAEC' }),
  'POST /api/v1/kms/hmac/mac-key': ok({ key_id: 'mac-key', hmac: 'bWFj' }),
  'POST /api/v1/kms/hmac/mac-key/verify': ok({ valid: true }),
  [DATA_KEY_OP]: ok({ key_id: 'kek', plaintext_key: 'cGxhaW4=', encrypted_key: 'ZW5j' }),
  [WRAPPED_OP]: ok({ wrapping_key_id: 'wk', wrapped_key: 'd3JhcA==' }),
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

  it('withholds the controls the server does not offer and skips the status read', async () => {
    const sent = stubControlPlane({ ...routes(), [CAPS_PATH]: caps(KMS_OPS) });
    renderPage();
    change('Data to hash', 'hello');
    change('HMAC key name', 'mac-key');
    change('Message', 'hello');
    change('HMAC (base64)', 'bWFj');
    change('Key encryption key name', 'kek');
    change('Wrapping key name', 'wk');

    for (const name of [
      'Refresh',
      'Hash',
      'Generate Random',
      'Compute HMAC',
      'Verify HMAC',
      'Generate Data Key',
      'Generate Wrapped Key',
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
