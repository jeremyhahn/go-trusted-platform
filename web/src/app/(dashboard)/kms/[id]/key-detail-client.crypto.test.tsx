import * as React from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import KeyDetailPage from './key-detail-client';

// #2180 Codex round 25: the Key Operations encrypt and decrypt go through
// the SDK to POST /kms/encrypt/{name} and /kms/decrypt/{name}, whose
// plaintext is a proto bytes field: the JSON gateway reads it as base64.

vi.mock('next/navigation', () => ({
  usePathname: () => '/kms/key-1',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));

const ENCRYPT_PATH = 'POST /api/v1/kms/encrypt/key-1';
const DECRYPT_PATH = 'POST /api/v1/kms/decrypt/key-1';

function routes(extra: Record<string, Answer>): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': ok({ capabilities: [], total: 0, enabled: 0 }),
    'GET /api/v1/kms/keys/key-1': ok({
      key_id: 'key-1',
      name: 'payments',
      algorithm: 'AES_256_GCM',
      version: 2,
      created_at: '2026-10-01T00:00:00Z',
    }),
    'GET /api/v1/kms/keys/key-1/metadata': ok({
      key_id: 'key-1',
      name: 'payments',
      algorithm: 'AES_256_GCM',
      status: 'ENABLED',
      version: 2,
    }),
    'GET /api/v1/kms/keys/key-1/versions': ok({ versions: [] }),
    ...extra,
  };
}

async function renderPage() {
  const params = Promise.resolve({ id: 'key-1' });
  await act(async () => {
    render(
      withControlPlane(
        <React.Suspense fallback={null}>
          <KeyDetailPage params={params} />
        </React.Suspense>
      )
    );
  });
  await screen.findByRole('heading', { level: 1, name: 'payments' });
}

function typeInto(placeholder: string, value: string) {
  fireEvent.change(screen.getByPlaceholderText(placeholder), { target: { value } });
}

describe('KeyDetailPage key operations encoding (#2180)', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('encrypts the base64 of the typed text', async () => {
    const sent = stubControlPlane(routes({ [ENCRYPT_PATH]: ok({ ciphertext: 'Y2lwaGVy' }) }));
    await renderPage();

    typeInto('Enter text to encrypt...', 'hello world');
    fireEvent.click(screen.getByRole('button', { name: 'Encrypt' }));

    await waitFor(() => expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/kms/encrypt/key-1')).toBe(true));
    const req = sent.find((r) => r.path === '/api/v1/kms/encrypt/key-1');
    expect((req?.body as { plaintext?: string }).plaintext).toBe('aGVsbG8gd29ybGQ=');
    expect(await screen.findByText('Y2lwaGVy')).toBeTruthy();
  });

  it('shows a refused encrypt answer instead of an empty ciphertext', async () => {
    stubControlPlane(routes({ [ENCRYPT_PATH]: refused(400, 'plaintext is not valid base64') }));
    await renderPage();

    typeInto('Enter text to encrypt...', 'hello world');
    fireEvent.click(screen.getByRole('button', { name: 'Encrypt' }));

    await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('plaintext is not valid base64'));
    expect(screen.queryByText('Encrypted Result')).toBeNull();
  });

  it('shows the decrypted bytes as text', async () => {
    stubControlPlane(routes({ [DECRYPT_PATH]: ok({ plaintext: 'aGVsbG8gd29ybGQ=' }) }));
    await renderPage();

    typeInto('Enter ciphertext to decrypt...', 'Y2lwaGVy');
    fireEvent.click(screen.getByRole('button', { name: 'Decrypt' }));

    expect(await screen.findByText('hello world')).toBeTruthy();
  });

  it('shows a refused decrypt answer', async () => {
    stubControlPlane(routes({ [DECRYPT_PATH]: refused(400, 'ciphertext rejected') }));
    await renderPage();

    typeInto('Enter ciphertext to decrypt...', 'Y2lwaGVy');
    fireEvent.click(screen.getByRole('button', { name: 'Decrypt' }));

    await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('ciphertext rejected'));
  });
});
