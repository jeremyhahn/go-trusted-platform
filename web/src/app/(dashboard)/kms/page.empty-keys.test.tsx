import * as React from 'react';
import { act, cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import KMSKeysPage from './page';

vi.mock('@/hooks/use-capabilities', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/hooks/use-capabilities')>()),
  useCapabilities: () => ({ loading: false, error: undefined, capability: () => ({ enabled: true }) }),
}));

vi.mock('next/navigation', () => ({
  usePathname: () => '/kms',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));

// #2043 (real-server kms.spec.ts): when GET /api/v1/kms/keys lists no key, the
// key table shows its "No results." empty state. The Go handler answers an
// empty list as [] or, for a nil slice, as null or with no keys field.

const backend = ok({ backend_type: 'software', status: 'ready', capabilities: {} });

function routes(keys: Answer): Record<string, Answer> {
  return {
    'GET /api/v1/kms/keys': keys,
    'GET /api/v1/kms/backend/status': backend,
  };
}

async function renderPage() {
  await act(async () => {
    render(withControlPlane(<KMSKeysPage />));
  });
  await screen.findByRole('heading', { level: 1, name: 'Cryptographic Keys' });
}

describe('KMSKeysPage empty key list', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it.each([
    ['an empty keys array', ok({ keys: [] })],
    ['keys: null', ok({ keys: null })],
    ['no keys field', ok({})],
  ])('shows "No results." for %s', async (_name, answer) => {
    stubControlPlane(routes(answer));
    await renderPage();

    expect(await screen.findByText('No results.', { exact: true })).toBeTruthy();
    expect(screen.getAllByText('No results.', { exact: true })).toHaveLength(1);
    expect(screen.queryByText('Error', { exact: true })).toBeNull();
  });
});
