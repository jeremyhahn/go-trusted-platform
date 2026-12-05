import { cleanup, render, screen } from '@testing-library/react';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

const h = vi.hoisted(() => ({
  user: { id: 'u1', tenantId: 'system' } as { id: string; tenantId: string | null } | null,
  mounts: 0,
}));

vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => ({ user: h.user, tenantId: h.user?.tenantId ?? null, isAuthenticated: !!h.user }),
}));

// The card stands in for the real directory: its state (the rows it listed)
// lives only as long as one mount.
vi.mock('@/components/features/tenant/tenant-directory-card', () => ({
  TenantDirectoryCard: function TenantDirectoryCard() {
    const [mount] = useState(() => ++h.mounts);
    return <p data-testid="directory-mount">mount {mount}</p>;
  },
}));

import TenantDirectoryPage from './page';

describe('TenantDirectoryPage', () => {
  afterEach(() => {
    cleanup();
    h.user = { id: 'u1', tenantId: 'system' };
    h.mounts = 0;
  });

  it('remounts the directory when the session user changes (F12)', () => {
    const { rerender } = render(<TenantDirectoryPage />);
    expect(screen.getByTestId('directory-mount').textContent).toBe('mount 1');

    rerender(<TenantDirectoryPage />);
    expect(screen.getByTestId('directory-mount').textContent).toBe('mount 1');

    h.user = { id: 'u2', tenantId: 't2' };
    rerender(<TenantDirectoryPage />);
    expect(screen.getByTestId('directory-mount').textContent).toBe('mount 2');
  });

  it('remounts the directory when the session tenant changes (F12)', () => {
    const { rerender } = render(<TenantDirectoryPage />);
    h.user = { id: 'u1', tenantId: 't2' };
    rerender(<TenantDirectoryPage />);
    expect(screen.getByTestId('directory-mount').textContent).toBe('mount 2');
  });
});
