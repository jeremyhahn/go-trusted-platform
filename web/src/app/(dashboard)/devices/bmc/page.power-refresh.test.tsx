import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

// #2430: a successful power action re-reads the power state on the system card.

vi.mock('@/components/features/bmc/bmc-system-card', () => ({
  BMCSystemCard: ({ refreshKey }: { profileID: string; refreshKey?: number }) => (
    <div data-testid="bmc-system-card">{String(refreshKey ?? 'none')}</div>
  ),
}));
vi.mock('@/components/features/bmc/bmc-power-card', () => ({
  BMCPowerCard: ({ onChanged }: { profileID: string; onChanged?: () => void }) => (
    <button type="button" onClick={() => onChanged?.()}>
      Power action
    </button>
  ),
}));
vi.mock('@/components/features/bmc/bmc-boot-media-card', () => ({ BMCBootMediaCard: () => null }));
vi.mock('@/components/features/bmc/bmc-provision-card', () => ({ BMCProvisionCard: () => null }));
vi.mock('@/components/features/bmc/bmc-sensors-card', () => ({ BMCSensorsCard: () => null }));
vi.mock('@/components/features/bmc/bmc-users-card', () => ({
  BMCUsersCard: ({ profileID }: { profileID: string }) => <div data-testid="bmc-users-card">{profileID}</div>,
}));
vi.mock('@/components/features/bmc/bmc-web-cert-card', () => ({ BMCWebCertCard: () => null }));

import BMCPage from './page';

afterEach(() => {
  cleanup();
});

describe('BMCPage power refresh', () => {
  it('bumps the system card refresh key after a power action', () => {
    render(<BMCPage />);
    fireEvent.change(screen.getByLabelText('BMC profile ID'), { target: { value: '1' } });
    const before = screen.getByTestId('bmc-system-card').textContent;

    fireEvent.click(screen.getByRole('button', { name: 'Power action' }));
    const after = screen.getByTestId('bmc-system-card').textContent;
    expect(after).not.toBe('none');
    expect(after).not.toBe(before);

    fireEvent.click(screen.getByRole('button', { name: 'Power action' }));
    expect(screen.getByTestId('bmc-system-card').textContent).not.toBe(after);
  });
});
