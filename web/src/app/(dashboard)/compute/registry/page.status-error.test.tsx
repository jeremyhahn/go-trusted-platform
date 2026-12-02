import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { refused, stubControlPlane, withControlPlane } from '@/test/control-plane-fetch';
import RegistryPage from './page';

// #2509: the status-error display the mocked registry.spec.ts covered,
// kept here against a stubbed fetch that refuses the registry status read.

const STATUS = 'GET /api/v1/compute/images/status';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('RegistryPage status error', () => {
  it('shows the status error in the status card when the server refuses the status read', async () => {
    stubControlPlane({ [STATUS]: refused(400, 'registry down') });
    render(withControlPlane(<RegistryPage />));

    const card = await screen.findByTestId('registry-status');
    await waitFor(() => expect(card.textContent).toMatch(/failed to load status/i));
    expect(card.textContent).toContain('registry down');
  });
});
