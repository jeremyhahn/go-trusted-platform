import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane } from '@/test/control-plane-fetch';
import RegistryPage from './page';

// #2509: the status-error display the mocked registry.spec.ts covered,
// kept here against a stubbed fetch that refuses the registry status read.
// The capabilities listing enables the status op: without it the page fails
// closed and never sends the status read.

const STATUS_OP = 'GET /api/v1/compute/images/status';
const STATUS = 'GET /api/v1/compute/images/status';
const CAPS = 'GET /api/v1/capabilities';

const caps = ok({
  capabilities: [{ op: STATUS_OP, kind: 'route', enabled: true }],
  total: 1,
  enabled: 1,
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('RegistryPage status error', () => {
  it('shows the status error in the status card when the server refuses the status read', async () => {
    const sent = stubControlPlane({ [CAPS]: caps, [STATUS]: refused(400, 'registry down') });
    render(withControlPlane(<RegistryPage />));

    const card = await screen.findByTestId('registry-status');
    await waitFor(() => expect(card.getAttribute('data-capability-enabled')).toBe('true'));
    await waitFor(() => expect(card.textContent).toMatch(/failed to load status/i));
    expect(card.textContent).toContain('registry down');
    expect(sent.some((r) => `${r.method} ${r.path}` === STATUS)).toBe(true);
  });
});
