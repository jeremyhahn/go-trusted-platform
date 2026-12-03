import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane } from '@/test/control-plane-fetch';
import RegistryPage from './page';

// #2509: the real server answers 200 with an empty list for an unknown
// repository, so the refused-list error the mocked registry.spec.ts covered
// is kept here, against a stubbed fetch that refuses the OCI tags/list. The
// capabilities listing enables the status, tags and delete ops: without it
// the page fails closed and List tags stays disabled.

const STATUS_OP = 'GET /api/v1/compute/images/status';
const TAGS_OP = 'GET /v2/{name:.+}/tags/list';
const DELETE_OP = 'DELETE /v2/{name:.+}/manifests/{reference}';
const CAPS = 'GET /api/v1/capabilities';
const STATUS = 'GET /api/v1/compute/images/status';
const TAGS = 'GET /v2/team/app/tags/list';

const caps = ok({
  capabilities: [STATUS_OP, TAGS_OP, DELETE_OP].map((op) => ({ op, kind: 'route', enabled: true })),
  total: 3,
  enabled: 3,
});

const statusAnswer = ok({
  Health: 1,
  Version: '3.0.0',
  ReadOnly: false,
  Components: [],
  StartedAt: '2026-11-20T00:00:00Z',
  Timestamp: '2026-11-21T00:00:00Z',
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('RegistryPage tags error', () => {
  it('shows the list error when the server refuses tags/list', async () => {
    const sent = stubControlPlane({ [CAPS]: caps, [STATUS]: statusAnswer, [TAGS]: refused(404, 'not found') });
    render(withControlPlane(<RegistryPage />));

    fireEvent.change(screen.getByRole('textbox', { name: 'Repository' }), {
      target: { value: 'team/app' },
    });
    const list = screen.getByRole('button', { name: /list tags/i });
    await waitFor(() => expect(list.getAttribute('data-capability-enabled')).toBe('true'));
    fireEvent.click(list);

    expect(await screen.findByText(/failed to list tags/i)).toBeTruthy();
    expect(sent.some((r) => `${r.method} ${r.path}` === TAGS)).toBe(true);
    expect(screen.queryAllByRole('button', { name: /^Delete / })).toHaveLength(0);
  });
});
