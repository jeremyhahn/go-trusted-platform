import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import SnapshotsPage from './page';

// #2044: the snapshots page creates a VM snapshot through the SDK
// ComputeService.createSnapshot (POST /vms/{id}/snapshots), driven against
// the real SDK client with only fetch stubbed.

const SNAPSHOTS_PATH = '/api/v1/compute/vms/vm-1/snapshots';

const vm = {
  id: 'vm-1',
  config: { name: 'web-01' },
  state: 'VM_STATE_RUNNING',
  createdAt: '2026-11-20T00:00:00Z',
  updatedAt: '2026-11-20T00:00:00Z',
};

const snapshot = {
  id: 'snap-1',
  vmId: 'vm-1',
  config: { name: 'pre-upgrade' },
  createdAt: '2026-11-21T00:00:00Z',
  sizeBytes: 1048576,
  vmState: 'VM_STATE_RUNNING',
};

const created: Answer = {
  status: 201,
  body: { code: 201, success: true, payload: { snapshot } },
};

const CREATE_OP = 'POST /api/v1/compute/vms/{id}/snapshots';

function controlPlane(create: Answer): { routes: Record<string, Answer>; sent: ReturnType<typeof stubControlPlane> } {
  const routes: Record<string, Answer> = {
    'GET /api/v1/capabilities': ok({
      capabilities: [
        { op: CREATE_OP, kind: 'route', enabled: true },
        { op: 'GET /api/v1/compute/vms', kind: 'route', enabled: true },
        { op: 'GET /api/v1/compute/vms/{id}/snapshots', kind: 'route', enabled: true },
      ],
      total: 3,
      enabled: 3,
    }),
    'GET /api/v1/compute/vms': ok({ vms: [vm] }),
    [`GET ${SNAPSHOTS_PATH}`]: ok({ snapshots: [] }),
    [`POST ${SNAPSHOTS_PATH}`]: create,
  };
  const sent = stubControlPlane(routes);
  return { routes, sent };
}

async function renderPage() {
  render(withControlPlane(<SnapshotsPage />));
  await screen.findByText('No Snapshots Found');
}

// openAndFill waits for the gated Create Snapshot button to be offered, opens
// the dialog and fills its Source VM and Snapshot name fields.
async function openAndFill(name: string) {
  await waitFor(() =>
    expect(screen.getByRole('button', { name: /Create Snapshot/ }).getAttribute('data-capability-enabled')).toBe('true'),
  );
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name: /Create Snapshot/ }));
  });
  const dialog = within(await screen.findByRole('dialog'));
  fireEvent.change(dialog.getByLabelText('Source VM'), { target: { value: 'vm-1' } });
  fireEvent.change(dialog.getByLabelText('Snapshot name'), { target: { value: name } });
  return dialog;
}

async function submit(dialog: ReturnType<typeof within>) {
  await act(async () => {
    fireEvent.click(dialog.getByRole('button', { name: 'Create' }));
  });
}

// page.test.tsx covers the request body, the absent memory toggle, the
// disabled Create without a VM and a name, and the capability gate; these
// cases pin what the operator sees after the create answers.
describe('SnapshotsPage Create Snapshot', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('lists the new snapshot from the re-read after a create', async () => {
    const { routes, sent } = controlPlane(created);
    await renderPage();

    const dialog = await openAndFill('pre-upgrade');
    routes[`GET ${SNAPSHOTS_PATH}`] = ok({ snapshots: [snapshot] });
    await submit(dialog);

    await waitFor(() => {
      const post = sent.findIndex((r) => r.method === 'POST' && r.path === SNAPSHOTS_PATH);
      expect(post).toBeGreaterThanOrEqual(0);
      const reread = sent.findIndex((r, i) => i > post && r.method === 'GET' && r.path === SNAPSHOTS_PATH);
      expect(reread).toBeGreaterThan(post);
    });

    expect(await screen.findByText('pre-upgrade')).toBeTruthy();
    const toasts = await screen.findAllByTestId('toast');
    expect(toasts.map((t) => t.textContent)).toContain('Snapshot created: The snapshot has been created successfully');
  });

  it('keeps the typed name in the dialog after a refused create', async () => {
    controlPlane(refused(409, 'snapshot pre-upgrade already exists'));
    await renderPage();

    const dialog = await openAndFill('pre-upgrade');
    await submit(dialog);

    await waitFor(() => {
      const destructive = screen
        .queryAllByTestId('toast')
        .filter((t) => t.getAttribute('data-variant') === 'destructive');
      expect(destructive.map((t) => t.textContent)).toContain(
        'Error creating snapshot: snapshot pre-upgrade already exists',
      );
    });
    expect((dialog.getByLabelText('Snapshot name') as HTMLInputElement).value).toBe('pre-upgrade');
  });
});
