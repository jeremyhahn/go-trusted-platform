import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import VMDetailPage from './vm-detail-client';

// #2494: the VM detail page's Migrate control, with the real VMMigrateButton
// (vm-detail-client.test.tsx mocks it for the whole file). The server's VM
// projection sets config.tpm only for a guest with a vTPM, so a guest the
// server returns without a tpm object has none and can be migrated.

const push = vi.hoisted(() => vi.fn());

vi.mock('next/navigation', () => ({
  useParams: () => ({ id: 'vm-1' }),
  usePathname: () => '/compute/vms/vm-1',
  useRouter: () => ({ push, back: vi.fn() }),
}));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const VM_PATH = 'GET /api/v1/compute/vms/vm-1';
const GET_OP = 'GET /api/v1/compute/vms/{id}';
const SNAPSHOTS_OP = 'GET /api/v1/compute/vms/{id}/snapshots';
const MIGRATE_OP = 'POST /api/v1/compute/vms/{id}/migrate';
const OPS = [GET_OP, SNAPSHOTS_OP, MIGRATE_OP] as const;
const VTPM_REASON = 'Live migration of a guest with a vTPM is not supported';

// Bounded waits: well inside the 10 s testTimeout (vitest.config.ts) on a loaded runner.
const WAIT = { timeout: 5000 };

function caps(): Answer {
  const capabilities = OPS.map((op) => ({ op, kind: 'route', enabled: true }));
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.length });
}

// A running guest in the server's shape (protojson); tpm is in config only
// when given, as instanceToVMProto sends it only for a guest with a vTPM.
function sdkVM(tpm?: { enabled: boolean; version: string }): Answer {
  return ok({
    vm: {
      id: 'vm-1',
      state: 'VM_STATE_RUNNING',
      createdAt: '2026-11-01T00:00:00Z',
      updatedAt: '2026-11-02T00:00:00Z',
      config: {
        name: 'vm-one',
        cpu: { cores: 2 },
        memory: { sizeMb: 2048 },
        disks: [{ id: 'hd0', path: '/var/lib/vm/boot.qcow2', sizeGb: '20', bootable: true }],
        ...(tpm ? { tpm } : {}),
      },
    },
  });
}

function routes(tpm?: { enabled: boolean; version: string }): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': caps(),
    [VM_PATH]: sdkVM(tpm),
    'GET /api/v1/compute/vms/vm-1/snapshots': ok({ snapshots: [] }),
    'GET /api/v1/compute/vms/vm-1/metrics': ok({
      metrics: { cpuUsagePercent: 12.5, memoryUsedMb: 512, memoryAvailableMb: 1536 },
    }),
  };
}

function migrateButton(): HTMLButtonElement {
  return screen.getByRole('button', { name: 'Migrate' }) as HTMLButtonElement;
}

async function renderPage() {
  render(withControlPlane(<VMDetailPage />));
  await screen.findByRole('heading', { level: 1, name: 'vm-one' }, WAIT);
}

describe('VMDetailPage Migrate and the vTPM guard', () => {
  it('enables Migrate for a guest the server returns without a tpm object', async () => {
    stubControlPlane(routes());
    await renderPage();

    await screen.findByRole('button', { name: 'Migrate' }, WAIT);
    await waitFor(() => {
      expect(migrateButton().disabled).toBe(false);
    }, WAIT);
    expect(screen.queryByText(VTPM_REASON)).toBeNull();
  });

  it('keeps Migrate disabled with the reason for a guest with a vTPM', async () => {
    stubControlPlane(routes({ enabled: true, version: 'TPM_VERSION_2_0' }));
    await renderPage();

    await screen.findByRole('button', { name: 'Migrate' }, WAIT);
    await waitFor(() => {
      expect(migrateButton().title).toBe(VTPM_REASON);
    }, WAIT);
    expect(migrateButton().disabled).toBe(true);
    expect(screen.getByText(VTPM_REASON)).toBeTruthy();
  });
});
