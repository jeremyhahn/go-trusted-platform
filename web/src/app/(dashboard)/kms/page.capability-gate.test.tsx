// Capability gate on the KMS keys page (#2033 item 5): the list read,
// Refresh, Generate Key and each row's Rotate / Export / Delete follow the
// server's GET /api/v1/capabilities answer.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import KMSKeysPage from './page';

const router = { push: vi.fn(), back: vi.fn() };
vi.mock('next/navigation', () => ({
  usePathname: () => '/kms',
  useRouter: () => router,
}));

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: caps.capability,
  }),
}));

const h = vi.hoisted(() => ({
  toast: vi.fn(),
  kms: {
    listKeys: vi.fn(),
    getBackendStatus: vi.fn(),
    generateKey: vi.fn(),
    rotateKey: vi.fn(),
    exportKey: vi.fn(),
    deleteKey: vi.fn(),
  },
}));
// The branch's backend, random, digest and batch cards read the platform
// client; the gate tests only need it present.
vi.mock('trusted-platform-sdk', async (importOriginal) => ({
  ...(await importOriginal<typeof import('trusted-platform-sdk')>()),
  usePlatformClient: () => ({
    getApiClient: () => ({
      get: vi.fn(() => Promise.resolve({ data: {} })),
      post: vi.fn(() => Promise.resolve({ data: {} })),
    }),
  }),
}));

vi.mock('@/hooks', () => ({
  useKMS: () => h.kms,
  useToast: () => ({ toast: h.toast }),
  useApi: (fetcher: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled !== false) {
      fetcher();
    }
    return {
      data: {
        keys: [
          { key_id: 'k1', name: 'key-one', algorithm: 'AES_256', status: 'ENABLED', version: 1 },
        ],
      },
      loading: false,
      isLoading: false,
      error: null,
      refetch: vi.fn(),
    };
  },
  useMutation: (
    fn: (v: unknown) => unknown,
    opts?: { onSuccess?: (r: unknown, v: unknown) => void; onError?: (e: unknown) => void },
  ) => ({
    mutate: (v: unknown) =>
      Promise.resolve(fn(v)).then((r) => opts?.onSuccess?.(r, v), opts?.onError),
    mutateAsync: (v: unknown) => Promise.resolve(fn(v)),
    isLoading: false,
  }),
}));

interface MockColumn {
  id?: string;
  cell?: (ctx: { row: { original: unknown; getValue: (k: string) => unknown } }) => ReactNode;
}
interface MockAction {
  label: string;
  disabled?: boolean;
  title?: string;
  onClick: (arg: unknown) => void;
}

vi.mock('@/components/ui/data-table', () => ({
  createSelectColumn: () => ({ id: 'select' }),
  DataTable: ({ columns, data }: { columns: MockColumn[]; data: Record<string, unknown>[] }) => (
    <div>
      {data.map((row, i) => (
        <div data-testid="row" key={i}>
          {columns
            .filter((c) => c.id !== 'select' && c.cell)
            .map((c, j) => (
              <div key={j}>
                {c.cell!({ row: { original: row, getValue: (k: string) => row[k] } })}
              </div>
            ))}
        </div>
      ))}
    </div>
  ),
}));

vi.mock('@/components/ui/data-table-row-actions', () => ({
  DataTableRowActions: ({ row, actions }: { row: unknown; actions: MockAction[] }) => (
    <div>
      {actions.map((a) => (
        <button
          key={a.label}
          disabled={a.disabled}
          title={a.title}
          onClick={() => {
            if (!a.disabled) a.onClick(row);
          }}
        >
          {a.label}
        </button>
      ))}
    </div>
  ),
}));

const listOp = 'GET /api/v1/kms/keys';
const createOp = 'POST /api/v1/kms/keys';
const rotateOp = 'POST /api/v1/kms/keys/{name}/rotate';
// The Export action calls kms.exportKey, which sends POST /keys/{keyId}/export
// (sdk/javascript/src/services/kms-service.ts exportKey, client.post), so the
// gate names the POST op; the capability lookup matches op strings exactly.
const exportOp = 'POST /api/v1/kms/keys/{name}/export';
const deleteOp = 'DELETE /api/v1/kms/keys/{name}';
const reason = 'not-configured: kms';

function offOps(...off: string[]) {
  caps.capability.mockImplementation((op: string) =>
    off.includes(op) ? { enabled: false, reason } : { enabled: true },
  );
}

function onlyOps(...on: string[]) {
  caps.capability.mockImplementation((op: string) =>
    on.includes(op) ? { enabled: true } : { enabled: false, reason },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

describe('KMSKeysPage capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    for (const fn of Object.values(h.kms)) {
      fn.mockReset();
      fn.mockResolvedValue({});
    }
    router.push.mockReset();
    vi.spyOn(window, 'confirm').mockReturnValue(true);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('does not list keys and shows the server reason when the list op is off', () => {
    offOps(listOp);
    render(<KMSKeysPage />);
    expect(h.kms.listKeys).not.toHaveBeenCalled();
    expect(screen.getByText(reason)).toBeTruthy();
    expect(screen.queryByTestId('row')).toBeNull();
    const refresh = button('Refresh');
    expect(refresh.disabled).toBe(true);
    expect(refresh.title).toBe(reason);
  });

  it('disables Generate Key with the reason when POST keys is off', () => {
    offOps(createOp);
    render(<KMSKeysPage />);
    const gen = button('Generate Key');
    expect(gen.disabled).toBe(true);
    expect(gen.title).toBe(reason);
  });

  it('disables the row Rotate and Delete actions when their ops are off', () => {
    offOps(rotateOp, deleteOp);
    render(<KMSKeysPage />);
    expect(h.kms.listKeys).toHaveBeenCalled();
    for (const name of ['Rotate Key', 'Delete Key']) {
      const b = button(name);
      expect(b.disabled).toBe(true);
      expect(b.title).toBe(reason);
      fireEvent.click(b);
    }
    expect(h.kms.rotateKey).not.toHaveBeenCalled();
    expect(h.kms.deleteKey).not.toHaveBeenCalled();
    expect(button('Export Key').disabled).toBe(false);
  });

  it('disables the row Export action when the export op is off', () => {
    offOps(exportOp);
    render(<KMSKeysPage />);
    const b = button('Export Key');
    expect(b.disabled).toBe(true);
    expect(b.title).toBe(reason);
  });

  it('keeps Export disabled when only the GET export op is advertised', () => {
    onlyOps(listOp, 'GET /api/v1/kms/keys/{name}/export');
    render(<KMSKeysPage />);
    const b = button('Export Key');
    expect(b.disabled).toBe(true);
    expect(b.title).toBe(reason);
    fireEvent.click(b);
    expect(h.kms.exportKey).not.toHaveBeenCalled();
  });

  it('enables Export on the POST export op and the click calls exportKey', async () => {
    onlyOps(listOp, exportOp);
    render(<KMSKeysPage />);
    const b = button('Export Key');
    expect(b.disabled).toBe(false);
    fireEvent.click(b);
    await vi.waitFor(() => expect(h.kms.exportKey).toHaveBeenCalledWith({ keyId: 'k1' }));
  });

  it('loads the list and enables every control when all ops are on', () => {
    render(<KMSKeysPage />);
    expect(h.kms.listKeys).toHaveBeenCalled();
    expect(screen.getAllByTestId('row')).toHaveLength(1);
    for (const name of ['Refresh', 'Generate Key', 'Rotate Key', 'Export Key', 'Delete Key']) {
      expect(button(name).disabled).toBe(false);
    }
  });
});
