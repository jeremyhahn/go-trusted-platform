// A refused delete still re-reads the app list: the server may already be
// without the app (deleted elsewhere), and the row must follow the server
// (web/e2e/real-server/iam-apps-port.spec.ts "should handle delete API error").
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import AppsPage from './page';

vi.mock('next/navigation', () => ({
  usePathname: () => '/iam/apps',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));

vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => ({ tenantId: 't-1', isLoading: false }),
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ loading: false, error: undefined, capability: () => ({ enabled: true }) }),
}));

const h = vi.hoisted(() => ({
  toast: vi.fn(),
  refetch: vi.fn(),
  iam: { listApps: vi.fn(), deleteApp: vi.fn() },
}));
vi.mock('@/hooks', () => ({
  useIAM: () => h.iam,
  useToast: () => ({ toast: h.toast }),
  useApi: () => ({
    data: { apps: [{ clientId: 'c1', name: 'app-one', redirectUris: [], grantTypes: [] }] },
    loading: false,
    isLoading: false,
    error: null,
    refetch: h.refetch,
  }),
  useMutation: (
    fn: (v: unknown) => unknown,
    opts?: { onSuccess?: (r: unknown, v: unknown) => void; onError?: (e: unknown) => void },
  ) => ({
    mutate: (v: unknown) => Promise.resolve().then(() => fn(v)).then((r) => opts?.onSuccess?.(r, v), opts?.onError),
    mutateAsync: (v: unknown) => Promise.resolve(fn(v)),
    isLoading: false,
  }),
}));

interface MockAction {
  label: string;
  onClick: (arg: unknown) => void;
}
interface MockColumn {
  id?: string;
  cell?: (ctx: { row: { original: unknown; getValue: (k: string) => unknown } }) => ReactNode;
}

vi.mock('@/components/ui/data-table', () => ({
  createSelectColumn: () => ({ id: 'select' }),
  DataTable: ({ columns, data, bulkActions }: { columns: MockColumn[]; data: Record<string, unknown>[]; bulkActions?: MockAction[] }) => (
    <div>
      {data.map((row, i) => (
        <div key={i}>
          {columns
            .filter((c) => c.id !== 'select' && c.cell)
            .map((c, j) => (
              <div key={j}>{c.cell!({ row: { original: row, getValue: (k: string) => row[k] } })}</div>
            ))}
        </div>
      ))}
      {(bulkActions ?? []).map((a) => (
        <button key={a.label} onClick={() => a.onClick(data)}>
          {a.label}
        </button>
      ))}
    </div>
  ),
}));

vi.mock('@/components/ui/data-table-row-actions', () => ({
  DataTableRowActions: ({ row, actions }: { row: unknown; actions: MockAction[] }) => (
    <div>
      {actions.map((a) => (
        <button key={a.label} onClick={() => a.onClick(row)}>
          {a.label}
        </button>
      ))}
    </div>
  ),
}));

describe('AppsPage refused delete', () => {
  beforeEach(() => {
    h.toast.mockReset();
    h.refetch.mockReset();
    h.iam.deleteApp.mockReset();
    h.iam.deleteApp.mockRejectedValue(new Error('app not found'));
    vi.spyOn(window, 'confirm').mockReturnValue(true);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('re-reads the list after a refused row delete', async () => {
    render(<AppsPage />);
    fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
    await waitFor(() =>
      expect(h.toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Error deleting application' })),
    );
    expect(h.iam.deleteApp).toHaveBeenCalledWith('t-1', 'c1');
    expect(h.refetch).toHaveBeenCalled();
  });

  it('re-reads the list after a refused bulk delete', async () => {
    render(<AppsPage />);
    fireEvent.click(screen.getByRole('button', { name: 'Delete selected' }));
    await waitFor(() =>
      expect(h.toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Error deleting applications' })),
    );
    expect(h.refetch).toHaveBeenCalled();
  });

  it('reports a bulk delete the SDK answers with success=false as an error, not "Applications deleted"', async () => {
    h.iam.deleteApp.mockResolvedValue({ success: false, error: { code: 'forbidden', message: 'denied' } });
    render(<AppsPage />);
    fireEvent.click(screen.getByRole('button', { name: 'Delete selected' }));
    await waitFor(() =>
      expect(h.toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Error deleting applications' })),
    );
    expect(h.toast).not.toHaveBeenCalledWith(expect.objectContaining({ title: 'Applications deleted' }));
    expect(h.refetch).toHaveBeenCalledTimes(1);
  });

  it('reports a bulk delete as done only when every delete succeeded', async () => {
    h.iam.deleteApp.mockResolvedValue({ success: true });
    render(<AppsPage />);
    fireEvent.click(screen.getByRole('button', { name: 'Delete selected' }));
    await waitFor(() =>
      expect(h.toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Applications deleted' })),
    );
    expect(h.refetch).toHaveBeenCalledTimes(1);
  });
});
