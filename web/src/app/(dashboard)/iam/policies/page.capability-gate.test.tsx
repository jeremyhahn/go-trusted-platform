// #2033: the policies list page reads the capability gate. The list is not
// fetched when its GET op is off, Add Policy follows POST, Edit
// follows PUT, Delete and Delete selected follow DELETE.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import PoliciesPage from './page';

const router = { push: vi.fn(), back: vi.fn() };
vi.mock('next/navigation', () => ({
  usePathname: () => '/iam/policies',
  useRouter: () => router,
}));

const authResult = { tenantId: 't-1', isLoading: false };
vi.mock('@/contexts/AuthContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/contexts/AuthContext')>()),
  useAuth: () => authResult,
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
  iam: {
    listPolicies: vi.fn(),
    deletePolicy: vi.fn(),
  },
}));
vi.mock('@/hooks', () => ({
  useIAM: () => h.iam,
  useToast: () => ({ toast: h.toast }),
  useApi: (fetcher: () => unknown, _deps: unknown[], opts?: { enabled?: boolean }) => {
    if (opts?.enabled !== false) {
      fetcher();
    }
    return {
      data: {
        policies: [
          { name: 'p1', description: 'first', priority: 100 },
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
  DataTable: ({
    columns,
    data,
    bulkActions,
  }: {
    columns: MockColumn[];
    data: Record<string, unknown>[];
    bulkActions?: MockAction[];
  }) => (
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
      {(bulkActions ?? []).map((a) => (
        <button key={a.label} disabled={a.disabled} title={a.title} onClick={() => a.onClick(data)}>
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
        <button key={a.label} disabled={a.disabled} title={a.title} onClick={() => a.onClick(row)}>
          {a.label}
        </button>
      ))}
    </div>
  ),
}));

const listOp = 'GET /api/v1/iam/tenants/{tenant}/policies';
const createOp = 'POST /api/v1/iam/tenants/{tenant}/policies';
const updateOp = 'PUT /api/v1/iam/tenants/{tenant}/policies/{id}';
const deleteOp = 'DELETE /api/v1/iam/tenants/{tenant}/policies/{id}';
const reason = 'not-configured: iam';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string) {
  return screen.getByRole('button', { name }) as HTMLButtonElement;
}

describe('PoliciesPage capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    for (const fn of Object.values(h.iam)) fn.mockReset();
    router.push.mockReset();
    vi.spyOn(window, 'confirm').mockReturnValue(true);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('does not list policies and shows the reason when the list op is off', () => {
    offOnly(listOp);
    render(<PoliciesPage />);

    expect(h.iam.listPolicies).not.toHaveBeenCalled();
    expect(screen.getByTestId('policies-not-enabled').textContent).toContain(reason);
    expect(screen.queryByTestId('row')).toBeNull();
  });

  it('withholds Add Policy with the server reason', () => {
    offOnly(createOp);
    render(<PoliciesPage />);

    const add = button('Add Policy');
    expect(add.disabled).toBe(true);
    expect(add.getAttribute('title')).toBe(reason);
    expect(add.getAttribute('data-capability-op')).toBe(createOp);
  });

  it('withholds Edit while the update op is off', () => {
    offOnly(updateOp);
    render(<PoliciesPage />);

    const edit = button('Edit');
    expect(edit.disabled).toBe(true);
    expect(edit.getAttribute('title')).toBe(reason);
    expect(button('View').disabled).toBe(false);

    fireEvent.click(edit);
    expect(router.push).not.toHaveBeenCalled();
  });

  it('withholds Delete and Delete selected while the delete op is off', () => {
    offOnly(deleteOp);
    render(<PoliciesPage />);

    const del = button('Delete');
    const bulk = button('Delete selected');
    expect(del.disabled).toBe(true);
    expect(del.getAttribute('title')).toBe(reason);
    expect(bulk.disabled).toBe(true);
    expect(bulk.getAttribute('title')).toBe(reason);

    fireEvent.click(del);
    fireEvent.click(bulk);
    expect(h.iam.deletePolicy).not.toHaveBeenCalled();
  });

  it('offers every control when the server does', () => {
    render(<PoliciesPage />);

    expect(h.iam.listPolicies).toHaveBeenCalledTimes(1);
    for (const name of ['Add Policy', 'Edit', 'Delete', 'Delete selected']) {
      const b = button(name);
      expect(b.disabled).toBe(false);
      expect(b.hasAttribute('title')).toBe(false);
    }
  });
});
