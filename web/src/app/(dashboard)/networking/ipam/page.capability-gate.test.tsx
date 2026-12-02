// #2033: the IPAM pools page reads the capability gate. The pools are not
// fetched when their GET op is off, Create Pool follows POST, each row's
// Edit follows PUT, View Allocations follows the allocations GET and
// Delete follows DELETE.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { toast } = vi.hoisted(() => ({ toast: vi.fn() }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: caps.capability,
    reload: () => {},
  }),
}));

type Row = Record<string, unknown> & { id: string };
type Column = {
  id?: string;
  cell?: (ctx: { row: { getValue: (k: string) => unknown; original: Row } }) => ReactNode;
};

vi.mock('@/components/ui/data-table', () => ({
  createSelectColumn: () => ({ id: 'select' }),
  DataTable: ({ columns, data }: { columns: Column[]; data: Row[] }) => (
    <div>
      {data.map((r) => (
        <div key={r.id} data-testid={`row-${r.id}`}>
          {columns
            .filter((c) => c.id !== 'select' && c.cell)
            .map((c, i) => (
              <div key={i}>{c.cell!({ row: { getValue: (k) => r[k], original: r } })}</div>
            ))}
        </div>
      ))}
    </div>
  ),
}));

// The menu's items render as buttons that keep the action's disabled and
// title, so a withheld action cannot be clicked.
interface MockAction {
  label: string;
  disabled?: boolean;
  title?: string;
  onClick: (r: Row) => void;
}
vi.mock('@/components/ui/data-table-row-actions', () => ({
  DataTableRowActions: ({ row, actions }: { row: Row; actions: MockAction[] }) => (
    <div>
      {actions.map((a) => (
        <button key={a.label} disabled={a.disabled} title={a.title} onClick={() => a.onClick(row)}>
          {a.label}
        </button>
      ))}
    </div>
  ),
}));

import IPAMPage from './page';

const listOp = 'GET /api/v1/sdn/gateway/ipam/pools';
const createOp = 'POST /api/v1/sdn/gateway/ipam/pools';
const updateOp = 'PUT /api/v1/sdn/gateway/ipam/pools/{id}';
const deleteOp = 'DELETE /api/v1/sdn/gateway/ipam/pools/{id}';
const allocationsOp = 'GET /api/v1/sdn/gateway/ipam/allocations';
const reason = 'not-configured: gateway';

const pool = {
  id: 'pool-a',
  name: 'prod',
  cidr: '10.0.0.0/24',
  gateway: '10.0.0.1',
  zone: 'control-plane',
  description: 'prod pool',
  total: '254',
  allocated: '127',
  available: '127',
};

let fetchMock: ReturnType<typeof vi.fn>;

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string, root: HTMLElement = document.body) {
  return within(root).getByRole('button', { name }) as HTMLButtonElement;
}

function methods(): string[] {
  return fetchMock.mock.calls.map((c) => (c[1] as RequestInit | undefined)?.method ?? 'GET');
}

describe('IPAMPage capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    toast.mockReset();
    fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify({ payload: { pools: [pool] } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    );
    vi.stubGlobal('fetch', fetchMock);
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('does not fetch the pools and shows the reason when the list op is off', async () => {
    offOnly(listOp);
    render(<IPAMPage />);

    const card = await screen.findByTestId('ipam-not-enabled');
    expect(card.textContent).toContain(reason);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.queryByTestId('row-pool-a')).toBeNull();
    const refresh = button('Refresh');
    expect(refresh.disabled).toBe(true);
    expect(refresh.getAttribute('title')).toBe(reason);
    expect(refresh.getAttribute('data-capability-op')).toBe(listOp);
  });

  it('creates a pool without refetching the list while the list op is off', async () => {
    offOnly(listOp);
    render(<IPAMPage />);

    await screen.findByTestId('ipam-not-enabled');
    fireEvent.click(button('Create Pool'));
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText(/Name/), { target: { value: 'lab' } });
    fireEvent.change(within(dialog).getByLabelText(/CIDR/), { target: { value: '192.0.2.0/24' } });
    fireEvent.click(button('Create Pool', dialog));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Pool created' })),
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(methods()).toEqual(['POST']);
    expect(screen.getByTestId('ipam-not-enabled')).toBeTruthy();
  });

  it('withholds Create Pool with the server reason', async () => {
    offOnly(createOp);
    render(<IPAMPage />);

    await screen.findByTestId('row-pool-a');
    const create = button('Create Pool');
    expect(create.disabled).toBe(true);
    expect(create.getAttribute('title')).toBe(reason);
    expect(create.getAttribute('data-capability-op')).toBe(createOp);
  });

  it('withholds Edit while the update op is off', async () => {
    offOnly(updateOp);
    render(<IPAMPage />);

    const row = await screen.findByTestId('row-pool-a');
    const edit = button('Edit', row);
    expect(edit.disabled).toBe(true);
    expect(edit.getAttribute('title')).toBe(reason);
    fireEvent.click(edit);
    expect(screen.queryByText('Edit Pool: prod')).toBeNull();
  });

  it('withholds View Allocations while the allocations op is off', async () => {
    offOnly(allocationsOp);
    render(<IPAMPage />);

    const row = await screen.findByTestId('row-pool-a');
    const view = button('View Allocations', row);
    expect(view.disabled).toBe(true);
    expect(view.getAttribute('title')).toBe(reason);
    fireEvent.click(view);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('withholds Delete while the delete op is off', async () => {
    offOnly(deleteOp);
    render(<IPAMPage />);

    const row = await screen.findByTestId('row-pool-a');
    const del = button('Delete', row);
    expect(del.disabled).toBe(true);
    expect(del.getAttribute('title')).toBe(reason);
    fireEvent.click(del);
    expect(screen.queryByText('Delete Pool: prod')).toBeNull();
    expect(methods()).not.toContain('DELETE');
  });

  it('offers every control when the server does', async () => {
    render(<IPAMPage />);

    const row = await screen.findByTestId('row-pool-a');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    for (const b of [
      button('Refresh'),
      button('Create Pool'),
      button('Edit', row),
      button('View Allocations', row),
      button('Delete', row),
    ]) {
      expect(b.disabled).toBe(false);
      expect(b.hasAttribute('title')).toBe(false);
    }
  });
});
