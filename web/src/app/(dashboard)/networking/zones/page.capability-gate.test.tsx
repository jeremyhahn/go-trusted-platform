// #2065 (epic #1665 slice 28): the Network Zones page reads the capability
// gate. The zones are not fetched when their GET op is off, Create Zone
// follows POST, each row's Edit (or Override (Edit) on a built-in zone)
// follows PUT and Delete follows DELETE.
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { toast, sdn } = vi.hoisted(() => ({
  toast: vi.fn(),
  sdn: {
    listNetworkZones: vi.fn(),
    createNetworkZone: vi.fn(),
    updateNetworkZone: vi.fn(),
    deleteNetworkZone: vi.fn(),
  },
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
// The page reaches the server through the SDK SDN client (#2043).
vi.mock('@/hooks', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/hooks')>()),
  useSDN: () => sdn,
}));

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: caps.capability,
    reload: () => {},
  }),
}));

type Row = Record<string, unknown> & { name: string };
type Column = {
  id?: string;
  cell?: (ctx: { row: { getValue: (k: string) => unknown; original: Row } }) => ReactNode;
};

vi.mock('@/components/ui/data-table', () => ({
  createSelectColumn: () => ({ id: 'select' }),
  DataTable: ({ columns, data }: { columns: Column[]; data: Row[] }) => (
    <div>
      {data.map((r) => (
        <div key={r.name} data-testid={`row-${r.name}`}>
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

import ZonesPage from './page';

const listOp = 'GET /api/v1/sdn/zones';
const createOp = 'POST /api/v1/sdn/zones';
const updateOp = 'PUT /api/v1/sdn/zones/{name}';
const deleteOp = 'DELETE /api/v1/sdn/zones/{name}';
const reason = 'not-configured: sdn';

function zone(name: string, offset: number) {
  return {
    name,
    offset,
    port_classes: ['hypervisor'],
    internet_ingress: false,
    isolate_from: [],
    allow_to: [],
    services: [],
    isolate: true,
    oob: false,
    lifecycle_role: '',
    restart_required: false,
    created_at: '',
    updated_at: '',
  };
}


function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: string, root: HTMLElement = document.body) {
  return within(root).getByRole('button', { name }) as HTMLButtonElement;
}

describe('ZonesPage capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    toast.mockReset();
    vi.clearAllMocks();
    sdn.listNetworkZones.mockResolvedValue({
      success: true,
      data: { zones: [zone('transit', 0), zone('lab', 12)] },
    });
  });

  afterEach(() => {
    cleanup();
  });

  it('does not fetch the zones and shows the reason when the list op is off', async () => {
    offOnly(listOp);
    render(<ZonesPage />);

    const card = await screen.findByTestId('zones-not-enabled');
    expect(card.textContent).toContain(reason);
    await new Promise((r) => setTimeout(r, 20));
    expect(sdn.listNetworkZones).not.toHaveBeenCalled();
    expect(screen.queryByTestId('zones-table')).toBeNull();
    expect(screen.queryByTestId('row-lab')).toBeNull();
    const refresh = button('Refresh zones');
    expect(refresh.disabled).toBe(true);
    expect(refresh.getAttribute('title')).toBe(reason);
    expect(refresh.getAttribute('data-capability-op')).toBe(listOp);
  });

  it('withholds Create Zone with the server reason', async () => {
    offOnly(createOp);
    render(<ZonesPage />);

    await screen.findByTestId('row-lab');
    const create = screen.getByTestId('zone-create') as HTMLButtonElement;
    expect(create.disabled).toBe(true);
    expect(create.getAttribute('title')).toBe(reason);
    expect(create.getAttribute('data-capability-op')).toBe(createOp);
    fireEvent.click(create);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('withholds Edit and Override (Edit) while the update op is off', async () => {
    offOnly(updateOp);
    render(<ZonesPage />);

    const row = await screen.findByTestId('row-lab');
    const edit = button('Edit', row);
    expect(edit.disabled).toBe(true);
    expect(edit.getAttribute('title')).toBe(reason);
    const override = button('Override (Edit)', screen.getByTestId('row-transit'));
    expect(override.disabled).toBe(true);
    expect(override.getAttribute('title')).toBe(reason);
    fireEvent.click(edit);
    expect(screen.queryByText('Edit Zone: lab')).toBeNull();
  });

  it('withholds Delete while the delete op is off', async () => {
    offOnly(deleteOp);
    render(<ZonesPage />);

    const row = await screen.findByTestId('row-lab');
    const del = button('Delete', row);
    expect(del.disabled).toBe(true);
    expect(del.getAttribute('title')).toBe(reason);
    fireEvent.click(del);
    expect(screen.queryByText('Delete Zone: lab')).toBeNull();
    expect(sdn.deleteNetworkZone).not.toHaveBeenCalled();
  });

  it('offers every control when the server does', async () => {
    render(<ZonesPage />);

    const row = await screen.findByTestId('row-lab');
    expect(sdn.listNetworkZones).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId('zones-table')).toBeTruthy();
    for (const b of [
      button('Refresh zones'),
      screen.getByTestId('zone-create') as HTMLButtonElement,
      button('Edit', row),
      button('Delete', row),
      button('Override (Edit)', screen.getByTestId('row-transit')),
    ]) {
      expect(b.disabled).toBe(false);
      expect(b.hasAttribute('title')).toBe(false);
    }
  });
});
