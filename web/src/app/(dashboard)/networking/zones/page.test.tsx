// #2065 (epic #1665 slice 28): the Network Zones page performs the four
// SDNService NetworkZone operations (list, create, update, delete) through
// the SDK SDN client (useSDN, the network boundary, mocked here; #2043), and
// never through a hand-built fetch(). The capability gate is all-on here;
// page.capability-gate.test.tsx covers the gate.
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';

type Reply = { error?: string; body?: unknown };

const { sdn, toast, replies } = vi.hoisted(() => {
  const replies: { reply: (op: string) => Reply } = { reply: () => ({}) };
  const answer = (op: string) => {
    const r = replies.reply(op);
    return r.error !== undefined
      ? { success: false, error: { code: 'ERROR', message: r.error } }
      : { success: true, data: r.body };
  };
  return {
    replies,
    toast: vi.fn(),
    sdn: {
      listNetworkZones: vi.fn(async () => answer('list')),
      createNetworkZone: vi.fn(async (_req: unknown) => answer('create')),
      updateNetworkZone: vi.fn(async (_name: string, _spec: unknown) => answer('update')),
      deleteNetworkZone: vi.fn(async (_name: string) => answer('delete')),
    },
  };
});

vi.mock('@/hooks', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/hooks')>()),
  useSDN: () => sdn,
}));

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: () => ({ enabled: true }),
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

function zone(name: string, extra: Record<string, unknown> = {}) {
  return {
    name,
    offset: 12,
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
    ...extra,
  };
}

const transit = zone('transit', { offset: 0, port_classes: ['gateway'], isolate: false });
const provisioning = zone('provisioning', {
  offset: 5,
  port_classes: ['hypervisor', 'gateway'],
  lifecycle_role: 'provisioning',
});
const lab = zone('lab');

describe('ZonesPage', () => {
  let fetchSpy: MockInstance<typeof fetch>;

  beforeEach(() => {
    vi.clearAllMocks();
    replies.reply = () => ({ body: { zones: [transit, provisioning, lab] } });
    fetchSpy = vi.spyOn(globalThis, 'fetch');
  });

  afterEach(() => {
    fetchSpy.mockRestore();
    cleanup();
  });

  it('lists zones with the built-in badge on built-in zones only, through the SDK', async () => {
    render(<ZonesPage />);

    const builtin = await screen.findByTestId('row-transit');
    expect(within(builtin).getByText('built-in')).toBeTruthy();
    expect(within(screen.getByTestId('row-lab')).queryByText('built-in')).toBeNull();
    expect(sdn.listNetworkZones).toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("shows the SDK's load error and Retry refetches", async () => {
    replies.reply = () => ({ error: 'sdn service unavailable' });
    render(<ZonesPage />);

    expect(await screen.findByText('Error Loading Zones')).toBeTruthy();
    expect(screen.getByText(/sdn service unavailable/)).toBeTruthy();
    replies.reply = () => ({ body: { zones: [lab] } });
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByTestId('row-lab')).toBeTruthy();
    expect(sdn.listNetworkZones).toHaveBeenCalledTimes(2);
  });

  it('creates a zone with the form body, no privileged_access when empty', async () => {
    render(<ZonesPage />);
    await screen.findByTestId('row-lab');

    fireEvent.click(screen.getByTestId('zone-create'));
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByTestId('zone-name'), { target: { value: 'iot' } });
    fireEvent.click(within(dialog).getByTestId('zone-submit'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Zone created' })),
    );
    expect(sdn.createNetworkZone).toHaveBeenCalledTimes(1);
    expect(sdn.createNetworkZone.mock.calls[0][0]).toEqual({
      name: 'iot',
      offset: 9,
      port_classes: ['hypervisor'],
      internet_ingress: false,
      isolate_from: [],
      allow_to: [],
      services: [],
      isolate: true,
      oob: false,
      lifecycle_role: '',
    });
    await waitFor(() => expect(sdn.listNetworkZones).toHaveBeenCalledTimes(2));
  });

  it('refuses a create with no name', async () => {
    render(<ZonesPage />);
    await screen.findByTestId('row-lab');

    fireEvent.click(screen.getByTestId('zone-create'));
    const dialog = await screen.findByRole('dialog');
    const submit = within(dialog).getByTestId('zone-submit') as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    fireEvent.click(submit);
    expect(sdn.createNetworkZone).not.toHaveBeenCalled();
  });

  it('edits an owner zone by its name', async () => {
    render(<ZonesPage />);
    const row = await screen.findByTestId('row-lab');

    fireEvent.click(within(row).getByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('Edit Zone: lab')).toBeTruthy();
    fireEvent.change(within(dialog).getByLabelText('Offset (9-99)'), { target: { value: '20' } });
    fireEvent.click(within(dialog).getByTestId('zone-submit'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Zone updated' })),
    );
    const [name, body] = sdn.updateNetworkZone.mock.calls[0] as [string, Record<string, unknown>];
    expect(name).toBe('lab');
    expect(body.offset).toBe(20);
    expect(body).not.toHaveProperty('name');
  });

  it("overrides a built-in zone's policy only", async () => {
    render(<ZonesPage />);
    const row = await screen.findByTestId('row-provisioning');

    fireEvent.click(within(row).getByRole('button', { name: 'Override (Edit)' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('Override Built-in Zone: provisioning')).toBeTruthy();
    expect(within(dialog).queryByLabelText('Offset (9-99)')).toBeNull();
    expect(within(dialog).queryByText('Port Classes')).toBeNull();
    fireEvent.click(within(dialog).getByRole('switch', { name: /Internet Ingress/ }));
    fireEvent.click(within(dialog).getByTestId('zone-submit'));

    await waitFor(() => expect(sdn.updateNetworkZone).toHaveBeenCalledTimes(1));
    const [name, body] = sdn.updateNetworkZone.mock.calls[0] as [string, Record<string, unknown>];
    expect(name).toBe('provisioning');
    expect(body.internet_ingress).toBe(true);
    expect(body.offset).toBe(5);
    expect(body.port_classes).toEqual(['hypervisor', 'gateway']);
    expect(body.lifecycle_role).toBe('provisioning');
  });

  it('a required built-in zone offers no Delete', async () => {
    render(<ZonesPage />);
    // The server refuses to omit a required built-in (ErrOmitRequired).
    const row = await screen.findByTestId('row-provisioning');

    expect(within(row).getByRole('button', { name: 'Override (Edit)' })).toBeTruthy();
    expect(within(row).queryByRole('button', { name: 'Delete' })).toBeNull();
    expect(
      within(screen.getByTestId('row-lab')).getByRole('button', { name: 'Delete' }),
    ).toBeTruthy();
  });

  it('deletes an owner zone after the confirm dialog', async () => {
    render(<ZonesPage />);
    const row = await screen.findByTestId('row-lab');

    fireEvent.click(within(row).getByRole('button', { name: 'Delete' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText('Delete Zone: lab')).toBeTruthy();
    expect(sdn.deleteNetworkZone).not.toHaveBeenCalled();
    fireEvent.click(within(dialog).getByTestId('zone-delete-confirm'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Zone deleted' })),
    );
    expect(sdn.deleteNetworkZone).toHaveBeenCalledWith('lab');
    await waitFor(() => expect(sdn.listNetworkZones).toHaveBeenCalledTimes(2));
  });

  it("toasts a failed create with the SDK's error", async () => {
    render(<ZonesPage />);
    await screen.findByTestId('row-lab');
    replies.reply = (op) =>
      op === 'create' ? { error: 'offset 9 taken' } : { body: { zones: [lab] } };

    fireEvent.click(screen.getByTestId('zone-create'));
    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByTestId('zone-name'), { target: { value: 'iot' } });
    fireEvent.click(within(dialog).getByTestId('zone-submit'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to create zone', description: 'offset 9 taken' }),
      ),
    );
  });

  it("toasts a failed update with the SDK's error", async () => {
    render(<ZonesPage />);
    const row = await screen.findByTestId('row-lab');
    replies.reply = (op) =>
      op === 'update' ? { error: 'bad allow_to' } : { body: { zones: [lab] } };

    fireEvent.click(within(row).getByRole('button', { name: 'Edit' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByTestId('zone-submit'));

    await waitFor(() =>
      expect(toast).toHaveBeenCalledWith(
        expect.objectContaining({ title: 'Failed to update zone', description: 'bad allow_to' }),
      ),
    );
  });

  it("shows a failed delete's SDK error in the confirm dialog", async () => {
    render(<ZonesPage />);
    const row = await screen.findByTestId('row-lab');
    replies.reply = (op) =>
      op === 'delete' ? { error: 'zone in use' } : { body: { zones: [lab] } };

    fireEvent.click(within(row).getByRole('button', { name: 'Delete' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByTestId('zone-delete-confirm'));

    expect(await within(dialog).findByText('Delete Failed')).toBeTruthy();
    expect(within(dialog).getByText('zone in use')).toBeTruthy();
  });
});
