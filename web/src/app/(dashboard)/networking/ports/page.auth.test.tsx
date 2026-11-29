import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ReactNode } from 'react';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import { certificateToBase64 } from '@/hooks/use-sdn-port-auth';

// #2064: the ports page's Authenticate row action posts a PEM certificate
// through AuthenticatePort (POST /sdn/bridges/{name}/ports/{port}/auth), and
// Revoke Auth asks the operator to confirm before RevokePortAuth (DELETE on
// the same path). Each is disabled with the reason when its op is off.

type Row = Record<string, unknown> & { id: string };
type Column = { id?: string; accessorKey?: string; cell?: (ctx: { row: { getValue: (k: string) => unknown; original: Row } }) => ReactNode };
type Action = { label: string; onClick: (rows: Row[]) => void };

vi.mock('@/components/ui/data-table', () => ({
  createSelectColumn: () => ({ id: 'select' }),
  DataTable: ({ columns, data, bulkActions }: { columns: Column[]; data: Row[]; bulkActions: Action[] }) => (
    <div>
      {data.map((r) => (
        <div key={r.id} data-testid={`row-${r.id}`}>
          {columns
            .filter((c) => c.cell)
            .map((c, i) => (
              <div key={i} data-col={c.accessorKey ?? c.id}>
                {c.cell!({ row: { getValue: (k) => r[k], original: r } })}
              </div>
            ))}
        </div>
      ))}
      {bulkActions.map((a) => (
        <button key={a.label} onClick={() => a.onClick(data)}>
          bulk-{a.label}
        </button>
      ))}
    </div>
  ),
}));

type RowAction = { label: string; onClick: (r: Row) => void; disabled?: boolean; title?: string };
vi.mock('@/components/ui/data-table-row-actions', () => ({
  DataTableRowActions: ({ row, actions }: { row: Row; actions: RowAction[] }) => (
    <div>
      {actions.map((a) => (
        <button key={a.label} disabled={a.disabled} title={a.title} onClick={() => a.onClick(row)}>
          {a.label}
        </button>
      ))}
    </div>
  ),
}));

// caps.off lists the ops the server does not offer; every other op is on.
const caps = vi.hoisted(() => ({ off: new Set<string>() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: (op: string) =>
      caps.off.has(op) ? { enabled: false, reason: `${op} is not offered` } : { enabled: true },
  }),
}));

import PortsPage from './page';

const AUTH_PATH = '/api/v1/sdn/bridges/br-int/ports/p1/auth';
const AUTH_OP = 'POST /api/v1/sdn/bridges/{name}/ports/{port}/auth';
const REVOKE_OP = 'DELETE /api/v1/sdn/bridges/{name}/ports/{port}/auth';
const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';

function routes(extra: Record<string, Answer> = {}): Record<string, Answer> {
  return {
    'GET /api/v1/sdn/bridges': ok({ bridges: [{ id: 'br-int' }] }),
    'GET /api/v1/sdn/bridges/br-int/ports': ok({
      ports: [{ id: 'p1', config: { name: 'eth0' }, status: 'PORT_STATUS_UP' }],
    }),
    ...extra,
  };
}

async function rowAction(name: string): Promise<HTMLButtonElement> {
  render(withControlPlane(<PortsPage />));
  await screen.findByText('eth0');
  return within(screen.getByTestId('row-p1')).getByRole('button', { name }) as HTMLButtonElement;
}

async function click(el: HTMLElement): Promise<void> {
  await act(async () => {
    fireEvent.click(el);
  });
}

describe('SDNPortsPage port authentication (#2064)', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    caps.off.clear();
  });

  it('Authenticate posts the PEM certificate through POST .../auth', async () => {
    const sent = stubControlPlane(
      routes({ [`POST ${AUTH_PATH}`]: ok({ status: { success: true, message: 'authenticated' } }) })
    );
    await click(await rowAction('Authenticate'));

    const dialog = await screen.findByRole('dialog');
    fireEvent.change(within(dialog).getByLabelText('Certificate (PEM)'), { target: { value: PEM } });
    await click(within(dialog).getByRole('button', { name: 'Authenticate port' }));

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: AUTH_PATH,
        body: { certificate: certificateToBase64(PEM), format: 'PEM' },
      })
    );
  });

  it('Revoke Auth asks first, then sends DELETE .../auth', async () => {
    const sent = stubControlPlane(
      routes({ [`DELETE ${AUTH_PATH}`]: ok({ status: { success: true, message: 'revoked' } }) })
    );
    await click(await rowAction('Revoke Auth'));

    const dialog = await screen.findByRole('dialog');
    expect(sent.filter((r) => r.method === 'DELETE')).toEqual([]);
    await click(within(dialog).getByRole('button', { name: 'Revoke' }));

    await waitFor(() => expect(sent).toContainEqual({ method: 'DELETE', path: AUTH_PATH, body: undefined }));
  });

  it('Cancel on the revoke confirm sends nothing', async () => {
    const sent = stubControlPlane(routes());
    await click(await rowAction('Revoke Auth'));

    const dialog = await screen.findByRole('dialog');
    await click(within(dialog).getByRole('button', { name: 'Cancel' }));

    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(sent.filter((r) => r.method === 'DELETE')).toEqual([]);
  });

  it('disables Authenticate with the reason when AuthenticatePort is off', async () => {
    caps.off.add(AUTH_OP);
    const sent = stubControlPlane(routes());
    const button = await rowAction('Authenticate');

    expect(button.disabled).toBe(true);
    expect(button.getAttribute('title')).toBe(`${AUTH_OP} is not offered`);
    await click(button);
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(sent.filter((r) => r.method === 'POST')).toEqual([]);
  });

  it('disables Revoke Auth with the reason when RevokePortAuth is off', async () => {
    caps.off.add(REVOKE_OP);
    const sent = stubControlPlane(routes());
    const button = await rowAction('Revoke Auth');

    expect(button.disabled).toBe(true);
    expect(button.getAttribute('title')).toBe(`${REVOKE_OP} is not offered`);
    await click(button);
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(sent.filter((r) => r.method === 'DELETE')).toEqual([]);
  });
});
