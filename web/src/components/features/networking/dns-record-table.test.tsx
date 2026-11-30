import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import type { DNSRecord } from '@/types/infrastructure';

import { useCapabilities } from '@/hooks/use-capabilities';

import { DNSRecordTable } from './dns-record-table';

// An open Radix menu stalls every later await in jsdom for tens of seconds, so
// this file renders the menu as plain elements: the content is always shown,
// an item keeps the gate's props (disabled becomes aria-disabled, as Radix
// does) and runs onSelect on click only when it is enabled.
vi.mock('@/components/ui/dropdown-menu', async () => {
  const { createElement, Fragment } = await import('react');
  type Props = { children?: ReactNode } & Record<string, unknown>;
  const passthrough = ({ children }: Props) => createElement(Fragment, null, children);
  const DropdownMenuItem = ({ children, disabled, onSelect, ...rest }: Props) =>
    createElement(
      'div',
      {
        ...rest,
        role: 'menuitem',
        'aria-disabled': disabled ? 'true' : undefined,
        onClick: disabled ? undefined : (onSelect as (() => void) | undefined),
      },
      children,
    );
  return {
    DropdownMenu: passthrough,
    DropdownMenuTrigger: passthrough,
    DropdownMenuContent: ({ children }: Props) => createElement('div', { role: 'menu' }, children),
    DropdownMenuItem,
    DropdownMenuLabel: ({ children }: Props) => createElement('div', null, children),
    DropdownMenuSeparator: () => createElement('hr'),
  };
});

// #2060 (DNSService UpdateRecord, DeleteRecord): the record table's Edit and
// Delete items sit behind their ops' capability gates, and Delete asks first.
// The real SDK runs against a stubbed fetch.

const CAPS_PATH = 'GET /api/v1/capabilities';
const DELETE_PATH = 'DELETE /api/v1/dns/zones/example.com/records/A/www';

const UPDATE_RECORD_OP = 'PUT /api/v1/dns/zones/{zone}/records';
const DELETE_RECORD_OP = 'DELETE /api/v1/dns/zones/{zone}/records/{type}/{name}';
const OPS = [UPDATE_RECORD_OP, DELETE_RECORD_OP];

function caps(off: string[] = []): Answer {
  const capabilities = OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: dns' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const record: DNSRecord = { id: 'A-www-192.0.2.10', name: 'www', type: 'A', value: '192.0.2.10', ttl: 300 };

// Reads the capabilities through the same client the gates use, so the answer
// is cached before the menu (and the gates in it) mounts.
function CapabilitiesProbe() {
  const { loading } = useCapabilities();
  return <span data-testid="capabilities-probe">{loading ? 'loading' : 'answered'}</span>;
}

async function renderTable(onRefresh: () => void, onEdit: (r: DNSRecord) => void) {
  render(
    withControlPlane(
      <>
        <CapabilitiesProbe />
        <DNSRecordTable zoneName="example.com" records={[record]} onRefresh={onRefresh} onEdit={onEdit} />
      </>,
    ),
  );
  await waitFor(() => expect(screen.getByTestId('capabilities-probe').textContent).toBe('answered'));
}

// An open Radix menu keeps its focus and pointer listeners alive, and in jsdom
// every async query, act() or timer poll against it takes tens of seconds. So
// each case waits for the capabilities answer with the menu closed, opens the
// menu with a plain keyDown, and reads it only with synchronous queries.
function openMenu() {
  fireEvent.keyDown(screen.getByRole('button', { name: 'Actions for www' }), { key: 'Enter' });
}

function menuItem(name: string): HTMLElement {
  const item = screen.getByText(name).closest<HTMLElement>('[role="menuitem"]');
  expect(item).not.toBeNull();
  return item as HTMLElement;
}

function settle(ms = 50) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const key = (r: { method: string; path: string }) => `${r.method} ${r.path}`;

// Polls a plain condition on timers only, once the menu has closed.
async function until(cond: () => boolean) {
  for (let i = 0; i < 40 && !cond(); i++) await settle();
  expect(cond()).toBe(true);
}

beforeEach(() => {
  vi.spyOn(window, 'confirm').mockReturnValue(true);
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('DNSRecordTable', () => {
  it('deletes a record through DELETE /dns/zones/{zone}/records/{type}/{name} after the confirm and refreshes', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [DELETE_PATH]: ok({}) });
    const onRefresh = vi.fn();
    await renderTable(onRefresh, vi.fn());

    openMenu();
    const del = menuItem('Delete');
    expect(del.getAttribute('data-capability-enabled')).toBe('true');
    fireEvent.click(del);

    expect(window.confirm).toHaveBeenCalled();
    await until(() => sent.some((r) => key(r) === DELETE_PATH));
    await until(() => onRefresh.mock.calls.length > 0);
  });

  it('sends no delete when the confirm is cancelled', async () => {
    vi.mocked(window.confirm).mockReturnValue(false);
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [DELETE_PATH]: ok({}) });
    const onRefresh = vi.fn();
    await renderTable(onRefresh, vi.fn());

    openMenu();
    const del = menuItem('Delete');
    expect(del.getAttribute('data-capability-enabled')).toBe('true');
    fireEvent.click(del);

    expect(window.confirm).toHaveBeenCalled();
    await settle();
    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);
    expect(onRefresh).not.toHaveBeenCalled();
  });

  it('opens the edit form through onEdit when Edit is offered', async () => {
    stubControlPlane({ [CAPS_PATH]: caps() });
    const onEdit = vi.fn();
    await renderTable(vi.fn(), onEdit);

    openMenu();
    const edit = menuItem('Edit');
    expect(edit.getAttribute('data-capability-enabled')).toBe('true');
    fireEvent.click(edit);

    expect(onEdit).toHaveBeenCalledWith(record);
  });

  it('withholds Edit and Delete with the reason when their ops are off', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(OPS), [DELETE_PATH]: ok({}) });
    const onEdit = vi.fn();
    await renderTable(vi.fn(), onEdit);

    openMenu();
    const edit = menuItem('Edit');
    const del = menuItem('Delete');
    for (const item of [edit, del]) {
      expect(item.getAttribute('data-capability-enabled')).toBe('false');
      expect(item.getAttribute('aria-disabled')).toBe('true');
      expect(item.getAttribute('title')).toBe('not-configured: dns');
    }

    fireEvent.click(del);
    fireEvent.click(edit);
    // A withheld item leaves the menu open, so this checks without waiting:
    // the delete would only be sent after the confirm.
    expect(window.confirm).not.toHaveBeenCalled();
    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);
    expect(onEdit).not.toHaveBeenCalled();
  });
});
