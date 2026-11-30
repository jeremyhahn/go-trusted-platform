import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import type { DNSRecord } from '@/types/infrastructure';

import { DNSRecordTable } from './dns-record-table';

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

function renderTable(onRefresh: () => void, onEdit: (r: DNSRecord) => void) {
  render(
    withControlPlane(
      <DNSRecordTable zoneName="example.com" records={[record]} onRefresh={onRefresh} onEdit={onEdit} />,
    ),
  );
}

// Radix keeps the open menu's focus and pointer listeners alive, so an async
// act() around these events does not settle in jsdom: fire them plainly and
// wait on what they cause.
function openMenu() {
  fireEvent.keyDown(screen.getByRole('button', { name: 'Actions for www' }), { key: 'Enter' });
}

// Role queries walk the whole accessibility tree on every poll and are very
// slow against an open Radix menu in jsdom; find the item by its text.
async function menuItem(name: string): Promise<HTMLElement> {
  const label = await screen.findByText(name);
  const item = label.closest<HTMLElement>('[role="menuitem"]');
  expect(item).not.toBeNull();
  return item as HTMLElement;
}

function settle() {
  return new Promise((resolve) => setTimeout(resolve, 50));
}

const key = (r: { method: string; path: string }) => `${r.method} ${r.path}`;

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
    renderTable(onRefresh, vi.fn());

    openMenu();
    const del = await menuItem('Delete');
    await waitFor(() => expect(del.getAttribute('data-capability-enabled')).toBe('true'));
    fireEvent.click(del);

    await waitFor(() => expect(sent.some((r) => key(r) === DELETE_PATH)).toBe(true));
    expect(window.confirm).toHaveBeenCalled();
    await waitFor(() => expect(onRefresh).toHaveBeenCalled());
  });

  it('sends no delete when the confirm is cancelled', async () => {
    vi.mocked(window.confirm).mockReturnValue(false);
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [DELETE_PATH]: ok({}) });
    const onRefresh = vi.fn();
    renderTable(onRefresh, vi.fn());

    openMenu();
    const del = await menuItem('Delete');
    await waitFor(() => expect(del.getAttribute('data-capability-enabled')).toBe('true'));
    fireEvent.click(del);

    expect(window.confirm).toHaveBeenCalled();
    await settle();
    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);
    expect(onRefresh).not.toHaveBeenCalled();
  });

  it('opens the edit form through onEdit when Edit is offered', async () => {
    stubControlPlane({ [CAPS_PATH]: caps() });
    const onEdit = vi.fn();
    renderTable(vi.fn(), onEdit);

    openMenu();
    const edit = await menuItem('Edit');
    await waitFor(() => expect(edit.getAttribute('data-capability-enabled')).toBe('true'));
    fireEvent.click(edit);

    expect(onEdit).toHaveBeenCalledWith(record);
  });

  it('withholds Edit and Delete with the reason when their ops are off', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(OPS), [DELETE_PATH]: ok({}) });
    const onEdit = vi.fn();
    renderTable(vi.fn(), onEdit);

    openMenu();
    const edit = await menuItem('Edit');
    const del = await menuItem('Delete');
    for (const item of [edit, del]) {
      await waitFor(() => expect(item.getAttribute('data-capability-enabled')).toBe('false'));
      expect(item.getAttribute('aria-disabled')).toBe('true');
      expect(item.getAttribute('title')).toBe('not-configured: dns');
    }

    fireEvent.click(del);
    fireEvent.click(edit);
    await settle();
    expect(window.confirm).not.toHaveBeenCalled();
    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);
    expect(onEdit).not.toHaveBeenCalled();
  });
});
