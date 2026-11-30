import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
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

async function openMenu() {
  await act(async () => {
    fireEvent.keyDown(screen.getByRole('button', { name: 'Actions for www' }), { key: 'Enter' });
  });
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

    await openMenu();
    const del = await screen.findByRole('menuitem', { name: 'Delete' });
    await waitFor(() => expect(del.getAttribute('data-capability-enabled')).toBe('true'));
    await act(async () => {
      fireEvent.click(del);
    });

    await waitFor(() => expect(sent.some((r) => key(r) === DELETE_PATH)).toBe(true));
    expect(window.confirm).toHaveBeenCalled();
    await waitFor(() => expect(onRefresh).toHaveBeenCalled());
  });

  it('sends no delete when the confirm is cancelled', async () => {
    vi.mocked(window.confirm).mockReturnValue(false);
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [DELETE_PATH]: ok({}) });
    const onRefresh = vi.fn();
    renderTable(onRefresh, vi.fn());

    await openMenu();
    const del = await screen.findByRole('menuitem', { name: 'Delete' });
    await waitFor(() => expect(del.getAttribute('data-capability-enabled')).toBe('true'));
    await act(async () => {
      fireEvent.click(del);
    });

    expect(window.confirm).toHaveBeenCalled();
    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);
    expect(onRefresh).not.toHaveBeenCalled();
  });

  it('opens the edit form through onEdit when Edit is offered', async () => {
    stubControlPlane({ [CAPS_PATH]: caps() });
    const onEdit = vi.fn();
    renderTable(vi.fn(), onEdit);

    await openMenu();
    const edit = await screen.findByRole('menuitem', { name: 'Edit' });
    await waitFor(() => expect(edit.getAttribute('data-capability-enabled')).toBe('true'));
    await act(async () => {
      fireEvent.click(edit);
    });

    expect(onEdit).toHaveBeenCalledWith(record);
  });

  it('withholds Edit and Delete with the reason when their ops are off', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(OPS), [DELETE_PATH]: ok({}) });
    const onEdit = vi.fn();
    renderTable(vi.fn(), onEdit);

    await openMenu();
    const edit = await screen.findByRole('menuitem', { name: 'Edit' });
    const del = screen.getByRole('menuitem', { name: 'Delete' });
    for (const item of [edit, del]) {
      await waitFor(() => expect(item.getAttribute('data-capability-enabled')).toBe('false'));
      expect(item.getAttribute('aria-disabled')).toBe('true');
      expect(item.getAttribute('title')).toBe('not-configured: dns');
    }

    await act(async () => {
      fireEvent.click(del);
    });
    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);

    await openMenu();
    const editAgain = await screen.findByRole('menuitem', { name: 'Edit' });
    await act(async () => {
      fireEvent.click(editAgain);
    });
    expect(onEdit).not.toHaveBeenCalled();
  });
});
