import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { DataTableRowActions } from './data-table-row-actions';

// The real row-actions menu gates each item that names its server op: an op
// the server does not enable disables the item with the reason as its title,
// and an item with no op renders as before.

const { off } = vi.hoisted(() => ({ off: new Set<string>() }));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: (op: string) =>
      off.has(op) ? { enabled: false, reason: 'not-configured: sdn' } : { enabled: true },
  }),
}));

type Row = { id: string };

const details = vi.fn();
const del = vi.fn();
const plain = vi.fn();

function renderMenu() {
  render(
    <DataTableRowActions<Row>
      row={{ id: 'r1' }}
      actions={[
        { label: 'Details', op: 'GET /x', onClick: details },
        { label: 'Delete', op: 'DELETE /x', onClick: del, variant: 'destructive' },
        { label: 'Plain', onClick: plain },
      ]}
    />,
  );
  const trigger = screen.getByRole('button', { name: 'Open menu' });
  fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false });
  if (!screen.queryByRole('menu')) {
    fireEvent.keyDown(trigger, { key: 'Enter' });
  }
}

function item(name: string): HTMLElement {
  return screen.getByRole('menuitem', { name });
}

beforeEach(() => {
  off.clear();
  details.mockReset();
  del.mockReset();
  plain.mockReset();
});

afterEach(() => {
  cleanup();
});

describe('DataTableRowActions', () => {
  it('a gated item the server does not enable is disabled with the reason and does not call onClick', () => {
    off.add('DELETE /x');
    renderMenu();

    const d = item('Delete');
    expect(d.getAttribute('data-capability-op')).toBe('DELETE /x');
    expect(d.getAttribute('data-capability-enabled')).toBe('false');
    expect(d.getAttribute('aria-disabled') === 'true' || d.hasAttribute('data-disabled')).toBe(true);
    expect(d.getAttribute('title')).toBe('not-configured: sdn');
    fireEvent.click(d);
    expect(del).not.toHaveBeenCalled();
  });

  it('a gated item the server enables carries data-capability-op and data-capability-enabled=true', () => {
    off.add('DELETE /x');
    renderMenu();

    const d = item('Details');
    expect(d.getAttribute('data-capability-op')).toBe('GET /x');
    expect(d.getAttribute('data-capability-enabled')).toBe('true');
    expect(d.hasAttribute('data-disabled')).toBe(false);
    fireEvent.click(d);
    expect(details).toHaveBeenCalledWith({ id: 'r1' });
  });

  it('an item with no op is not gated', () => {
    renderMenu();

    const p = item('Plain');
    expect(p.hasAttribute('data-capability-op')).toBe(false);
    expect(p.hasAttribute('data-disabled')).toBe(false);
  });
});
