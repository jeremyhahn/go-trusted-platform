import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type * as React from 'react';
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

// The Radix menu itself is replaced by pass-through parts, as the page
// capability-gate tests do: opened in jsdom, its popper kept the worker's
// event loop busy for the whole file (70 s for three tests in CI), which
// starved the vitest worker RPC ("Timeout calling onTaskUpdate"). The item
// stand-in keeps Radix's contract for a disabled item: it carries
// aria-disabled and data-disabled and withholds onSelect.
vi.mock('@/components/ui/dropdown-menu', async (importOriginal) => {
  const Pass = ({ children }: { children?: React.ReactNode }) => <>{children}</>;
  const Item = ({
    children,
    onSelect,
    disabled,
    title,
    className,
    ...rest
  }: {
    children?: React.ReactNode;
    onSelect?: (event: Event) => void;
    disabled?: boolean;
    title?: string;
    className?: string;
  }) => (
    <div
      {...rest}
      role="menuitem"
      title={title}
      className={className}
      aria-disabled={disabled ? 'true' : undefined}
      data-disabled={disabled ? '' : undefined}
      onClick={() => {
        if (!disabled) onSelect?.(new Event('select'));
      }}
    >
      {children}
    </div>
  );
  return {
    ...(await importOriginal<typeof import('@/components/ui/dropdown-menu')>()),
    DropdownMenu: Pass,
    DropdownMenuTrigger: Pass,
    DropdownMenuContent: ({ children }: { children?: React.ReactNode }) => <div role="menu">{children}</div>,
    DropdownMenuItem: Item,
  };
});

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
  const trigger = screen.getByText('Open menu').closest('button')!;
  fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false });
  if (!document.querySelector('[role="menu"]')) {
    fireEvent.keyDown(trigger, { key: 'Enter' });
  }
}

function item(name: string): HTMLElement {
  const el = screen.getByText(name).closest('[role="menuitem"]');
  expect(el).not.toBeNull();
  return el as HTMLElement;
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
