// Ticking a row's select checkbox selects the row and does not open it: the
// click must not reach the row's onRowClick (iam-apps-port "should select
// multiple applications with checkboxes" left the list for the detail page).
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { ColumnDef } from '@tanstack/react-table';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DataTable, createSelectColumn } from './data-table';

interface Item {
  name: string;
}

const columns: ColumnDef<Item>[] = [
  createSelectColumn<Item>(),
  { accessorKey: 'name', header: 'Name', cell: ({ row }) => row.original.name },
];

describe('DataTable select column', () => {
  afterEach(cleanup);

  it('selects the row without calling onRowClick', () => {
    const onRowClick = vi.fn();
    render(<DataTable columns={columns} data={[{ name: 'one' }, { name: 'two' }]} onRowClick={onRowClick} />);

    const boxes = screen.getAllByRole('checkbox', { name: 'Select row' });
    fireEvent.click(boxes[0]);

    expect(onRowClick).not.toHaveBeenCalled();
    expect(boxes[0].getAttribute('data-state')).toBe('checked');

    fireEvent.click(screen.getByText('two'));
    expect(onRowClick).toHaveBeenCalledWith({ name: 'two' });
  });
});
