// An option's accessible selected state follows its caller's checkmark:
// CommandItem took aria-selected=false for every option, so the member-role
// editor and the faceted filter announced their checked values as unselected.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { Column } from '@tanstack/react-table';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Command, CommandGroup, CommandItem, CommandList } from './command';
import { DataTableFacetedFilter } from './data-table-faceted-filter';
import { MemberRoleEditor } from '@/components/features/tenant/member-role-editor';

describe('CommandItem selected state', () => {
  afterEach(cleanup);

  it('sets aria-selected from the selected prop and defaults it to false', () => {
    render(
      <Command>
        <CommandList>
          <CommandGroup>
            <CommandItem selected>Chosen</CommandItem>
            <CommandItem>Other</CommandItem>
          </CommandGroup>
        </CommandList>
      </Command>,
    );
    expect(screen.getByRole('option', { name: /^chosen/i }).getAttribute('aria-selected')).toBe('true');
    expect(screen.getByRole('option', { name: /^other/i }).getAttribute('aria-selected')).toBe('false');
  });

  it('the faceted filter announces its filtered values as selected', () => {
    const column = {
      getFilterValue: () => ['active'],
      setFilterValue: vi.fn(),
      getFacetedUniqueValues: () => new Map<string, number>(),
    } as unknown as Column<unknown, unknown>;
    render(
      <DataTableFacetedFilter
        column={column}
        title="Status"
        options={[
          { label: 'Active', value: 'active' },
          { label: 'Disabled', value: 'disabled' },
        ]}
      />,
    );
    fireEvent.click(screen.getByRole('button', { name: /status/i }));
    expect(screen.getByRole('option', { name: /active/i }).getAttribute('aria-selected')).toBe('true');
    expect(screen.getByRole('option', { name: /disabled/i }).getAttribute('aria-selected')).toBe('false');
  });

  it('the member-role editor announces the current role as selected', () => {
    render(<MemberRoleEditor currentRole="admin" onRoleChange={vi.fn()} />);
    fireEvent.click(screen.getByRole('combobox', { name: 'Select role' }));
    expect(screen.getByRole('option', { name: /^admin/i }).getAttribute('aria-selected')).toBe('true');
    expect(screen.getByRole('option', { name: /^viewer/i }).getAttribute('aria-selected')).toBe('false');
  });
});
