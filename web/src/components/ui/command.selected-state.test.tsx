// An option's accessible selected state follows its caller's checkmark:
// CommandItem took aria-selected=false for every option, so the member-role
// editor and the faceted filter announced their checked values as unselected.
import type { ReactNode } from 'react';
import { cleanup, render, screen } from '@testing-library/react';
import type { Column } from '@tanstack/react-table';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Command, CommandGroup, CommandItem, CommandList } from './command';
import { DataTableFacetedFilter } from './data-table-faceted-filter';
import { MemberRoleEditor } from '@/components/features/tenant/member-role-editor';

// The popover is held open: the real Radix popover takes tens of seconds of
// synchronous work per open in jsdom, which starved Vitest's worker RPC
// ("Timeout calling onTaskUpdate" failed the Web Console job, #2509), and it
// is not under test. Command and CommandItem stay real: they and the callers'
// selected prop are what these cases check (as member-role-editor.test.tsx
// mocks the popover too).
vi.mock('@/components/ui/popover', () => ({
  Popover: ({ children }: { children: ReactNode }) => <>{children}</>,
  PopoverTrigger: ({ children }: { children: ReactNode }) => <>{children}</>,
  PopoverContent: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));

// optionByText finds the ARIA option whose text starts with label. A
// getByRole query with a name option computes every element's accessible
// name and visibility in jsdom; for the member-role editor's popover that took
// over 15 s of synchronous work, long enough to starve Vitest's worker RPC
// (an unhandled "Timeout calling snapshotSaved" fails the run, #2509). Roles
// are still read from the DOM the components render.
function optionByText(label: RegExp): HTMLElement {
  const match = screen
    .getAllByRole('option', { hidden: true })
    .filter((el) => label.test((el.textContent ?? '').trim()));
  expect(match).toHaveLength(1);
  return match[0];
}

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
    expect(optionByText(/^chosen/i).getAttribute('aria-selected')).toBe('true');
    expect(optionByText(/^other/i).getAttribute('aria-selected')).toBe('false');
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
    expect(optionByText(/active/i).getAttribute('aria-selected')).toBe('true');
    expect(optionByText(/disabled/i).getAttribute('aria-selected')).toBe('false');
  });

  it('the member-role editor announces the current role as selected', () => {
    render(<MemberRoleEditor currentRole="admin" onRoleChange={vi.fn()} />);
    expect(optionByText(/^admin/i).getAttribute('aria-selected')).toBe('true');
    expect(optionByText(/^viewer/i).getAttribute('aria-selected')).toBe('false');
  });
});
