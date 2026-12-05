// CommandItem is the option of every faceted filter and picker. It was a
// bare div with no role, so getByRole('option') never found the users
// Status facet's options (iam-users-port "should filter users by status").
// Items are options inside a listbox; a disabled item ignores selection.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Command, CommandGroup, CommandItem, CommandList } from './command';

describe('CommandItem', () => {
  afterEach(cleanup);

  function renderItems(onActive: () => void, onPending: () => void) {
    render(
      <Command>
        <CommandList>
          <CommandGroup>
            <CommandItem onSelect={onActive}>Active</CommandItem>
            <CommandItem onSelect={onPending} disabled>
              Pending
            </CommandItem>
          </CommandGroup>
        </CommandList>
      </Command>,
    );
  }

  it('is an option in a listbox, selectable by click and by keyboard', () => {
    const onActive = vi.fn();
    renderItems(onActive, vi.fn());

    expect(screen.getByRole('listbox')).toBeTruthy();
    const active = screen.getByRole('option', { name: /^active/i });
    fireEvent.click(active);
    fireEvent.keyDown(active, { key: 'Enter' });
    expect(onActive).toHaveBeenCalledTimes(2);
    expect(active.getAttribute('data-disabled')).toBeNull();
  });

  it('marks a disabled option and ignores its selection', () => {
    const onPending = vi.fn();
    renderItems(vi.fn(), onPending);

    const pending = screen.getByRole('option', { name: /^pending/i });
    expect(pending.getAttribute('aria-disabled')).toBe('true');
    expect(pending.getAttribute('data-disabled')).toBe('true');
    fireEvent.click(pending);
    fireEvent.keyDown(pending, { key: 'Enter' });
    expect(onPending).not.toHaveBeenCalled();
  });
});
