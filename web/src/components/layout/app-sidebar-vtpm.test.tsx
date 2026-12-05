import { cleanup, render, screen } from '@testing-library/react';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import { AuthProvider } from '@/contexts/AuthContext';
import { SidebarProvider } from '@/components/ui/sidebar';
import { AppSidebar } from './app-sidebar';

// #2071: the sidebar's Devices group links the vTPM templates page.

vi.mock('next/navigation', () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/devices/vtpm/templates',
}));

const originalMatches = Element.prototype.matches;

beforeAll(() => {
  // jsdom spends seconds resolving ':modal'; nothing in the sidebar is modal.
  Element.prototype.matches = function matches(this: Element, selectors: string): boolean {
    if (selectors.includes(':modal')) return false;
    return originalMatches.call(this, selectors);
  };
});

afterAll(() => {
  Element.prototype.matches = originalMatches;
});

afterEach(() => {
  cleanup();
});

describe('AppSidebar', () => {
  it('links the vTPM templates page under Devices', () => {
    render(
      <AuthProvider>
        <SidebarProvider>
          <AppSidebar />
        </SidebarProvider>
      </AuthProvider>,
    );
    const link = screen.getByRole('link', { name: 'vTPM Templates' });
    expect(link.getAttribute('href')).toBe('/devices/vtpm/templates');
    const bundles = screen.getByRole('link', { name: 'vTPM Bundles' });
    expect(link.closest('ul')).toBe(bundles.closest('ul'));
  });
});
