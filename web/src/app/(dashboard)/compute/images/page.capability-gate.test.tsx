// #2033: the Compute Images page reads the capability gate. The list is not
// fetched when its GET op is off (Refresh follows it too), and each row's
// Delete follows the DELETE op.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ImagesPage from './page';

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: caps.capability,
  }),
}));

const h = vi.hoisted(() => ({ toast: vi.fn() }));
vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: h.toast }),
}));

const listOp = 'GET /api/v1/compute/images';
const deleteOp = 'DELETE /api/v1/compute/images/{repository:.+}';
const reason = 'not-configured: registry';

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function jsonResponse(body: unknown) {
  return {
    ok: true,
    status: 200,
    json: async () => body,
    text: async () => JSON.stringify(body),
  } as unknown as Response;
}

const fetchMock = vi.fn();

function deleteCalls() {
  return fetchMock.mock.calls.filter(
    ([, init]) => (init as RequestInit | undefined)?.method === 'DELETE',
  );
}

describe('ImagesPage capability gate', () => {
  beforeEach(() => {
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    h.toast.mockReset();
    fetchMock.mockReset();
    fetchMock.mockImplementation(async () =>
      jsonResponse({
        images: [{ repository: 'repo', tag: 'v1', size: 1, layers: 1 }],
        total: 1,
      }),
    );
    vi.stubGlobal('fetch', fetchMock);
    vi.spyOn(window, 'confirm').mockReturnValue(true);
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('does not fetch images and shows the reason when the list op is off', async () => {
    offOnly(listOp);
    render(<ImagesPage />);

    const card = await screen.findByTestId('images-not-enabled');
    expect(card.textContent).toContain(reason);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.queryByText('repo')).toBeNull();

    const refresh = screen.getByRole('button', { name: 'Refresh' }) as HTMLButtonElement;
    expect(refresh.disabled).toBe(true);
    expect(refresh.getAttribute('title')).toBe(reason);
    expect(refresh.getAttribute('data-capability-op')).toBe(listOp);
  });

  it('withholds each row Delete with the server reason while the delete op is off', async () => {
    offOnly(deleteOp);
    render(<ImagesPage />);

    await screen.findByText('repo');
    const del = screen.getByRole('button', { name: 'Delete image' }) as HTMLButtonElement;
    expect(del.disabled).toBe(true);
    expect(del.getAttribute('title')).toBe(reason);

    fireEvent.click(del);
    expect(window.confirm).not.toHaveBeenCalled();
    expect(deleteCalls()).toHaveLength(0);
  });

  it('offers the list, Refresh and Delete when the server does', async () => {
    render(<ImagesPage />);

    await screen.findByText('repo');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(screen.queryByTestId('images-not-enabled')).toBeNull();

    const refresh = screen.getByRole('button', { name: 'Refresh' }) as HTMLButtonElement;
    expect(refresh.disabled).toBe(false);
    expect(refresh.hasAttribute('title')).toBe(false);

    const del = screen.getByRole('button', { name: 'Delete image' }) as HTMLButtonElement;
    expect(del.disabled).toBe(false);
  });
});
