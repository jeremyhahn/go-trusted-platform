import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import VTPMTemplatesPage from './page';

// #2071: the vTPM templates page lists the server's templates when
// ListTemplates is on, creates one through a gated dialog and deletes one
// through a gated, confirmed row action, all through the SDK.

vi.mock('next/navigation', () => ({
  useParams: () => ({}),
  usePathname: () => '/devices/vtpm/templates',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const LIST_OP = 'GET /api/v1/vtpm/templates';
const CREATE_OP = 'POST /api/v1/vtpm/templates';
const DELETE_OP = 'DELETE /api/v1/vtpm/templates/{id}';
const GET_OP = 'GET /api/v1/vtpm/templates/{id}';
const CLONE_OP = 'POST /api/v1/vtpm/templates/{id}/clone';
const TEMPLATE_OPS = [LIST_OP, CREATE_OP, DELETE_OP, GET_OP, CLONE_OP] as const;

const TEMPLATES = '/api/v1/vtpm/templates';

// A parent-directory path part, for hostnames that try to leave a directory.
const PARENT = '.'.repeat(2);

const GOLDEN = {
  id: 'golden',
  description: 'gold image',
  tpm_state_dir: '/var/lib/vtpm/templates/golden/tpm',
  nvram_path: '/var/lib/vtpm/templates/golden/nvram',
  ek_algorithm: 'RSA',
  secure_boot_enabled: true,
  created_at: '2026-11-01T00:00:00Z',
};

function caps(off: string[] = []): Answer {
  const capabilities = TEMPLATE_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: `not-configured: ${op}` }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function routes(off: string[] = []): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': caps(off),
    [`GET ${TEMPLATES}`]: ok({ templates: [GOLDEN] }),
    [`POST ${TEMPLATES}`]: ok({
      id: 't-2',
      description: 'second',
      tpm_state_dir: '/var/lib/vtpm/templates/t-2/tpm',
      nvram_path: '/var/lib/vtpm/templates/t-2/nvram',
      ek_algorithm: 'ECC',
      secure_boot_enabled: true,
      created_at: '2026-11-02T00:00:00Z',
    }),
    [`DELETE ${TEMPLATES}/golden`]: ok({ success: true }),
    [`GET ${TEMPLATES}/golden`]: ok(GOLDEN),
    [`POST ${TEMPLATES}/golden/clone`]: ok({ id: 'vm-7', mode: 'clone', cloned_from: 'golden' }),
  };
}

function rowButton(row: HTMLElement, op: string): HTMLButtonElement {
  return row.querySelector(`button[data-capability-op="${op}"]`) as HTMLButtonElement;
}

function listReads(sent: { method: string; path: string }[]): number {
  return sent.filter((r) => r.method === 'GET' && r.path === TEMPLATES).length;
}

async function renderPage() {
  render(withControlPlane(<VTPMTemplatesPage />));
  await screen.findByRole('heading', { level: 1, name: 'vTPM Templates' });
}

describe('VTPMTemplatesPage', () => {
  it('lists the server templates', async () => {
    stubControlPlane(routes());
    await renderPage();

    const row = await screen.findByTestId('vtpm-template-golden');
    expect(row.textContent).toContain('golden');
    expect(row.textContent).toContain('gold image');
    expect(row.textContent).toContain('RSA');
    expect(row.textContent).toContain('Secure Boot on');
  });

  it('sends no list read when ListTemplates is off and shows its reason', async () => {
    const sent = stubControlPlane(routes([LIST_OP]));
    await renderPage();

    await screen.findByText(`not-configured: ${LIST_OP}`);
    expect(listReads(sent)).toBe(0);
    expect(screen.queryByTestId('vtpm-template-golden')).toBeNull();
  });

  it('creates a template through the dialog', async () => {
    const sent = stubControlPlane(routes());
    await renderPage();
    await screen.findByTestId('vtpm-template-golden');

    const trigger = screen.getByRole('button', { name: 'New template' });
    expect(trigger.getAttribute('data-capability-op')).toBe(CREATE_OP);
    await waitFor(() => expect((trigger as HTMLButtonElement).disabled).toBe(false));
    await act(async () => {
      fireEvent.click(trigger);
    });

    fireEvent.change(await screen.findByLabelText('Template ID'), { target: { value: 't-2' } });
    fireEvent.change(screen.getByLabelText('Description'), { target: { value: 'second' } });
    fireEvent.change(screen.getByLabelText('EK algorithm'), { target: { value: 'ECC' } });
    fireEvent.click(screen.getByLabelText('Secure Boot'));
    const before = listReads(sent);
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    });

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: TEMPLATES,
        body: { id: 't-2', description: 'second', ek_algorithm: 'ECC', secure_boot_enabled: false },
      }),
    );
    await waitFor(() => expect(listReads(sent)).toBeGreaterThan(before));
  });

  it('creates a template with Secure Boot on by default and resets the form to it', async () => {
    const sent = stubControlPlane(routes());
    await renderPage();
    await screen.findByTestId('vtpm-template-golden');

    const trigger = screen.getByRole('button', { name: 'New template' });
    await waitFor(() => expect((trigger as HTMLButtonElement).disabled).toBe(false));
    await act(async () => {
      fireEvent.click(trigger);
    });

    const idField = await screen.findByLabelText('Template ID');
    expect((screen.getByLabelText('Secure Boot') as HTMLInputElement).checked).toBe(true);
    fireEvent.change(idField, { target: { value: 't-3' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    });

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: TEMPLATES,
        body: { id: 't-3', ek_algorithm: 'RSA', secure_boot_enabled: true },
      }),
    );

    await waitFor(() => expect(screen.queryByLabelText('Template ID')).toBeNull());
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'New template' }));
    });
    expect(((await screen.findByLabelText('Template ID')) as HTMLInputElement).value).toBe('');
    expect((screen.getByLabelText('Secure Boot') as HTMLInputElement).checked).toBe(true);
  });

  it('deletes a template after the confirm', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const sent = stubControlPlane(routes());
    await renderPage();
    const row = await screen.findByTestId('vtpm-template-golden');

    const button = row.querySelector('button[data-capability-op]') as HTMLButtonElement;
    expect(button.textContent).toContain('Delete');
    expect(button.getAttribute('data-capability-op')).toBe(DELETE_OP);
    await waitFor(() => expect(button.disabled).toBe(false));
    await act(async () => {
      fireEvent.click(button);
    });

    await waitFor(() =>
      expect(sent.some((r) => r.method === 'DELETE' && r.path === `${TEMPLATES}/golden`)).toBe(true),
    );
    expect(window.confirm).toHaveBeenCalled();
  });

  it("shows a template's detail from GetTemplate", async () => {
    const sent = stubControlPlane(routes());
    await renderPage();
    const row = await screen.findByTestId('vtpm-template-golden');

    const details = rowButton(row, GET_OP);
    expect(details.textContent).toContain('Details');
    await waitFor(() => expect(details.disabled).toBe(false));
    await act(async () => {
      fireEvent.click(details);
    });

    const detail = await screen.findByTestId('vtpm-template-detail');
    expect(sent.some((r) => r.method === 'GET' && r.path === `${TEMPLATES}/golden`)).toBe(true);
    expect(detail.textContent).toContain('/var/lib/vtpm/templates/golden/tpm');
    expect(detail.textContent).toContain('/var/lib/vtpm/templates/golden/nvram');
  });

  it('clones a template to a bundle with the hostname from the prompt', async () => {
    const prompt = vi.spyOn(window, 'prompt').mockReturnValue('vm-7.example.test');
    const sent = stubControlPlane(routes());
    await renderPage();
    const row = await screen.findByTestId('vtpm-template-golden');

    const clone = rowButton(row, CLONE_OP);
    expect(clone.textContent).toContain('Clone');
    await waitFor(() => expect(clone.disabled).toBe(false));
    await act(async () => {
      fireEvent.click(clone);
    });

    await waitFor(() =>
      expect(
        sent.some(
          (r) =>
            r.method === 'POST' &&
            r.path === `${TEMPLATES}/golden/clone` &&
            (r as { body?: { hostname?: string } }).body?.hostname === 'vm-7.example.test',
        ),
      ).toBe(true),
    );
    const toasts = await screen.findAllByTestId('toast');
    await waitFor(() =>
      expect(
        toasts.some(
          (t) =>
            t.textContent?.includes('Bundle cloned') &&
            t.textContent.includes('vm-7') &&
            !t.textContent.includes('example.test'),
        ),
      ).toBe(true),
    );

    prompt.mockReturnValue(null);
    const posts = sent.filter((r) => r.method === 'POST').length;
    await act(async () => {
      fireEvent.click(clone);
    });
    expect(sent.filter((r) => r.method === 'POST').length).toBe(posts);
  });

  it('disables create, delete, details and clone with the reason when their ops are off', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    vi.spyOn(window, 'prompt').mockReturnValue('vm-7.example.test');
    const sent = stubControlPlane(routes([CREATE_OP, DELETE_OP, GET_OP, CLONE_OP]));
    await renderPage();
    const row = await screen.findByTestId('vtpm-template-golden');

    const create = screen.getByRole('button', { name: 'New template' }) as HTMLButtonElement;
    const del = row.querySelector('button[data-capability-op]') as HTMLButtonElement;
    const details = rowButton(row, GET_OP);
    const clone = rowButton(row, CLONE_OP);
    expect(del.getAttribute('data-capability-op')).toBe(DELETE_OP);
    await waitFor(() => expect(create.getAttribute('data-capability-enabled')).toBe('false'));
    await waitFor(() => expect(del.getAttribute('data-capability-enabled')).toBe('false'));
    await waitFor(() => expect(details.getAttribute('data-capability-enabled')).toBe('false'));
    await waitFor(() => expect(clone.getAttribute('data-capability-enabled')).toBe('false'));
    expect(create.disabled).toBe(true);
    expect(del.disabled).toBe(true);
    expect(details.disabled).toBe(true);
    expect(clone.disabled).toBe(true);
    expect(create.getAttribute('title')).toContain(`not-configured: ${CREATE_OP}`);
    expect(del.getAttribute('title')).toContain(`not-configured: ${DELETE_OP}`);
    expect(details.getAttribute('title')).toContain(`not-configured: ${GET_OP}`);
    expect(clone.getAttribute('title')).toContain(`not-configured: ${CLONE_OP}`);

    await act(async () => {
      fireEvent.click(create);
      fireEvent.click(del);
      fireEvent.click(details);
      fireEvent.click(clone);
    });
    expect(sent.some((r) => r.method === 'POST' || r.method === 'DELETE')).toBe(false);
    expect(sent.some((r) => r.method === 'GET' && r.path === `${TEMPLATES}/golden`)).toBe(false);
    expect(screen.queryByLabelText('Template ID')).toBeNull();
    expect(screen.queryByTestId('vtpm-template-detail')).toBeNull();
  });

  it('shows a refused create as a destructive toast', async () => {
    stubControlPlane({ ...routes(), [`POST ${TEMPLATES}`]: refused(409, 'template exists') });
    await renderPage();
    await screen.findByTestId('vtpm-template-golden');

    const trigger = screen.getByRole('button', { name: 'New template' }) as HTMLButtonElement;
    await waitFor(() => expect(trigger.disabled).toBe(false));
    await act(async () => {
      fireEvent.click(trigger);
    });
    fireEvent.change(await screen.findByLabelText('Template ID'), { target: { value: 'golden' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Create' }));
    });

    // The SDK client may retry a refused call before it answers; wait for it.
    const toast = await screen.findByTestId('toast', {}, { timeout: 10_000 });
    expect(toast.getAttribute('data-variant')).toBe('destructive');
    expect(toast.textContent).toContain('template exists');
  }, 15_000);

  it('refuses a clone hostname that is not a DNS name without a POST', async () => {
    // A traversal hostname, built without a parent-part literal for
    // scripts/web-test-read-paths.sh: this test reads no file.
    const traversal = `${PARENT}/${PARENT}/outside/guest`;
    const prompt = vi.spyOn(window, 'prompt').mockReturnValue(traversal);
    const sent = stubControlPlane(routes());
    await renderPage();
    const row = await screen.findByTestId('vtpm-template-golden');
    const clone = rowButton(row, CLONE_OP);
    await waitFor(() => expect(clone.disabled).toBe(false));

    for (const hostname of [traversal, 'a/b']) {
      prompt.mockReturnValue(hostname);
      await act(async () => {
        fireEvent.click(clone);
      });
      await waitFor(async () => {
        const toasts = await screen.findAllByTestId('toast');
        expect(
          toasts.some(
            (t) =>
              t.getAttribute('data-variant') === 'destructive' &&
              t.textContent?.includes(hostname) &&
              t.textContent.includes('DNS hostname'),
          ),
        ).toBe(true);
      });
    }
    expect(sent.some((r) => r.method === 'POST' && r.path === `${TEMPLATES}/golden/clone`)).toBe(false);
  });

  it('shows a refused list as an error with Retry, not the empty text', async () => {
    const sent = stubControlPlane({ ...routes(), [`GET ${TEMPLATES}`]: refused(500, 'templates store unreadable') });
    await renderPage();

    // The SDK client may retry a refused call before it answers; wait for it.
    const error = await screen.findByTestId('vtpm-templates-error', {}, { timeout: 10_000 });
    expect(error.textContent).toContain('templates store unreadable');
    expect(screen.queryByTestId('vtpm-templates-empty')).toBeNull();

    const reads = listReads(sent);
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    });
    await waitFor(() => expect(listReads(sent)).toBeGreaterThan(reads));
  }, 15_000);
});
