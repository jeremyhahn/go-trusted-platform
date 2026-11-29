import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import ContainerDetailPage from './container-detail-client';

// #2045: the container detail page reads GetContainer and GetContainerMetrics,
// runs a command (ExecContainer) and attests the container (AttestContainer)
// through the SDK client, each behind the server's capability gate.

vi.mock('next/navigation', () => ({
  useParams: () => ({ id: 'ct-1' }),
  usePathname: () => '/compute/containers/ct-1',
  useRouter: () => ({ push: vi.fn(), back: vi.fn() }),
}));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const GET_OP = 'GET /api/v1/compute/containers/{id}';
const METRICS_OP = 'GET /api/v1/compute/containers/{id}/metrics';
const EXEC_OP = 'POST /api/v1/compute/containers/{id}/exec';
const ATTEST_OP = 'POST /api/v1/compute/containers/{id}/attest';
const OPS = [GET_OP, METRICS_OP, EXEC_OP, ATTEST_OP];
const REASON = 'not offered: compute containers';

function caps(off: string[] = []): Answer {
  const capabilities = OPS.map((op) =>
    off.includes(op) ? { op, kind: 'route', enabled: false, reason: REASON } : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function routes(off: string[] = []): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': caps(off),
    'GET /api/v1/compute/containers/ct-1': ok({
      container: {
        id: 'ct-1',
        config: { name: 'web-frontend', image: 'nginx:1.27' },
        state: 'CONTAINER_STATE_RUNNING',
        createdAt: '2026-11-01T00:00:00Z',
      },
    }),
    'GET /api/v1/compute/containers/ct-1/metrics': ok({
      metrics: {
        cpuUsagePercent: 12.5,
        memoryUsedMb: 256,
        memoryLimitMb: 1024,
        diskReadBytes: 0,
        diskWriteBytes: 0,
        networkRxBytes: 0,
        networkTxBytes: 0,
        uptimeSeconds: 90,
      },
    }),
    'POST /api/v1/compute/containers/ct-1/exec': ok({
      status: { success: true, message: 'ok' },
      exitCode: 0,
      stdout: btoa('hello from exec'),
    }),
    'POST /api/v1/compute/containers/ct-1/attest': ok({
      status: { success: true, message: 'container attested' },
      quote: 'cXVvdGU=',
      signature: 'c2ln',
      pcrValues: [{ index: 10, bank: 'PCR_BANK_SHA256', value: 'feedbeef42' }],
    }),
  };
}

async function enabledButton(name: string): Promise<HTMLButtonElement> {
  let button: HTMLButtonElement | undefined;
  await waitFor(() => {
    button = screen.getByRole('button', { name }) as HTMLButtonElement;
    expect(button.disabled).toBe(false);
  });
  return button as HTMLButtonElement;
}

describe('ContainerDetailPage', () => {
  it('shows the container and its metrics', async () => {
    stubControlPlane(routes());
    render(withControlPlane(<ContainerDetailPage />));

    const info = await screen.findByTestId('container-info');
    await waitFor(() => {
      expect(info.textContent).toContain('nginx:1.27');
    });
    expect(screen.getByRole('heading', { name: 'web-frontend' })).toBeDefined();
    await waitFor(() => {
      expect(screen.getByTestId('container-metrics').textContent).toContain('12.5%');
    });
    expect(screen.getByTestId('container-metrics').textContent).toContain('256 / 1024 MB');
  });

  it('runs a command in the container and shows its output', async () => {
    const sent = stubControlPlane(routes());
    render(withControlPlane(<ContainerDetailPage />));

    fireEvent.change(screen.getByLabelText('Command'), { target: { value: 'echo  hello' } });
    fireEvent.change(screen.getByLabelText('Working directory'), { target: { value: '/srv' } });
    const run = await enabledButton('Run');
    await act(async () => {
      fireEvent.click(run);
    });

    const output = await screen.findByTestId('container-exec-output');
    expect(output.textContent).toContain('hello from exec');
    expect(output.textContent).toContain('Exit code 0');
    const post = sent.find((r) => r.method === 'POST' && r.path === '/api/v1/compute/containers/ct-1/exec');
    expect(post?.body).toMatchObject({ id: 'ct-1', command: ['echo', 'hello'], workingDir: '/srv' });
  });

  it('attests the container without promising a nonce-bound quote', async () => {
    const sent = stubControlPlane(routes());
    render(withControlPlane(<ContainerDetailPage />));

    const attest = await enabledButton('Attest');
    expect(
      screen.getByText(
        'Request a TPM quote of this container. The server takes it from its own evidence; it is not bound to a nonce from this page.',
      ),
    ).toBeDefined();
    await act(async () => {
      fireEvent.click(attest);
    });

    const result = await screen.findByTestId('container-attest-result');
    expect(result.textContent).toContain('container attested');
    expect(result.textContent).toContain('feedbeef42');
    const post = sent.find((r) => r.method === 'POST' && r.path === '/api/v1/compute/containers/ct-1/attest');
    expect(post).toBeDefined();
    const body = (post?.body ?? {}) as Record<string, unknown>;
    expect(body).not.toHaveProperty('nonce');
  });

  it('disables each control with the reason and reads nothing when the ops are off', async () => {
    const sent = stubControlPlane(routes(OPS));
    render(withControlPlane(<ContainerDetailPage />));

    for (const name of ['Refresh', 'Run', 'Attest']) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.disabled).toBe(true);
        expect(button.title).toBe(REASON);
      });
    }
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Run' }));
      fireEvent.click(screen.getByRole('button', { name: 'Attest' }));
    });
    expect(sent.some((r) => r.path.startsWith('/api/v1/compute/'))).toBe(false);
  });
});
