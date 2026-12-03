import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

// The Run test button is capability-gated (#2054); `enabled` drives the gate.
const caps = { enabled: true, reason: 'policy test is not offered' };
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: () => ({ enabled: caps.enabled, reason: caps.reason }),
  }),
}));

import { PolicyTestCard } from './policy-test-card';

function fill() {
  fireEvent.change(screen.getByLabelText('Subject'), { target: { value: 'alice' } });
  fireEvent.change(screen.getByLabelText('Roles (comma separated)'), {
    target: { value: 'reader, auditor' },
  });
  fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'read' } });
  fireEvent.change(screen.getByLabelText('Resource'), { target: { value: 'doc/1' } });
}

describe('PolicyTestCard', () => {
  afterEach(() => {
    cleanup();
    caps.enabled = true;
  });

  it('sends the case and shows an allow decision with the matched rule', async () => {
    const test = vi.fn().mockResolvedValue({ allowed: true, matchedRule: 'r1' });
    render(<PolicyTestCard policyName="p1" test={test} />);
    fill();
    fireEvent.click(screen.getByRole('button', { name: 'Run test' }));

    await waitFor(() =>
      expect(test).toHaveBeenCalledWith({
        subjectId: 'alice',
        action: 'read',
        resource: 'doc/1',
        roles: ['reader', 'auditor'],
      }),
    );
    expect((await screen.findByRole('status')).textContent).toBe('Allowed');
    expect(screen.getByText('Matched rule: r1')).toBeTruthy();
  });

  it('shows a deny decision', async () => {
    const test = vi.fn().mockResolvedValue({ allowed: false });
    render(<PolicyTestCard policyName="p1" test={test} />);
    fill();
    fireEvent.click(screen.getByRole('button', { name: 'Run test' }));

    expect((await screen.findByRole('status')).textContent).toBe('Denied');
  });

  it('shows the message of a failed call', async () => {
    const test = vi.fn().mockRejectedValue(new Error('server unreachable'));
    render(<PolicyTestCard policyName="p1" test={test} />);
    fill();
    fireEvent.click(screen.getByRole('button', { name: 'Run test' }));

    expect((await screen.findByRole('status')).textContent).toBe('Test failed: server unreachable');
  });

  it('hides the decision once an input changes', async () => {
    const test = vi.fn().mockResolvedValue({ allowed: true, matchedRule: 'r1' });
    render(<PolicyTestCard policyName="p1" test={test} />);
    fill();
    fireEvent.click(screen.getByRole('button', { name: 'Run test' }));
    expect((await screen.findByRole('status')).textContent).toBe('Allowed');

    fireEvent.change(screen.getByLabelText('Action'), { target: { value: 'write' } });

    expect(screen.queryByRole('status')).toBeNull();
    expect(screen.queryByText('Matched rule: r1')).toBeNull();
  });

  it('hides the decision when the policy changes', async () => {
    const test = vi.fn().mockResolvedValue({ allowed: true });
    const { rerender } = render(<PolicyTestCard policyName="p1" test={test} />);
    fill();
    fireEvent.click(screen.getByRole('button', { name: 'Run test' }));
    expect((await screen.findByRole('status')).textContent).toBe('Allowed');

    rerender(<PolicyTestCard policyName="p2" test={test} />);

    expect(screen.queryByRole('status')).toBeNull();
  });

  it('never shows a decision for inputs changed while the request was pending', async () => {
    let resolve: (v: { allowed: boolean }) => void = () => {};
    const test = vi.fn(() => new Promise<{ allowed: boolean }>((r) => { resolve = r; }));
    render(<PolicyTestCard policyName="p1" test={test} />);
    fill();
    fireEvent.click(screen.getByRole('button', { name: 'Run test' }));
    fireEvent.change(screen.getByLabelText('Resource'), { target: { value: 'doc/2' } });

    resolve({ allowed: true });
    await waitFor(() =>
      expect((screen.getByRole('button', { name: 'Run test' }) as HTMLButtonElement).disabled).toBe(false),
    );
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('keeps Run test off until subject, action and resource are filled', () => {
    render(<PolicyTestCard policyName="p1" test={vi.fn()} />);

    expect((screen.getByRole('button', { name: 'Run test' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('never runs the test when the server does not offer it', async () => {
    caps.enabled = false;
    const test = vi.fn();
    render(<PolicyTestCard policyName="p1" test={test} />);
    fill();
    const button = screen.queryByRole('button', { name: 'Run test' }) as HTMLButtonElement | null;
    if (button) {
      expect(button.disabled).toBe(true);
      fireEvent.click(button);
    }
    await Promise.resolve();
    expect(test).not.toHaveBeenCalled();
  });
});
