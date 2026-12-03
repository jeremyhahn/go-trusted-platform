import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

// The write controls are capability-gated (#2054); these cases run with
// every op offered.
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: () => ({ enabled: true }),
  }),
}));

import { PolicyValidateCard } from './policy-validate-card';

// The policy detail page validates its spec through the SDK
// validatePolicy (#2054): the card reports the server's verdict and the
// rule errors it returns, or the failure of the call itself.

const spec = 'rules:\n  - effect: allow\n';

describe('PolicyValidateCard', () => {
  afterEach(() => {
    cleanup();
  });

  it('calls validate once with the spec YAML', async () => {
    const validate = vi.fn().mockResolvedValue({ valid: true });
    render(<PolicyValidateCard specYaml={spec} validate={validate} />);

    fireEvent.click(screen.getByRole('button', { name: 'Validate' }));

    await waitFor(() => expect(validate).toHaveBeenCalledTimes(1));
    expect(validate).toHaveBeenCalledWith(spec);
  });

  it('shows a valid policy', async () => {
    const validate = vi.fn().mockResolvedValue({ valid: true });
    render(<PolicyValidateCard specYaml={spec} validate={validate} />);

    fireEvent.click(screen.getByRole('button', { name: 'Validate' }));

    expect(await screen.findByText('Policy is valid')).toBeTruthy();
  });

  it('lists the errors of an invalid policy', async () => {
    const validate = vi.fn().mockResolvedValue({ valid: false, errors: ['bad rule'] });
    render(<PolicyValidateCard specYaml={spec} validate={validate} />);

    fireEvent.click(screen.getByRole('button', { name: 'Validate' }));

    const item = await screen.findByText('bad rule');
    expect(item.tagName).toBe('LI');
    expect(screen.queryByText('Policy is valid')).toBeNull();
  });

  it('shows the message of a failed call', async () => {
    const validate = vi.fn().mockRejectedValue(new Error('server unreachable'));
    render(<PolicyValidateCard specYaml={spec} validate={validate} />);

    fireEvent.click(screen.getByRole('button', { name: 'Validate' }));

    expect(await screen.findByText(/server unreachable/)).toBeTruthy();
    expect(screen.queryByText('Policy is valid')).toBeNull();
  });

  it('disables Validate when there is no spec', () => {
    render(<PolicyValidateCard specYaml="" validate={vi.fn()} />);

    expect((screen.getByRole('button', { name: 'Validate' }) as HTMLButtonElement).disabled).toBe(true);
  });

  it('says why Validate is off when the server returned no spec', () => {
    render(<PolicyValidateCard specYaml="" validate={vi.fn()} />);

    expect(screen.getByTestId('policy-validate-no-spec').textContent).toBe(
      'The server returned no policy spec; paste the YAML to validate',
    );
  });

  it('validates YAML the operator pastes when the server returned none', async () => {
    const validate = vi.fn().mockResolvedValue({ valid: true });
    render(<PolicyValidateCard specYaml="" validate={validate} />);

    fireEvent.change(screen.getByLabelText('Policy YAML to validate'), {
      target: { value: 'pasted: yaml' },
    });
    const button = screen.getByRole('button', { name: 'Validate' }) as HTMLButtonElement;
    expect(button.disabled).toBe(false);
    fireEvent.click(button);

    await waitFor(() => expect(validate).toHaveBeenCalledWith('pasted: yaml'));
  });

  it('validates the edited YAML, not the server copy', async () => {
    const validate = vi.fn().mockResolvedValue({ valid: true });
    render(<PolicyValidateCard specYaml={spec} validate={validate} />);

    fireEvent.change(screen.getByLabelText('Policy YAML to validate'), {
      target: { value: 'edited: yaml' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Validate' }));

    await waitFor(() => expect(validate).toHaveBeenCalledWith('edited: yaml'));
  });

  it('hides the verdict once the YAML is edited', async () => {
    const validate = vi.fn().mockResolvedValue({ valid: true });
    render(<PolicyValidateCard specYaml={spec} validate={validate} />);
    fireEvent.click(screen.getByRole('button', { name: 'Validate' }));
    expect(await screen.findByText('Policy is valid')).toBeTruthy();

    fireEvent.change(screen.getByLabelText('Policy YAML to validate'), {
      target: { value: 'edited: yaml' },
    });

    expect(screen.queryByText('Policy is valid')).toBeNull();
  });

  it('never shows a verdict for YAML edited while the request was pending', async () => {
    let resolve: (v: { valid: boolean }) => void = () => {};
    const validate = vi.fn(() => new Promise<{ valid: boolean }>((r) => { resolve = r; }));
    render(<PolicyValidateCard specYaml={spec} validate={validate} />);
    fireEvent.click(screen.getByRole('button', { name: 'Validate' }));
    fireEvent.change(screen.getByLabelText('Policy YAML to validate'), {
      target: { value: 'edited: yaml' },
    });

    resolve({ valid: true });
    await waitFor(() =>
      expect((screen.getByRole('button', { name: 'Validate' }) as HTMLButtonElement).disabled).toBe(false),
    );
    expect(screen.queryByText('Policy is valid')).toBeNull();
  });

  it('hides a failure once the YAML is edited', async () => {
    const validate = vi.fn().mockRejectedValue(new Error('server unreachable'));
    render(<PolicyValidateCard specYaml={spec} validate={validate} />);
    fireEvent.click(screen.getByRole('button', { name: 'Validate' }));
    expect(await screen.findByText(/server unreachable/)).toBeTruthy();

    fireEvent.change(screen.getByLabelText('Policy YAML to validate'), {
      target: { value: 'edited: yaml' },
    });

    expect(screen.queryByText(/server unreachable/)).toBeNull();
  });

  it('gives no missing-spec reason when there is a spec', () => {
    render(<PolicyValidateCard specYaml={spec} validate={vi.fn()} />);

    expect(screen.queryByTestId('policy-validate-no-spec')).toBeNull();
  });
});
