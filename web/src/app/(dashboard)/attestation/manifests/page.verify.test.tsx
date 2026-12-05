import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import type { HostManifest } from 'trusted-platform-sdk';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import ManifestsPage from './page';

// #2038: the manifests page verifies a manifest (VerifyManifest) through
// useAttestationVerify and deletes one (DeleteManifest) after a confirm,
// through the SDK client.

const MANIFESTS = 'GET /api/v1/attestation/manifests';
const MANIFEST_VERIFY = 'POST /api/v1/attestation/manifests/verify';
const DELETE_M1 = 'DELETE /api/v1/attestation/manifests/m1';

const STATUS = { success: true, message: '' };

const M1: HostManifest = {
  id: 'm1',
  hostId: 'host-a',
  timestamp: '2026-11-20T10:00:00Z',
  nonce: 'bg==',
  vms: [],
  containers: [],
  merkleRoot: 'cm9vdA==',
  signature: 'c2ln',
  signatureAlgorithm: 'ECDSA-SHA256',
  version: '1',
} as HostManifest;
const M2: HostManifest = { ...M1, id: 'm2', hostId: 'host-b' } as HostManifest;

const VERIFIED = {
  status: 'VERIFIED',
  signatureValid: true,
  merkleRootValid: true,
  nonceValid: true,
  timestampValid: true,
  hostAttestationValid: true,
  vmAttestationsValid: true,
  containerAttestationsValid: true,
  verifiedAt: '2026-11-20T10:05:00Z',
  errors: [] as string[],
};

const VERIFY_OP = 'POST /api/v1/attestation/manifests/verify';
const DELETE_OP = 'DELETE /api/v1/attestation/manifests/{id}';
const ATTESTATION_OPS = ['GET /api/v1/attestation/manifests', VERIFY_OP, DELETE_OP];

// The server's capabilities listing: every attestation op enabled except those in off.
function caps(off: string[] = []): Answer {
  const capabilities = ATTESTATION_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: attestation' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

function routes(extra: Record<string, Answer>): Record<string, Answer> {
  return {
    'GET /api/v1/capabilities': caps(),
    [MANIFESTS]: ok({ manifests: [M1, M2], total: 2 }),
    ...extra,
  };
}

function hasToast(text: string, variant?: string): boolean {
  return screen
    .queryAllByTestId('toast')
    .some((t) => (variant ? t.dataset.variant === variant : true) && (t.textContent ?? '').includes(text));
}

describe('ManifestsPage verify and delete', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('verifies the selected manifest', async () => {
    const sent = stubControlPlane(routes({ [MANIFEST_VERIFY]: ok({ status: STATUS, result: VERIFIED }) }));
    render(withControlPlane(<ManifestsPage />));
    const card = await screen.findByTestId('manifest-actions');

    fireEvent.change(within(card).getByLabelText('Manifest'), { target: { value: 'm2' } });
    fireEvent.change(within(card).getByLabelText('Expected nonce'), { target: { value: 'bg==' } });
    fireEvent.click(await within(card).findByRole('button', { name: 'Verify manifest' }));

    const verdict = await screen.findByTestId('manifest-verdict');
    expect(verdict.textContent).toContain('VERIFIED');
    expect(verdict.textContent).toContain('No errors');
    // A sent nonce is checked, so its verdict is shown.
    expect(verdict.textContent).toContain('Nonce valid: Yes');
    const verifies = sent.filter((r) => r.path === '/api/v1/attestation/manifests/verify');
    expect(verifies).toHaveLength(1);
    expect(verifies[0].body).toEqual({ manifest: M2, expectedNonce: 'bg==' });
  });

  it('shows the signature and host attestation as not checked and offers no public key', async () => {
    // #2180 round 9: the control plane sets signatureValid without verifying a
    // signature, refuses a public key, and accepts the host with no expected
    // PCRs, so the card must not show those placeholders as "Yes".
    const sent = stubControlPlane(routes({ [MANIFEST_VERIFY]: ok({ status: STATUS, result: VERIFIED }) }));
    render(withControlPlane(<ManifestsPage />));
    const card = await screen.findByTestId('manifest-actions');

    expect(within(card).queryByLabelText(/public key/i)).toBeNull();
    fireEvent.click(await within(card).findByRole('button', { name: 'Verify manifest' }));

    const verdict = await screen.findByTestId('manifest-verdict');
    expect(verdict.textContent).toContain('Signature valid: not checked');
    expect(verdict.textContent).toContain('Host attestation valid: not checked');
    expect(verdict.textContent).not.toContain('Signature valid: Yes');
    expect(verdict.textContent).not.toContain('Host attestation valid: Yes');
    // Round 20 F5: the control plane only checks a Merkle root is present,
    // and reports nonceValid true when no nonce was expected.
    expect(verdict.textContent).toContain('Merkle root valid: not checked');
    expect(verdict.textContent).toContain('Nonce valid: not checked');
    expect(verdict.textContent).not.toContain('Merkle root valid: Yes');
    expect(verdict.textContent).not.toContain('Nonce valid: Yes');
    const verifies = sent.filter((r) => r.path === '/api/v1/attestation/manifests/verify');
    expect(verifies).toHaveLength(1);
    expect(verifies[0].body).not.toHaveProperty('publicKeyPem');
  });

  it('shows the verification errors and a refused verify', async () => {
    const r = routes({
      [MANIFEST_VERIFY]: ok({
        status: STATUS,
        result: { ...VERIFIED, status: 'FAILED', signatureValid: false, errors: ['signature does not match'] },
      }),
    });
    stubControlPlane(r);
    render(withControlPlane(<ManifestsPage />));
    const card = await screen.findByTestId('manifest-actions');

    fireEvent.click(await within(card).findByRole('button', { name: 'Verify manifest' }));
    const verdict = await screen.findByTestId('manifest-verdict');
    expect(verdict.textContent).toContain('FAILED');
    expect(verdict.textContent).toContain('signature does not match');

    r[MANIFEST_VERIFY] = refused(400, 'manifest is required');
    fireEvent.click(within(card).getByRole('button', { name: 'Verify manifest' }));
    await waitFor(() => expect(hasToast('manifest is required', 'destructive')).toBe(true));
  });

  it('shows no verdict after a success then a refusal (#2180 round 25)', async () => {
    const r = routes({ [MANIFEST_VERIFY]: ok({ status: STATUS, result: VERIFIED }) });
    stubControlPlane(r);
    render(withControlPlane(<ManifestsPage />));
    const card = await screen.findByTestId('manifest-actions');

    fireEvent.click(await within(card).findByRole('button', { name: 'Verify manifest' }));
    expect((await screen.findByTestId('manifest-verdict')).textContent).toContain('Status: ');

    r[MANIFEST_VERIFY] = refused(400, 'nonce mismatch');
    fireEvent.click(within(card).getByRole('button', { name: 'Verify manifest' }));
    await waitFor(() => expect(hasToast('nonce mismatch', 'destructive')).toBe(true));
    expect(screen.queryByTestId('manifest-verdict')).toBeNull();
  });

  it('clears the verdict when the expected nonce changes', async () => {
    stubControlPlane(routes({ [MANIFEST_VERIFY]: ok({ status: STATUS, result: VERIFIED }) }));
    render(withControlPlane(<ManifestsPage />));
    const card = await screen.findByTestId('manifest-actions');

    fireEvent.click(await within(card).findByRole('button', { name: 'Verify manifest' }));
    await screen.findByTestId('manifest-verdict');

    fireEvent.change(within(card).getByLabelText('Expected nonce'), { target: { value: 'b3RoZXI=' } });
    expect(screen.queryByTestId('manifest-verdict')).toBeNull();
  });

  it('deletes a manifest only after the confirm', async () => {
    const sent = stubControlPlane(routes({ [DELETE_M1]: ok({ status: STATUS }) }));
    render(withControlPlane(<ManifestsPage />));
    const card = await screen.findByTestId('manifest-actions');

    fireEvent.click(await within(card).findByRole('button', { name: 'Delete manifest' }));
    let dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(sent.filter((r) => r.method === 'DELETE')).toHaveLength(0);

    // The table rows carry main's own per-row Delete manifest; use the card's.
    fireEvent.click(await within(card).findByRole('button', { name: 'Delete manifest' }));
    dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));

    await waitFor(() => expect(hasToast('Manifest deleted: m1')).toBe(true));
    const deletes = sent.filter((r) => r.method === 'DELETE');
    expect(deletes).toHaveLength(1);
    expect(deletes[0].path).toBe('/api/v1/attestation/manifests/m1');
    await waitFor(() =>
      expect(sent.filter((r) => r.method === 'GET' && r.path === '/api/v1/attestation/manifests')).toHaveLength(2)
    );
  });

  it('keeps the dialog open on a refused delete', async () => {
    stubControlPlane(routes({ [DELETE_M1]: refused(404, 'manifest m1 not found') }));
    render(withControlPlane(<ManifestsPage />));
    const card = await screen.findByTestId('manifest-actions');

    fireEvent.click(await within(card).findByRole('button', { name: 'Delete manifest' }));
    const dialog = await screen.findByRole('dialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));

    await waitFor(() => expect(hasToast('manifest m1 not found', 'destructive')).toBe(true));
    expect(within(screen.getByRole('dialog')).getByText('Delete manifest')).toBeTruthy();
  });

  it('withholds verify and delete the server does not offer', async () => {
    stubControlPlane(routes({ 'GET /api/v1/capabilities': caps([VERIFY_OP, DELETE_OP]) }));
    render(withControlPlane(<ManifestsPage />));
    const card = await screen.findByTestId('manifest-actions');

    for (const [name, op] of [
      ['Verify manifest', VERIFY_OP],
      ['Delete manifest', DELETE_OP],
    ]) {
      const button = (await within(card).findByRole('button', { name })) as HTMLButtonElement;
      expect(button.getAttribute('data-capability-op')).toBe(op);
      await waitFor(() => expect(button.getAttribute('data-capability-enabled')).toBe('false'));
      expect(button.disabled).toBe(true);
      expect(button.getAttribute('title')).toBe('not-configured: attestation');
    }
  });
});
