import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import IAKPage from './page';

// The IAK page drives the real SDK client (idevid.hasIAK, getIAKInfo,
// generateIAK, deleteIAK, createIAKCSR, installIAKCertificate,
// deleteIAKCertificate) through the stubbed fetch (#2055): every control is
// gated on the server's capabilities listing, the deletes run only after the
// confirm dialog, and a refusal reaches the operator as an error line.

const EXISTS_PATH = 'GET /api/v1/idevid/iak/exists';
const INFO_PATH = 'GET /api/v1/idevid/iak';
const GENERATE_PATH = 'POST /api/v1/idevid/iak/generate';
const DELETE_PATH = 'DELETE /api/v1/idevid/iak';
const CSR_PATH = 'POST /api/v1/idevid/iak/csr';
const INSTALL_PATH = 'POST /api/v1/idevid/iak/certificate';
const DELETE_CERT_PATH = 'DELETE /api/v1/idevid/iak/certificate';
const CAPS_PATH = 'GET /api/v1/capabilities';

const IAK_OPS = [EXISTS_PATH, INFO_PATH, GENERATE_PATH, DELETE_PATH, CSR_PATH, INSTALL_PATH, DELETE_CERT_PATH];

const CERT_PEM = '-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----';
// CreateIAKCSRResponse.csr_pem is protobuf bytes holding a TCG-CSR-IDEVID
// (TCG_CSR_IDEVID.Marshal()), a binary structure, so the wire carries base64.
const CSR_B64 = btoa('\x01\x00TCG-CSR-IDEVID test bytes');

// The server's capabilities listing: every IAK op enabled except those in off.
function caps(off: string[] = []): Answer {
  const capabilities = IAK_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: tpm' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const present: Record<string, Answer> = {
  [EXISTS_PATH]: ok({ exists: true }),
  [INFO_PATH]: ok({
    keyInfo: { handle: 2164326403, algorithm: 'KEY_ALGORITHM_ECDSA_P256', createdAt: '2026-11-01T00:00:00Z', hasCertificate: false },
  }),
};

// keyInfo answers GET /idevid/iak with the IAK's key info.
function keyInfo(hasCertificate: boolean): Answer {
  return ok({
    keyInfo: { handle: 2164326403, algorithm: 'KEY_ALGORITHM_ECDSA_P256', createdAt: '2026-11-01T00:00:00Z', hasCertificate },
  });
}

function renderPage() {
  render(withControlPlane(<IAKPage />));
}

async function click(name: string) {
  await act(async () => {
    fireEvent.click(screen.getByRole('button', { name }));
  });
}

// waitEnabled waits for the capabilities listing to enable the button.
async function waitEnabled(name: string) {
  await waitFor(() =>
    expect(screen.getByRole('button', { name }).getAttribute('data-capability-enabled')).toBe('true'),
  );
}

describe('IAKPage', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('shows the IAK as present and its key info from GET /idevid/iak/exists and GET /idevid/iak', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), ...present });
    renderPage();

    expect((await screen.findByTestId('iak-status')).textContent).toBe('IAK present');
    expect((await screen.findByTestId('iak-handle')).textContent).toBe('0x81010003');
    expect(screen.getByTestId('iak-algorithm').textContent).toBe('KEY_ALGORITHM_ECDSA_P256');
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/idevid/iak/exists')).toBe(true);
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/idevid/iak')).toBe(true);
  });

  it('shows the IAK as absent and reads no key info', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), [EXISTS_PATH]: ok({ exists: false }) });
    renderPage();

    expect((await screen.findByTestId('iak-status')).textContent).toBe('No IAK');
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/idevid/iak')).toBe(false);
  });

  it("shows the server's refusal as an error line, not a spinner", async () => {
    stubControlPlane({ [CAPS_PATH]: caps(), [EXISTS_PATH]: refused(403, 'tpm not available') });
    renderPage();

    expect((await screen.findByTestId('iak-error')).textContent).toBe('HasIAK failed: tpm not available');
    expect(screen.queryByTestId('iak-loading')).toBeNull();
  });

  it('generates the IAK through POST /idevid/iak/generate', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      [EXISTS_PATH]: ok({ exists: false }),
      [GENERATE_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS' }),
    });
    renderPage();

    await waitEnabled('Generate IAK');
    await click('Generate IAK');

    await waitFor(() =>
      expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/idevid/iak/generate')).toBe(true),
    );
  });

  it("a DeleteIAK refusal shows the server's reason, no success toast, and the IAK stays shown", async () => {
    // The daemon's DeleteIAK always refuses (ErrDeviceIdentityKeyNotDeletable,
    // gRPC FailedPrecondition) and changes nothing.
    const DELETE_REFUSAL =
      'idevid: the IAK key is TPM-resident and is not evicted by this service; nothing was deleted (delete its certificate with DeleteIAKCertificate)';
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [DELETE_PATH]: refused(400, DELETE_REFUSAL),
    });
    renderPage();

    await waitEnabled('Delete IAK');
    // The toast list outlives a test (an earlier test's "IAK generated" stays
    // listed), so the check is that the refused delete adds no success toast.
    const successToasts = () =>
      screen
        .queryAllByTestId('toast')
        .filter((t) => t.getAttribute('data-variant') === 'success')
        .map((t) => t.textContent);
    const before = successToasts();
    await click('Delete IAK');

    expect(confirm).toHaveBeenCalled();
    await waitFor(() =>
      expect(sent.some((r) => r.method === 'DELETE' && r.path === '/api/v1/idevid/iak')).toBe(true),
    );
    expect((await screen.findByTestId('iak-action-error')).textContent).toBe(`DeleteIAK failed: ${DELETE_REFUSAL}`);
    expect(successToasts().filter((t) => !before.includes(t))).toHaveLength(0);
    expect(screen.queryByText(/IAK deleted/)).toBeNull();
    expect(screen.getByTestId('iak-status').textContent).toBe('IAK present');
    expect(screen.getByTestId('iak-handle').textContent).toBe('0x81010003');
  });

  it('sends no delete when the confirm dialog is cancelled', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(false);
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), ...present, [DELETE_PATH]: ok({}) });
    renderPage();

    await waitEnabled('Delete IAK');
    await click('Delete IAK');

    expect(sent.some((r) => r.method === 'DELETE')).toBe(false);
  });

  it('creates the IAK CSR through POST /idevid/iak/csr and shows the TCG CSR as base64', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [CSR_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS', csrPem: CSR_B64 }),
    });
    renderPage();

    await waitEnabled('Create CSR');
    await click('Create CSR');

    expect(sent).toContainEqual({ method: 'POST', path: '/api/v1/idevid/iak/csr', body: {} });
    await waitFor(() =>
      expect((screen.getByLabelText('IAK CSR (TCG-CSR-IDEVID, base64)') as HTMLTextAreaElement).value).toBe(CSR_B64),
    );
    expect(screen.queryByLabelText('IAK CSR (PEM)')).toBeNull();
    expect(screen.queryByText(/BEGIN CERTIFICATE REQUEST/)).toBeNull();
  });

  it('downloads the decoded TCG CSR bytes', async () => {
    stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [CSR_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS', csrPem: CSR_B64 }),
    });
    const createObjectURL = vi.fn<(blob: Blob) => string>(() => 'blob:iak');
    const revokeObjectURL = vi.fn();
    const saved = { createObjectURL: URL.createObjectURL, revokeObjectURL: URL.revokeObjectURL };
    Object.assign(URL, { createObjectURL, revokeObjectURL });
    try {
      renderPage();

      await waitEnabled('Create CSR');
      await click('Create CSR');
      await waitFor(() => expect(screen.getByLabelText('IAK CSR (TCG-CSR-IDEVID, base64)')).toBeTruthy());
      await click('Download');

      expect(createObjectURL).toHaveBeenCalledTimes(1);
      const blob = createObjectURL.mock.calls[0][0];
      expect(blob).toBeInstanceOf(Blob);
      expect(blob.size).toBe(atob(CSR_B64).length);
      expect(blob.type).toBe('application/octet-stream');
      expect(revokeObjectURL).toHaveBeenCalledWith('blob:iak');
    } finally {
      Object.assign(URL, saved);
    }
  });

  it('installs the pasted certificate through POST /idevid/iak/certificate', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [INSTALL_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS' }),
    });
    renderPage();

    fireEvent.change(screen.getByLabelText('IAK certificate (PEM)'), { target: { value: CERT_PEM } });
    await waitEnabled('Install certificate');
    await click('Install certificate');

    expect(sent).toContainEqual({
      method: 'POST',
      path: '/api/v1/idevid/iak/certificate',
      body: { certificatePem: btoa(CERT_PEM) },
    });
  });

  it('deletes the IAK certificate through DELETE /idevid/iak/certificate after the confirm dialog', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [DELETE_CERT_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS' }),
    });
    renderPage();

    await waitEnabled('Delete certificate');
    await click('Delete certificate');

    expect(confirm).toHaveBeenCalled();
    await waitFor(() =>
      expect(sent.some((r) => r.method === 'DELETE' && r.path === '/api/v1/idevid/iak/certificate')).toBe(true),
    );
  });

  it('withholds the controls and reads the server does not offer', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(IAK_OPS),
      ...present,
      [GENERATE_PATH]: ok({}),
      [DELETE_PATH]: ok({}),
      [CSR_PATH]: ok({ csrPem: CSR_B64 }),
      [INSTALL_PATH]: ok({}),
      [DELETE_CERT_PATH]: ok({}),
    });
    renderPage();

    fireEvent.change(screen.getByLabelText('IAK certificate (PEM)'), { target: { value: CERT_PEM } });

    for (const name of ['Refresh', 'Generate IAK', 'Delete IAK', 'Create CSR', 'Install certificate', 'Delete certificate']) {
      await waitFor(() => {
        const button = screen.getByRole('button', { name }) as HTMLButtonElement;
        expect(button.getAttribute('data-capability-enabled')).toBe('false');
        expect(button.getAttribute('title')).toBe('not-configured: tpm');
        expect(button.disabled).toBe(true);
      });
      await click(name);
    }

    expect(sent.some((r) => r.path.startsWith('/api/v1/idevid/'))).toBe(false);
    expect(confirm).not.toHaveBeenCalled();
  });

  // The stub reads routes[...] at request time, so reassigning an entry
  // changes what the next read answers.
  it('hides the key info when a Refresh finds the IAK gone', async () => {
    const routes: Record<string, Answer> = { [CAPS_PATH]: caps(), ...present };
    stubControlPlane(routes);
    renderPage();

    expect((await screen.findByTestId('iak-handle')).textContent).toBe('0x81010003');
    routes[EXISTS_PATH] = ok({ exists: false });
    await waitEnabled('Refresh');
    await click('Refresh');

    await waitFor(() => expect(screen.getByTestId('iak-status').textContent).toBe('No IAK'));
    expect(screen.queryByTestId('iak-handle')).toBeNull();
  });

  it('shows the IAK and its key info after GenerateIAK', async () => {
    const routes: Record<string, Answer> = {
      [CAPS_PATH]: caps(),
      [EXISTS_PATH]: ok({ exists: false }),
      [GENERATE_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS' }),
    };
    const sent = stubControlPlane(routes);
    renderPage();

    await waitFor(() => expect(screen.getByTestId('iak-status').textContent).toBe('No IAK'));
    routes[EXISTS_PATH] = ok({ exists: true });
    routes[INFO_PATH] = keyInfo(false);
    await waitEnabled('Generate IAK');
    await click('Generate IAK');

    await waitFor(() => expect(screen.getByTestId('iak-status').textContent).toBe('IAK present'));
    expect((await screen.findByTestId('iak-handle')).textContent).toBe('0x81010003');
    const generated = sent.findIndex((r) => r.method === 'POST' && r.path === '/api/v1/idevid/iak/generate');
    expect(generated).toBeGreaterThanOrEqual(0);
    expect(sent.slice(generated + 1).some((r) => r.method === 'GET' && r.path === '/api/v1/idevid/iak')).toBe(true);
  });

  it('shows the certificate as installed after InstallIAKCertificate', async () => {
    const routes: Record<string, Answer> = {
      [CAPS_PATH]: caps(),
      [EXISTS_PATH]: ok({ exists: true }),
      [INFO_PATH]: keyInfo(false),
      [INSTALL_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS' }),
    };
    stubControlPlane(routes);
    renderPage();

    await screen.findByText('none');
    routes[INFO_PATH] = keyInfo(true);
    fireEvent.change(screen.getByLabelText('IAK certificate (PEM)'), { target: { value: CERT_PEM } });
    await waitEnabled('Install certificate');
    await click('Install certificate');

    await screen.findByText('installed');
  });

  it('shows the certificate as none after DeleteIAKCertificate', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const routes: Record<string, Answer> = {
      [CAPS_PATH]: caps(),
      [EXISTS_PATH]: ok({ exists: true }),
      [INFO_PATH]: keyInfo(true),
      [DELETE_CERT_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS' }),
    };
    stubControlPlane(routes);
    renderPage();

    await screen.findByText('installed');
    routes[INFO_PATH] = keyInfo(false);
    await waitEnabled('Delete certificate');
    await click('Delete certificate');

    await screen.findByText('none');
    expect(screen.queryByText('installed')).toBeNull();
  });

  it('hides the stale key info when the refresh after DeleteIAKCertificate fails', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const routes: Record<string, Answer> = {
      [CAPS_PATH]: caps(),
      [EXISTS_PATH]: ok({ exists: true }),
      [INFO_PATH]: keyInfo(true),
      [DELETE_CERT_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS' }),
    };
    stubControlPlane(routes);
    renderPage();

    await screen.findByText('installed');
    routes[INFO_PATH] = refused(400, 'tpm busy');
    await waitEnabled('Delete certificate');
    await click('Delete certificate');

    expect((await screen.findByTestId('iak-error')).textContent).toBe('GetIAKInfo failed: tpm busy');
    expect(screen.queryByText('installed')).toBeNull();
  });

  it('hides the stale key info when the refresh after InstallIAKCertificate fails', async () => {
    const routes: Record<string, Answer> = {
      [CAPS_PATH]: caps(),
      [EXISTS_PATH]: ok({ exists: true }),
      [INFO_PATH]: keyInfo(false),
      [INSTALL_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS' }),
    };
    stubControlPlane(routes);
    renderPage();

    await screen.findByText('none');
    routes[INFO_PATH] = refused(400, 'tpm busy');
    fireEvent.change(screen.getByLabelText('IAK certificate (PEM)'), { target: { value: CERT_PEM } });
    await waitEnabled('Install certificate');
    await click('Install certificate');

    expect((await screen.findByTestId('iak-error')).textContent).toBe('GetIAKInfo failed: tpm busy');
    expect(screen.queryByTestId('iak-handle')).toBeNull();
    expect(screen.queryByText('none')).toBeNull();
  });
});
