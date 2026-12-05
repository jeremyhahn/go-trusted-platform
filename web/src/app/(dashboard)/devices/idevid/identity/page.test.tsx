import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, refused, stubControlPlane, withControlPlane, type Answer } from '@/test/control-plane-fetch';
import IDevIDIdentityPage from './page';

// The IDevID identity page drives the real SDK client (idevid.hasIDevID,
// getDeviceAttributes, installIDevIDCertificate, flushTransientContexts)
// through the stubbed fetch (#2055): every control is gated on the server's
// capabilities listing, the flush runs only after the confirm dialog, and a
// refusal reaches the operator as an error line.

const EXISTS_PATH = 'GET /api/v1/idevid/exists';
const ATTRIBUTES_PATH = 'GET /api/v1/idevid/attributes';
const INSTALL_PATH = 'POST /api/v1/idevid/certificate';
const FLUSH_PATH = 'POST /api/v1/idevid/flush';
const ACTIVATE_PATH = 'POST /api/v1/idevid/activate-credential';
const LDEVID_PATH = 'POST /api/v1/idevid/ldevid';
const CAPS_PATH = 'GET /api/v1/capabilities';

const IDENTITY_OPS = [EXISTS_PATH, ATTRIBUTES_PATH, INSTALL_PATH, FLUSH_PATH, ACTIVATE_PATH, LDEVID_PATH];

const CERT_PEM = '-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----';

// The server's capabilities listing: every identity op enabled except those in off.
function caps(off: string[] = []): Answer {
  const capabilities = IDENTITY_OPS.map((op) =>
    off.includes(op)
      ? { op, kind: 'route', enabled: false, reason: 'not-configured: tpm' }
      : { op, kind: 'route', enabled: true },
  );
  return ok({ capabilities, total: capabilities.length, enabled: capabilities.filter((c) => c.enabled).length });
}

const present: Record<string, Answer> = {
  [EXISTS_PATH]: ok({ exists: true }),
  [ATTRIBUTES_PATH]: ok({
    attributes: { tpmManufacturer: 'IFX', tpmModel: 'SLB9670', platformSerial: 'SN-0042' },
  }),
};

function renderPage() {
  render(withControlPlane(<IDevIDIdentityPage />));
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

describe('IDevIDIdentityPage', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('shows the IDevID as present from GET /idevid/exists', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), ...present });
    renderPage();

    expect((await screen.findByTestId('idevid-status')).textContent).toBe('IDevID present');
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/idevid/exists')).toBe(true);
  });

  it('shows the IDevID as absent', async () => {
    stubControlPlane({ [CAPS_PATH]: caps(), ...present, [EXISTS_PATH]: ok({ exists: false }) });
    renderPage();

    expect((await screen.findByTestId('idevid-status')).textContent).toBe('No IDevID');
  });

  it('shows the device attributes from GET /idevid/attributes', async () => {
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), ...present });
    renderPage();

    expect((await screen.findByTestId('attr-tpmManufacturer')).textContent).toBe('IFX');
    expect(screen.getByTestId('attr-tpmModel').textContent).toBe('SLB9670');
    expect(screen.getByTestId('attr-platformSerial').textContent).toBe('SN-0042');
    expect(sent.some((r) => r.method === 'GET' && r.path === '/api/v1/idevid/attributes')).toBe(true);
  });

  it("shows the server's refusal as an error line, not a spinner", async () => {
    stubControlPlane({
      [CAPS_PATH]: caps(),
      [EXISTS_PATH]: refused(403, 'tpm not available'),
      [ATTRIBUTES_PATH]: refused(400, 'tpm busy'),
    });
    renderPage();

    expect((await screen.findByTestId('idevid-error')).textContent).toBe('HasIDevID failed: tpm not available');
    expect((await screen.findByTestId('attributes-error')).textContent).toBe('GetDeviceAttributes failed: tpm busy');
    expect(screen.queryByTestId('idevid-loading')).toBeNull();
  });

  it('installs the pasted certificate through POST /idevid/certificate', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [INSTALL_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS' }),
    });
    renderPage();

    fireEvent.change(screen.getByLabelText('IDevID certificate (PEM)'), { target: { value: CERT_PEM } });
    await waitEnabled('Install certificate');
    await click('Install certificate');

    expect(sent).toContainEqual({
      method: 'POST',
      path: '/api/v1/idevid/certificate',
      body: { certificatePem: btoa(CERT_PEM) },
    });
  });

  it('shows an install refusal as an error line', async () => {
    stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [INSTALL_PATH]: refused(400, 'certificate does not match the IDevID key'),
    });
    renderPage();

    fireEvent.change(screen.getByLabelText('IDevID certificate (PEM)'), { target: { value: CERT_PEM } });
    await waitEnabled('Install certificate');
    await click('Install certificate');

    expect((await screen.findByTestId('identity-action-error')).textContent).toBe(
      'InstallIDevIDCertificate failed: certificate does not match the IDevID key',
    );
  });

  it('flushes transient contexts through POST /idevid/flush after the confirm dialog and shows the flushed count', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [FLUSH_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS', flushedCount: 3 }),
    });
    renderPage();

    await waitEnabled('Flush transient contexts');
    await click('Flush transient contexts');

    expect(confirm).toHaveBeenCalled();
    await waitFor(() =>
      expect(sent.some((r) => r.method === 'POST' && r.path === '/api/v1/idevid/flush')).toBe(true),
    );
    expect((await screen.findByTestId('flushed-count')).textContent).toBe('Flushed 3 transient contexts');
  });

  it('sends no flush when the confirm dialog is cancelled', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(false);
    const sent = stubControlPlane({ [CAPS_PATH]: caps(), ...present, [FLUSH_PATH]: ok({ flushedCount: 1 }) });
    renderPage();

    await waitEnabled('Flush transient contexts');
    await click('Flush transient contexts');

    expect(sent.some((r) => r.method === 'POST')).toBe(false);
    expect(screen.queryByTestId('flushed-count')).toBeNull();
  });

  // fillActivation fills the two base64 inputs of the Activate credential card.
  function fillActivation() {
    fireEvent.change(screen.getByLabelText('Credential blob (base64)'), { target: { value: 'Y3JlZA==' } });
    fireEvent.change(screen.getByLabelText('Encrypted secret (base64)'), { target: { value: 'c2Vj' } });
  }

  it('activates the credential through POST /idevid/activate-credential after the confirm dialog and shows the decrypted secret', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [ACTIVATE_PATH]: ok({ status: 'IDEVID_STATUS_SUCCESS', decryptedSecret: 'czM=' }),
    });
    renderPage();

    fillActivation();
    await waitEnabled('Activate credential');
    await click('Activate credential');

    expect(confirm).toHaveBeenCalled();
    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/idevid/activate-credential',
        body: { credentialBlob: 'Y3JlZA==', secret: 'c2Vj' },
      }),
    );
    expect((await screen.findByTestId('decrypted-secret')).textContent).toContain('czM=');
  });

  it('sends no activation when the confirm dialog is cancelled', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(false);
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [ACTIVATE_PATH]: ok({ decryptedSecret: 'czM=' }),
    });
    renderPage();

    fillActivation();
    await waitEnabled('Activate credential');
    await click('Activate credential');

    expect(sent.some((r) => r.method === 'POST')).toBe(false);
    expect(screen.queryByTestId('decrypted-secret')).toBeNull();
  });

  it('shows an activation refusal as an error line', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [ACTIVATE_PATH]: refused(400, 'bad credential blob'),
    });
    renderPage();

    fillActivation();
    await waitEnabled('Activate credential');
    await click('Activate credential');

    const line = (await screen.findByTestId('identity-action-error')).textContent ?? '';
    expect(line).toContain('ActivateCredential failed');
    expect(line).toContain('bad credential blob');
    expect(screen.queryByTestId('decrypted-secret')).toBeNull();
  });

  it('creates the LDevID through POST /idevid/ldevid and shows the issued certificate', async () => {
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [LDEVID_PATH]: ok({
        status: 'IDEVID_STATUS_SUCCESS',
        certificate: { subjectCn: 'ldev-1', issuerCn: 'Device CA', serialNumber: '0A1B2C' },
      }),
    });
    renderPage();

    fireEvent.change(screen.getByLabelText('LDevID common name'), { target: { value: 'ldev-1' } });
    await waitEnabled('Create LDevID');
    await click('Create LDevID');

    await waitFor(() =>
      expect(sent).toContainEqual({
        method: 'POST',
        path: '/api/v1/idevid/ldevid',
        body: { template: { commonName: 'ldev-1' } },
      }),
    );
    const block = (await screen.findByTestId('ldevid-certificate')).textContent ?? '';
    expect(block).toContain('ldev-1');
    expect(block).toContain('0A1B2C');
  });

  it('shows an LDevID refusal as an error line', async () => {
    stubControlPlane({
      [CAPS_PATH]: caps(),
      ...present,
      [LDEVID_PATH]: refused(409, 'LDevID handle occupied'),
    });
    renderPage();

    fireEvent.change(screen.getByLabelText('LDevID common name'), { target: { value: 'ldev-1' } });
    await waitEnabled('Create LDevID');
    await click('Create LDevID');

    expect((await screen.findByTestId('identity-action-error')).textContent).toBe(
      'CreateLDevID failed: LDevID handle occupied',
    );
    expect(screen.queryByTestId('ldevid-certificate')).toBeNull();
  });

  it('withholds the controls and reads the server does not offer', async () => {
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true);
    const sent = stubControlPlane({
      [CAPS_PATH]: caps(IDENTITY_OPS),
      ...present,
      [INSTALL_PATH]: ok({}),
      [FLUSH_PATH]: ok({ flushedCount: 1 }),
      [ACTIVATE_PATH]: ok({ decryptedSecret: 'czM=' }),
      [LDEVID_PATH]: ok({}),
    });
    renderPage();

    fireEvent.change(screen.getByLabelText('IDevID certificate (PEM)'), { target: { value: CERT_PEM } });
    fillActivation();
    fireEvent.change(screen.getByLabelText('LDevID common name'), { target: { value: 'ldev-1' } });

    for (const name of [
      'Refresh',
      'Install certificate',
      'Flush transient contexts',
      'Activate credential',
      'Create LDevID',
    ]) {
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
});
