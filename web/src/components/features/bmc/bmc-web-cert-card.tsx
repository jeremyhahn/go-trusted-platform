'use client';

/**
 * BMCWebCertCard shows the BMC web certificate (#2039).
 *
 * It reads BMCService.GetWebCertificate (`GET /bmc/{profileID}/cert`) through
 * useBMCStatus on mount and on Refresh, words the days remaining, and warns
 * when fewer than 30 days remain or the certificate has expired. A refusal
 * from the control plane is shown verbatim.
 */

import { useCallback, useEffect, useState } from 'react';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Gated } from '@/components/features/capabilities/gated';
import { Label } from '@/components/ui/label';
import { useBMCStatus, type BMCEnrollStep, type BMCWebCertificate } from '@/hooks/use-bmc-status';

/** Days remaining under which the card warns. */
export const BMC_CERT_WARN_DAYS = 30;

// The server's ops for the certificate writes (pkg/webservice/v1/router/bmc.go).
export const BMC_REPLACE_CERT_OP = 'PUT /api/v1/bmc/{profileID:[0-9]+}/cert';
export const BMC_ENROLL_OP = 'POST /api/v1/bmc/{profileID:[0-9]+}/enroll';
export const BMC_RESTORE_CERT_OP = 'POST /api/v1/bmc/{profileID:[0-9]+}/cert/restore';

const TEXTAREA_CLASS =
  'min-h-24 w-full rounded-md border border-input bg-transparent px-3 py-2 font-mono text-xs';

function StepList({ testID, steps }: { testID: string; steps: BMCEnrollStep[] }) {
  return (
    <ul data-testid={testID} className="space-y-1 text-sm">
      {steps.map((step, i) => (
        <li key={`${step.name}-${i}`}>
          {step.name}: {step.ok ? 'ok' : 'failed'}
          {step.detail ? ` (${step.detail})` : ''}
        </li>
      ))}
    </ul>
  );
}

export interface BMCWebCertCardProps {
  profileID: string;
}

/**
 * certExpired reports whether a certificate has expired. days_remaining is a
 * whole-day count from the server, so a certificate whose not_after passed
 * earlier today still reports 0: not_after decides, and an unparsable
 * not_after falls back to days_remaining.
 */
export function certExpired(cert: BMCWebCertificate, now = Date.now()): boolean {
  return cert.days_remaining < 0 || Date.parse(cert.not_after) <= now;
}

/** certExpiryText words the days remaining of a certificate. */
export function certExpiryText(days: number, expired = days < 0): string {
  if (days < 0) {
    const ago = -days;
    return `Expired ${ago} ${ago === 1 ? 'day' : 'days'} ago`;
  }
  if (days === 0) return expired ? 'Expired today' : 'Expires today';
  if (days === 1) return 'Expires in 1 day';
  return `Expires in ${days} days`;
}

function expiryVariant(days: number, expired: boolean): 'destructive' | 'secondary' | 'outline' {
  if (expired) return 'destructive';
  if (days < BMC_CERT_WARN_DAYS) return 'secondary';
  return 'outline';
}

export function BMCWebCertCard({ profileID }: BMCWebCertCardProps) {
  const {
    getWebCertificate,
    replaceWebCertificate,
    enroll: enrollBMC,
    restoreFactoryCert,
  } = useBMCStatus(profileID);
  const [cert, setCert] = useState<BMCWebCertificate | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [opError, setOpError] = useState<string | null>(null);
  const [certPEM, setCertPEM] = useState('');
  const [keyPEM, setKeyPEM] = useState('');
  const [enrollSteps, setEnrollSteps] = useState<BMCEnrollStep[] | null>(null);
  const [restoreSteps, setRestoreSteps] = useState<BMCEnrollStep[] | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    const res = await getWebCertificate();
    if (res.success && res.data) {
      setCert(res.data);
      setError(null);
    } else {
      setCert(null);
      setError(res.error?.message ?? 'request failed');
    }
    setLoading(false);
  }, [getWebCertificate]);

  useEffect(() => {
    // State is set only in the read's callback, and not after unmount.
    let live = true;
    void getWebCertificate().then((res) => {
      if (!live) return;
      if (res.success && res.data) {
        setCert(res.data);
        setError(null);
      } else {
        setCert(null);
        setError(res.error?.message ?? 'request failed');
      }
    });
    return () => {
      live = false;
    };
  }, [getWebCertificate]);

  // run sends one certificate write after a confirm, shows a refusal
  // verbatim and rereads the certificate after a success.
  const run = async <T,>(
    question: string,
    label: string,
    call: () => Promise<{ success: boolean; data?: T; error?: { message?: string } }>,
    done: (data: T | undefined) => void,
  ) => {
    if (!window.confirm(question)) {
      return false;
    }
    setBusy(true);
    setOpError(null);
    try {
      const res = await call();
      if (res.success) {
        done(res.data);
        await reload();
      } else {
        setOpError(`${label} failed: ${res.error?.message ?? 'The control plane refused the request'}`);
      }
    } catch (e) {
      setOpError(`${label} failed: ${e instanceof Error ? e.message : 'The control plane did not answer'}`);
    } finally {
      setBusy(false);
    }
    return true;
  };

  const replaceCert = async () => {
    const certText = certPEM;
    const keyText = keyPEM;
    const sent = await run(
      `Replace the web certificate of BMC profile ${profileID}?`,
      'Replace certificate',
      () => replaceWebCertificate(certText, keyText),
      () => setCertPEM(''),
    );
    if (sent) {
      // The private key lives only in its input until the call is sent.
      setKeyPEM('');
    }
  };

  const enroll = async () => {
    await run(
      `Enroll BMC profile ${profileID}? This replaces its web certificate.`,
      'Enroll BMC',
      () => enrollBMC(),
      (data) => setEnrollSteps(data?.steps ?? []),
    );
  };

  const restore = async () => {
    await run(
      `Restore the factory web certificate of BMC profile ${profileID}?`,
      'Restore factory certificate',
      () => restoreFactoryCert(),
      (data) => setRestoreSteps(data?.steps ?? []),
    );
  };

  const expired = cert !== null && certExpired(cert);

  return (
    <Card>
      <CardHeader>
        <CardTitle>BMC web certificate</CardTitle>
        <CardDescription>BMC profile {profileID}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error !== null && <p role="alert">Web certificate unavailable: {error}</p>}
        {cert && (
          <>
            <dl data-testid="bmc-web-cert" className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
              <dt>Subject</dt>
              <dd>{cert.subject}</dd>
              <dt>Issuer</dt>
              <dd>{cert.issuer}</dd>
              <dt>Serial number</dt>
              <dd>{cert.serial_number}</dd>
              <dt>Not before</dt>
              <dd>{cert.not_before}</dd>
              <dt>Not after</dt>
              <dd>{cert.not_after}</dd>
              <dt>Expiry</dt>
              <dd>
                <Badge variant={expiryVariant(cert.days_remaining, expired)}>
                  <span data-testid="bmc-cert-expiry">{certExpiryText(cert.days_remaining, expired)}</span>
                </Badge>
              </dd>
            </dl>
            {(expired || cert.days_remaining < BMC_CERT_WARN_DAYS) && (
              <Alert data-testid="bmc-cert-warning" variant={expired ? 'destructive' : 'default'}>
                <AlertDescription>
                  {expired
                    ? 'The BMC web certificate has expired.'
                    : `The BMC web certificate expires in fewer than ${BMC_CERT_WARN_DAYS} days.`}
                </AlertDescription>
              </Alert>
            )}
          </>
        )}
        <Button variant="outline" size="sm" disabled={loading} onClick={() => void reload()}>
          Refresh
        </Button>
        {opError !== null && (
          <p role="alert" data-testid="bmc-cert-op-error" className="text-sm text-destructive">
            {opError}
          </p>
        )}
        <section className="space-y-3">
          <div className="space-y-1">
            <Label htmlFor="bmc-cert-pem">Certificate PEM</Label>
            <textarea
              id="bmc-cert-pem"
              className={TEXTAREA_CLASS}
              value={certPEM}
              onChange={(e) => setCertPEM(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="bmc-key-pem">Private key PEM</Label>
            <textarea
              id="bmc-key-pem"
              className={TEXTAREA_CLASS}
              autoComplete="off"
              spellCheck={false}
              value={keyPEM}
              onChange={(e) => setKeyPEM(e.target.value)}
            />
          </div>
          <Gated op={BMC_REPLACE_CERT_OP}>
            <Button
              variant="destructive"
              size="sm"
              disabled={busy || certPEM.trim() === '' || keyPEM.trim() === ''}
              onClick={() => void replaceCert()}
            >
              Replace certificate
            </Button>
          </Gated>
        </section>
        <div className="flex flex-wrap gap-2">
          <Gated op={BMC_ENROLL_OP}>
            <Button variant="destructive" size="sm" disabled={busy} onClick={() => void enroll()}>
              Enroll BMC
            </Button>
          </Gated>
          <Gated op={BMC_RESTORE_CERT_OP}>
            <Button variant="destructive" size="sm" disabled={busy} onClick={() => void restore()}>
              Restore factory certificate
            </Button>
          </Gated>
        </div>
        {enrollSteps && <StepList testID="bmc-enroll-steps" steps={enrollSteps} />}
        {restoreSteps && <StepList testID="bmc-restore-steps" steps={restoreSteps} />}
      </CardContent>
    </Card>
  );
}
