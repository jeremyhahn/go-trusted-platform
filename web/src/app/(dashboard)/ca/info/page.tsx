"use client";

import * as React from "react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Loader2, ShieldCheck, FileSignature, Info } from "lucide-react";
import { useCA, useApi, useToast } from "@/hooks";
import { useCapabilities } from "@/hooks/use-capabilities";
import { Gated } from "@/components/features/capabilities/gated";
import type {
  CAInfo,
  GetCAInfoResponse,
  IssueCertificateResponse,
  VerifyCertificateResponse,
} from "trusted-platform-sdk";

/**
 * CA Info Page (#2041, CAService slice 4)
 *
 * Shows GET /api/v1/ca/info, verifies a pasted certificate against this CA
 * (POST /api/v1/ca/certificates/verify, asking for the revocation check) and signs a pasted CSR
 * (POST /api/v1/ca/sign-csr). Each control sits behind the server's
 * capability for its op; the info read is not fetched when its op is off.
 * Certificate PEM fields are protobuf bytes, so the page sends them base64
 * and decodes them for display.
 */

const INFO_OP = "GET /api/v1/ca/info";
const VERIFY_OP = "POST /api/v1/ca/certificates/verify";
const SIGN_OP = "POST /api/v1/ca/sign-csr";

// useApi may hand back the payload or the full REST envelope.
type InfoWire = Partial<GetCAInfoResponse> & { payload?: Partial<GetCAInfoResponse> };

/** A certificate summary in the daemon's flat answer: times are unix seconds. */
interface FlatCertSummary {
  serial?: string;
  common_name?: string;
  issuer?: string;
  not_before?: number;
  not_after?: number;
  status?: string;
  key_algorithm?: string;
}

/** The daemon's flat snake_case GET /api/v1/ca/info answer (CAInfoResponse). */
interface FlatInfo {
  common_name?: string;
  is_initialized?: boolean;
  is_intermediate?: boolean;
  default_algorithm?: string;
  default_validity_days?: number;
  root_cert?: FlatCertSummary;
  intermediates?: FlatCertSummary[];
}

interface SdkAnswer<T> {
  data?: T;
  error?: { message?: string };
  success?: boolean;
}

function errorText(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

function answerError<T>(res: SdkAnswer<T> | undefined): string | undefined {
  if (!res) return "no answer from the server";
  if (res.error || res.success === false) {
    return res.error?.message || "the server refused the request";
  }
  return undefined;
}

/** A protobuf bytes field on the REST wire: the UTF-8 bytes of the whole PEM text, base64. */
function pemToWire(pem: string): string {
  const bytes = new TextEncoder().encode(pem);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

/** The PEM text of a protobuf bytes field; text that is already PEM is returned as given. */
function wirePemToText(value: string | undefined): string | undefined {
  if (!value) return value;
  if (value.startsWith("-----BEGIN")) return value;
  try {
    const binary = atob(value);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return undefined;
  }
}

/** Unix seconds as ISO text; absent or zero stays empty. */
function unixToIso(n: number | undefined): string {
  if (typeof n !== "number" || !Number.isFinite(n) || n <= 0) return "";
  return new Date(n * 1000).toISOString();
}

type CertSummary = NonNullable<CAInfo["rootCert"]>;

function certFromFlat(c: FlatCertSummary): CertSummary {
  return {
    serial: c.serial ?? "",
    commonName: c.common_name ?? "",
    issuer: c.issuer ?? "",
    notBefore: unixToIso(c.not_before),
    notAfter: unixToIso(c.not_after),
    status: c.status ?? "",
    keyAlgorithm: c.key_algorithm ?? "",
  } as CertSummary;
}

/**
 * The CA info from GET /api/v1/ca/info: the protobuf-shaped `{ caInfo }` answer
 * (bare or in a payload envelope), or the daemon's flat snake_case answer.
 */
function caInfoFromWire(r: InfoWire | FlatInfo | null | undefined): CAInfo | undefined {
  if (!r || typeof r !== "object") return undefined;
  const wire = r as InfoWire;
  const proto = wire.caInfo ?? wire.payload?.caInfo;
  if (proto) return proto;
  const flat = r as FlatInfo;
  if (flat.common_name === undefined && flat.is_initialized === undefined) return undefined;
  return {
    commonName: flat.common_name ?? "",
    isInitialized: flat.is_initialized ?? false,
    isIntermediate: flat.is_intermediate ?? false,
    defaultAlgorithm: flat.default_algorithm ?? "",
    defaultValidityDays: flat.default_validity_days ?? 0,
    keyStores: [],
    intermediates: (flat.intermediates ?? []).map(certFromFlat),
    rootCert: flat.root_cert ? certFromFlat(flat.root_cert) : undefined,
  } as CAInfo;
}

function Field({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-1">
      <dt className="text-xs uppercase text-muted-foreground">{label}</dt>
      <dd className="font-mono text-sm break-all">{value}</dd>
    </div>
  );
}

export default function CAInfoPage() {
  const ca = useCA();
  const { toast } = useToast();
  const { loading: capsLoading, capability } = useCapabilities();
  const infoCap = capability(INFO_OP);
  const {
    data: infoResponse,
    isLoading,
    error,
    refetch,
  } = useApi(() => ca.getInfo(), [], { enabled: !capsLoading && infoCap.enabled });

  const info: CAInfo | undefined = React.useMemo(() => {
    return caInfoFromWire(infoResponse as unknown as InfoWire | FlatInfo | null | undefined);
  }, [infoResponse]);

  const [certPem, setCertPem] = React.useState("");
  const [verifying, setVerifying] = React.useState(false);
  const [verdict, setVerdict] = React.useState<VerifyCertificateResponse | undefined>();
  const [verifyError, setVerifyError] = React.useState<string | undefined>();

  const [csrPem, setCsrPem] = React.useState("");
  const [validDays, setValidDays] = React.useState("");
  const [signing, setSigning] = React.useState(false);
  const [issued, setIssued] = React.useState<IssueCertificateResponse | undefined>();
  const [signError, setSignError] = React.useState<string | undefined>();

  const handleVerify = async () => {
    if (!certPem.trim()) {
      toast({ title: "No certificate", description: "Paste a PEM certificate first.", variant: "destructive" });
      return;
    }
    setVerifying(true);
    setVerdict(undefined);
    setVerifyError(undefined);
    try {
      const res = (await ca.verifyCertificate({ certificatePem: pemToWire(certPem), verifyRevocation: true })) as SdkAnswer<VerifyCertificateResponse>;
      const msg = answerError(res);
      if (msg) setVerifyError(msg);
      else setVerdict(res.data);
    } catch (err) {
      setVerifyError(errorText(err));
    } finally {
      setVerifying(false);
    }
  };

  const handleSign = async () => {
    if (!csrPem.trim()) {
      toast({ title: "No CSR", description: "Paste a PEM CSR first.", variant: "destructive" });
      return;
    }
    const days = validDays.trim() ? Number(validDays) : undefined;
    if (days !== undefined && (!Number.isInteger(days) || days < 0)) {
      toast({ title: "Invalid validity", description: "Valid days must be a whole number.", variant: "destructive" });
      return;
    }
    setSigning(true);
    setIssued(undefined);
    setSignError(undefined);
    try {
      const res = (await ca.signCSR(
        days === undefined ? { csrPem } : { csrPem, validDays: days },
      )) as SdkAnswer<IssueCertificateResponse>;
      const msg = answerError(res);
      if (msg) setSignError(msg);
      else setIssued(res.data);
    } catch (err) {
      setSignError(errorText(err));
    } finally {
      setSigning(false);
    }
  };

  return (
    <div className="flex flex-col gap-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">CA Info</h1>
          <p className="text-muted-foreground">
            Certificate authority identity, certificate verification and CSR signing
          </p>
        </div>
        <Gated op={INFO_OP}>
          <Button variant="outline" onClick={() => refetch()} disabled={isLoading}>
            {isLoading ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
            Refresh
          </Button>
        </Gated>
      </div>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-4">
            <div className="flex h-12 w-12 items-center justify-center rounded-lg bg-primary/10">
              <Info className="h-6 w-6 text-primary" />
            </div>
            <div>
              <CardTitle>Certificate Authority</CardTitle>
              <CardDescription>GET /api/v1/ca/info</CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {!capsLoading && !infoCap.enabled ? (
            <div data-testid="ca-info-not-enabled" className="rounded-md border border-dashed p-8 text-center text-sm">
              <div className="font-medium">CA info is not enabled on this server</div>
              <p className="mt-1 text-muted-foreground">{infoCap.reason}</p>
            </div>
          ) : error ? (
            <div className="rounded-md border border-destructive/50 bg-destructive/10 p-4 text-sm text-destructive">
              Failed to load CA info: {String(error.message ?? error)}
            </div>
          ) : capsLoading || isLoading ? (
            <div className="flex items-center justify-center py-12 text-muted-foreground">
              <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              Loading CA info...
            </div>
          ) : info ? (
            <dl data-testid="ca-info" className="grid gap-4 sm:grid-cols-2">
              <Field label="Common name" value={info.commonName || "-"} />
              <Field label="Initialized" value={info.isInitialized ? "Yes" : "No"} />
              <Field label="Intermediate" value={info.isIntermediate ? "Yes" : "No"} />
              <Field label="Default algorithm" value={info.defaultAlgorithm || "-"} />
              <Field
                label="Default validity"
                value={info.defaultValidityDays ? `${info.defaultValidityDays} days` : "-"}
              />
              {info.rootCert ? (
                <>
                  <Field label="Root serial" value={info.rootCert.serial || "-"} />
                  <Field
                    label="Root validity"
                    value={`${info.rootCert.notBefore || "?"} to ${info.rootCert.notAfter || "?"}`}
                  />
                </>
              ) : null}
            </dl>
          ) : (
            <div className="rounded-md border border-dashed p-8 text-center text-sm text-muted-foreground">
              No CA info available.
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-4">
            <div className="flex h-12 w-12 items-center justify-center rounded-lg bg-primary/10">
              <ShieldCheck className="h-6 w-6 text-primary" />
            </div>
            <div>
              <CardTitle>Verify certificate</CardTitle>
              <CardDescription>Check a PEM certificate against this CA</CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="flex flex-col gap-2">
            <Label htmlFor="ca-verify-pem">Certificate (PEM)</Label>
            <Textarea
              id="ca-verify-pem"
              className="min-h-[120px] font-mono text-xs"
              placeholder="-----BEGIN CERTIFICATE-----"
              value={certPem}
              onChange={(e) => setCertPem(e.target.value)}
            />
          </div>
          <div>
            <Gated op={VERIFY_OP}>
              <Button onClick={handleVerify} disabled={verifying}>
                {verifying ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
                Verify
              </Button>
            </Gated>
          </div>
          {verifyError ? (
            <div data-testid="ca-verify-error" className="rounded-md border border-destructive/50 bg-destructive/10 p-4 text-sm text-destructive">
              Verification failed: {verifyError}
            </div>
          ) : null}
          {verdict ? (
            <div data-testid="ca-verify-verdict" className="rounded-md border p-4 text-sm">
              <div className="font-medium">{verdict.valid ? "Valid" : "Invalid"}</div>
              {verdict.errors?.length ? (
                <ul className="mt-2 list-disc pl-5 text-destructive">
                  {verdict.errors.map((e) => (
                    <li key={e}>{e}</li>
                  ))}
                </ul>
              ) : null}
              {verdict.warnings?.length ? (
                <ul className="mt-2 list-disc pl-5 text-muted-foreground">
                  {verdict.warnings.map((w) => (
                    <li key={w}>{w}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <div className="flex items-center gap-4">
            <div className="flex h-12 w-12 items-center justify-center rounded-lg bg-primary/10">
              <FileSignature className="h-6 w-6 text-primary" />
            </div>
            <div>
              <CardTitle>Sign CSR</CardTitle>
              <CardDescription>Issue a certificate for a PEM certificate signing request</CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="flex flex-col gap-2">
            <Label htmlFor="ca-sign-csr">CSR (PEM)</Label>
            <Textarea
              id="ca-sign-csr"
              className="min-h-[120px] font-mono text-xs"
              placeholder="-----BEGIN CERTIFICATE REQUEST-----"
              value={csrPem}
              onChange={(e) => setCsrPem(e.target.value)}
            />
          </div>
          <div className="flex max-w-[200px] flex-col gap-2">
            <Label htmlFor="ca-sign-days">Valid days</Label>
            <Input
              id="ca-sign-days"
              type="number"
              min={0}
              placeholder="CA default"
              value={validDays}
              onChange={(e) => setValidDays(e.target.value)}
            />
          </div>
          <div>
            <Gated op={SIGN_OP}>
              <Button onClick={handleSign} disabled={signing}>
                {signing ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
                Sign
              </Button>
            </Gated>
          </div>
          {signError ? (
            <div data-testid="ca-sign-error" className="rounded-md border border-destructive/50 bg-destructive/10 p-4 text-sm text-destructive">
              Signing refused: {signError}
            </div>
          ) : null}
          {issued ? (
            <div data-testid="ca-sign-result" className="flex flex-col gap-2 text-sm">
              <div className="font-medium">
                Issued certificate{issued.certificate?.serial ? ` ${issued.certificate.serial}` : ""}
              </div>
              <pre className="max-h-[320px] overflow-auto whitespace-pre-wrap break-all rounded-md border bg-muted p-4 font-mono text-xs">
                {wirePemToText(issued.certificate?.pem) || "(no PEM in the answer)"}
              </pre>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
