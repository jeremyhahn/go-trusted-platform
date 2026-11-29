"use client";

/**
 * IAK Lifecycle Page (#2055, IDevIDService slice 18)
 *
 * - HasIAK / GetIAKInfo: whether the Initial Attestation Key exists, and its key info
 * - GenerateIAK / DeleteIAK (delete behind a confirm dialog)
 * - CreateIAKCSR: the IAK CSR, a TCG-CSR-IDEVID structure shown as base64 and downloadable as binary
 * - InstallIAKCertificate / DeleteIAKCertificate (delete behind a confirm dialog)
 *
 * The certificate PEM is protobuf bytes on the wire, so the page sends the
 * pasted PEM text base64-encoded.
 *
 * Every control is gated on the server's capabilities listing, and the reads
 * are not fetched when the server does not offer them. A refusal (for example
 * a daemon with no TPM) is shown as an error line.
 */
import * as React from "react";
import Link from "next/link";
import { ArrowLeft, Copy, Download, Loader2 } from "lucide-react";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Gated } from "@/components/features/capabilities/gated";
import { useCapabilities } from "@/hooks/use-capabilities";
import { useApi, useIDevID, useMutation, useToast } from "@/hooks";

const OP_EXISTS = "GET /api/v1/idevid/iak/exists";
const OP_INFO = "GET /api/v1/idevid/iak";
const OP_GENERATE = "POST /api/v1/idevid/iak/generate";
const OP_DELETE = "DELETE /api/v1/idevid/iak";
const OP_CSR = "POST /api/v1/idevid/iak/csr";
const OP_INSTALL = "POST /api/v1/idevid/iak/certificate";
const OP_DELETE_CERT = "DELETE /api/v1/idevid/iak/certificate";

/** failureMessage reads the server's reason from a refused read or mutation. */
function failureMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err !== null && typeof err === "object" && typeof (err as { message?: unknown }).message === "string") {
    return (err as { message: string }).message;
  }
  return String(err);
}

function handleHex(handle: number | undefined): string {
  if (handle === undefined || handle === null) return "";
  return `0x${handle.toString(16).padStart(8, "0")}`;
}

/**
 * pemToWire encodes the PEM text for a protobuf bytes field: the UTF-8 bytes
 * of the whole PEM, base64 (protojson), which the daemon pem-decodes.
 */
function pemToWire(pem: string): string {
  let binary = "";
  for (const b of new TextEncoder().encode(pem)) binary += String.fromCharCode(b);
  return btoa(binary);
}

export default function IAKPage() {
  const { toast } = useToast();
  const idevid = useIDevID();
  const { loading: capsLoading, capability } = useCapabilities();
  const existsEnabled = !capsLoading && capability(OP_EXISTS).enabled;
  const infoCapEnabled = !capsLoading && capability(OP_INFO).enabled;

  const [certificatePem, setCertificatePem] = React.useState("");
  const [csrPem, setCsrPem] = React.useState("");
  const [actionError, setActionError] = React.useState("");

  const exists = useApi(() => idevid.hasIAK(), [idevid], { enabled: existsEnabled });
  const present = exists.data?.exists === true;
  const info = useApi(() => idevid.getIAKInfo(), [idevid, present], {
    enabled: infoCapEnabled && present,
  });

  const generate = useMutation(() => idevid.generateIAK());
  const remove = useMutation(() => idevid.deleteIAK());
  const createCSR = useMutation(() => idevid.createIAKCSR());
  const install = useMutation((pem: string) => idevid.installIAKCertificate({ certificatePem: pem }));
  const removeCert = useMutation(() => idevid.deleteIAKCertificate());

  const refresh = async () => {
    await exists.refetch();
    if (present && infoCapEnabled) await info.refetch();
  };

  const run = async (title: string, action: () => Promise<unknown>, done?: string) => {
    setActionError("");
    try {
      await action();
      if (done) toast({ title: done, variant: "success" });
      if (existsEnabled) await refresh();
    } catch (err) {
      setActionError(`${title} failed: ${failureMessage(err)}`);
    }
  };

  const onGenerate = () => run("GenerateIAK", () => generate.mutateAsync(undefined), "IAK generated");

  const onDelete = () => {
    if (!window.confirm("Delete the IAK? Its certificate stops verifying.")) return;
    void run("DeleteIAK", () => remove.mutateAsync(undefined), "IAK deleted");
  };

  const onCreateCSR = () =>
    run("CreateIAKCSR", async () => {
      const resp = await createCSR.mutateAsync(undefined);
      setCsrPem(resp.csrPem ?? "");
    });

  const onInstall = () =>
    run("InstallIAKCertificate", () => install.mutateAsync(pemToWire(certificatePem.trim())), "IAK certificate installed");

  const onDeleteCert = () => {
    if (!window.confirm("Delete the IAK certificate?")) return;
    void run("DeleteIAKCertificate", () => removeCert.mutateAsync(undefined), "IAK certificate deleted");
  };

  const onCopyCSR = async () => {
    try {
      await navigator.clipboard.writeText(csrPem);
      toast({ title: "CSR copied", variant: "success" });
    } catch (err) {
      setActionError(`Copy failed: ${failureMessage(err)}`);
    }
  };

  // onDownloadCSR saves the decoded TCG-CSR-IDEVID bytes as iak-csr.tcg.
  const onDownloadCSR = () => {
    try {
      const binary = atob(csrPem);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
      try {
        const a = document.createElement("a");
        a.href = url;
        a.download = "iak-csr.tcg";
        document.body.appendChild(a);
        a.click();
        a.remove();
      } finally {
        URL.revokeObjectURL(url);
      }
    } catch (err) {
      setActionError(`Download failed: ${failureMessage(err)}`);
    }
  };

  // useApi keeps its last data when disabled or failed, so key info shows only while the current presence read says the
  // IAK exists and the latest GetIAKInfo read succeeded: a failed info read also hides the retained key info.
  const keyInfo = present && infoCapEnabled && !exists.error && !info.error ? info.data?.keyInfo : undefined;
  const readError = exists.error
    ? `HasIAK failed: ${failureMessage(exists.error)}`
    : info.error
      ? `GetIAKInfo failed: ${failureMessage(info.error)}`
      : "";

  let status: React.ReactNode = null;
  if (exists.isLoading && existsEnabled) {
    status = (
      <span data-testid="iak-loading" className="flex items-center text-sm text-muted-foreground">
        <Loader2 className="mr-2 h-4 w-4 animate-spin" />
        Reading the IAK
      </span>
    );
  } else if (exists.data) {
    status = (
      <p data-testid="iak-status" className="text-sm font-medium">
        {present ? "IAK present" : "No IAK"}
      </p>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <Link href="/devices/idevid" className="inline-flex items-center text-sm text-muted-foreground">
          <ArrowLeft className="mr-1 h-4 w-4" />
          IDevID certificates
        </Link>
        <h1 className="text-3xl font-bold tracking-tight">Initial Attestation Key</h1>
        <p className="text-muted-foreground">
          Generate, inspect and delete the device IAK, and manage its certificate (IEEE 802.1AR)
        </p>
      </div>

      {(readError || actionError) && (
        <div className="space-y-1">
          {readError && (
            <p data-testid="iak-error" role="alert" className="text-sm text-destructive">
              {readError}
            </p>
          )}
          {actionError && (
            <p data-testid="iak-action-error" role="alert" className="text-sm text-destructive">
              {actionError}
            </p>
          )}
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle>IAK key</CardTitle>
          <CardDescription>The TPM-resident Initial Attestation Key</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {status}
          {keyInfo && (
            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
              <dt className="text-muted-foreground">Handle</dt>
              <dd data-testid="iak-handle" className="font-mono">{handleHex(keyInfo.handle)}</dd>
              <dt className="text-muted-foreground">Algorithm</dt>
              <dd data-testid="iak-algorithm">{String(keyInfo.algorithm ?? "")}</dd>
              <dt className="text-muted-foreground">Created</dt>
              <dd>{keyInfo.createdAt}</dd>
              <dt className="text-muted-foreground">Certificate</dt>
              <dd>{keyInfo.hasCertificate ? "installed" : "none"}</dd>
            </dl>
          )}
          <div className="flex flex-wrap gap-2">
            <Gated op={OP_EXISTS}>
              <Button variant="outline" onClick={() => void refresh()} disabled={exists.isFetching}>
                Refresh
              </Button>
            </Gated>
            <Gated op={OP_GENERATE}>
              <Button onClick={() => void onGenerate()} disabled={generate.isLoading}>
                {generate.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Generate IAK
              </Button>
            </Gated>
            <Gated op={OP_DELETE}>
              <Button variant="destructive" onClick={onDelete} disabled={remove.isLoading}>
                Delete IAK
              </Button>
            </Gated>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>IAK certificate</CardTitle>
          <CardDescription>Create the IAK CSR, then install the certificate the CA issues</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-2">
            <Gated op={OP_CSR}>
              <Button variant="outline" onClick={() => void onCreateCSR()} disabled={createCSR.isLoading}>
                {createCSR.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Create CSR
              </Button>
            </Gated>
          </div>
          {csrPem && (
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <Label htmlFor="iak-csr">IAK CSR (TCG-CSR-IDEVID, base64)</Label>
                <div className="flex gap-1">
                  <Button variant="ghost" size="sm" onClick={() => void onCopyCSR()}>
                    <Copy className="mr-1 h-4 w-4" />
                    Copy
                  </Button>
                  <Button variant="ghost" size="sm" onClick={onDownloadCSR}>
                    <Download className="mr-1 h-4 w-4" />
                    Download
                  </Button>
                </div>
              </div>
              <Textarea id="iak-csr" readOnly rows={8} className="font-mono text-xs" value={csrPem} />
            </div>
          )}
          <div className="space-y-2">
            <Label htmlFor="iak-certificate">IAK certificate (PEM)</Label>
            <Textarea
              id="iak-certificate"
              rows={8}
              className="font-mono text-xs"
              value={certificatePem}
              onChange={(e) => setCertificatePem(e.target.value)}
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <Gated op={OP_INSTALL}>
              <Button onClick={() => void onInstall()} disabled={!certificatePem.trim() || install.isLoading}>
                {install.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Install certificate
              </Button>
            </Gated>
            <Gated op={OP_DELETE_CERT}>
              <Button variant="destructive" onClick={onDeleteCert} disabled={removeCert.isLoading}>
                Delete certificate
              </Button>
            </Gated>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
