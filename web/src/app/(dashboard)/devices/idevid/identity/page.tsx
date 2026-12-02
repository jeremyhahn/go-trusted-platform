"use client";

/**
 * IDevID Identity Page (#2055, IDevIDService slice 18)
 *
 * - HasIDevID: whether the device's IDevID exists
 * - GetDeviceAttributes: the TCG device attributes (TPM and platform)
 * - InstallIDevIDCertificate: install the IDevID certificate the CA issued
 * - FlushTransientContexts: flush the TPM's transient contexts (behind a confirm dialog)
 * - ActivateCredential: TPM2_ActivateCredential on a credential blob and
 *   encrypted secret (behind a confirm dialog), showing the decrypted secret
 * - CreateLDevID: create a locally significant identity from a common name
 *   (the server's default algorithm and handle), showing the issued certificate
 *
 * The certificate PEM is protobuf bytes on the wire, so the page sends the
 * pasted PEM text base64-encoded. The credential blob, the encrypted secret
 * and the decrypted secret are protobuf bytes too: they are typed and shown
 * as base64.
 *
 * Every control is gated on the server's capabilities listing, and the reads
 * are not fetched when the server does not offer them. A refusal (for example
 * a daemon with no TPM) is shown as an error line.
 */
import * as React from "react";
import Link from "next/link";
import { ArrowLeft, Loader2 } from "lucide-react";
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
import { Gated } from "@/components/features/capabilities/gated";
import { useCapabilities } from "@/hooks/use-capabilities";
import { useApi, useIDevID, useMutation, useToast } from "@/hooks";

const OP_EXISTS = "GET /api/v1/idevid/exists";
const OP_ATTRIBUTES = "GET /api/v1/idevid/attributes";
const OP_INSTALL = "POST /api/v1/idevid/certificate";
const OP_FLUSH = "POST /api/v1/idevid/flush";
const OP_ACTIVATE = "POST /api/v1/idevid/activate-credential";
const OP_LDEVID = "POST /api/v1/idevid/ldevid";

/** The issued LDevID certificate fields the page shows. */
interface IssuedLDevID {
  subjectCn?: string;
  issuerCn?: string;
  serialNumber?: string;
  expiresAt?: string;
}

/** The TCG device attributes the page lists, in order, with their labels. */
const ATTRIBUTE_ROWS = [
  ["tpmManufacturer", "TPM manufacturer"],
  ["tpmModel", "TPM model"],
  ["tpmVersion", "TPM version"],
  ["platformManufacturer", "Platform manufacturer"],
  ["platformModel", "Platform model"],
  ["platformVersion", "Platform version"],
  ["platformSerial", "Platform serial"],
] as const;

/** failureMessage reads the server's reason from a refused read or mutation. */
function failureMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err !== null && typeof err === "object" && typeof (err as { message?: unknown }).message === "string") {
    return (err as { message: string }).message;
  }
  return String(err);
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

export default function IDevIDIdentityPage() {
  const { toast } = useToast();
  const idevid = useIDevID();
  const { loading: capsLoading, capability } = useCapabilities();
  const existsEnabled = !capsLoading && capability(OP_EXISTS).enabled;
  const attributesEnabled = !capsLoading && capability(OP_ATTRIBUTES).enabled;

  const [certificatePem, setCertificatePem] = React.useState("");
  const [actionError, setActionError] = React.useState("");
  const [flushedCount, setFlushedCount] = React.useState<number | null>(null);
  const [credentialBlob, setCredentialBlob] = React.useState("");
  const [encryptedSecret, setEncryptedSecret] = React.useState("");
  const [decryptedSecret, setDecryptedSecret] = React.useState<string | null>(null);
  const [ldevidName, setLdevidName] = React.useState("");
  const [ldevidCertificate, setLdevidCertificate] = React.useState<IssuedLDevID | null>(null);

  const exists = useApi(() => idevid.hasIDevID(), [idevid], { enabled: existsEnabled });
  const attributes = useApi(() => idevid.getDeviceAttributes(), [idevid], { enabled: attributesEnabled });

  const install = useMutation((pem: string) => idevid.installIDevIDCertificate({ certificatePem: pem }));
  const flush = useMutation(() => idevid.flushTransientContexts());
  const activate = useMutation((req: { credentialBlob: string; secret: string }) => idevid.activateCredential(req));
  const ldevid = useMutation((commonName: string) => idevid.createLDevID({ template: { commonName } }));

  const refresh = async () => {
    if (existsEnabled) await exists.refetch();
    if (attributesEnabled) await attributes.refetch();
  };

  const run = async (title: string, action: () => Promise<unknown>, done?: string) => {
    setActionError("");
    try {
      await action();
      if (done) toast({ title: done, variant: "success" });
      await refresh();
    } catch (err) {
      setActionError(`${title} failed: ${failureMessage(err)}`);
    }
  };

  const onInstall = () =>
    run(
      "InstallIDevIDCertificate",
      () => install.mutateAsync(pemToWire(certificatePem.trim())),
      "IDevID certificate installed",
    );

  const onFlush = () => {
    if (!window.confirm("Flush every transient TPM context? Loaded transient keys and sessions are dropped.")) return;
    void run("FlushTransientContexts", async () => {
      const resp = await flush.mutateAsync(undefined);
      setFlushedCount(resp.flushedCount ?? 0);
    });
  };

  const onActivate = () => {
    if (!window.confirm("Activate the credential with the TPM? The TPM decrypts the secret for the IDevID key.")) return;
    setDecryptedSecret(null);
    void run("ActivateCredential", async () => {
      const resp = await activate.mutateAsync({ credentialBlob: credentialBlob.trim(), secret: encryptedSecret.trim() });
      setDecryptedSecret(resp.decryptedSecret ?? "");
    });
  };

  const onCreateLDevID = () => {
    setLdevidCertificate(null);
    void run(
      "CreateLDevID",
      async () => {
        const resp = await ldevid.mutateAsync(ldevidName.trim());
        setLdevidCertificate(resp.certificate ?? {});
      },
      "LDevID created",
    );
  };

  const present = exists.data?.exists === true;
  const existsError = exists.error ? `HasIDevID failed: ${failureMessage(exists.error)}` : "";
  const attributesError = attributes.error ? `GetDeviceAttributes failed: ${failureMessage(attributes.error)}` : "";
  // useApi keeps its last data when a read fails, so the attributes show only while the latest read succeeded.
  const deviceAttributes = attributesEnabled && !attributes.error ? attributes.data?.attributes : undefined;

  let status: React.ReactNode = null;
  if (exists.isLoading && existsEnabled) {
    status = (
      <span data-testid="idevid-loading" className="flex items-center text-sm text-muted-foreground">
        <Loader2 className="mr-2 h-4 w-4 animate-spin" />
        Reading the IDevID
      </span>
    );
  } else if (exists.data && !exists.error) {
    status = (
      <p data-testid="idevid-status" className="text-sm font-medium">
        {present ? "IDevID present" : "No IDevID"}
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
        <h1 className="text-3xl font-bold tracking-tight">Device identity</h1>
        <p className="text-muted-foreground">
          The device IDevID, its TCG device attributes and certificate (IEEE 802.1AR)
        </p>
      </div>

      {(existsError || attributesError || actionError) && (
        <div className="space-y-1">
          {existsError && (
            <p data-testid="idevid-error" role="alert" className="text-sm text-destructive">
              {existsError}
            </p>
          )}
          {attributesError && (
            <p data-testid="attributes-error" role="alert" className="text-sm text-destructive">
              {attributesError}
            </p>
          )}
          {actionError && (
            <p data-testid="identity-action-error" role="alert" className="text-sm text-destructive">
              {actionError}
            </p>
          )}
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle>IDevID and device attributes</CardTitle>
          <CardDescription>Whether the IDevID exists, and the TCG device attributes it binds</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {status}
          {deviceAttributes && (
            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
              {ATTRIBUTE_ROWS.map(([key, label]) => (
                <React.Fragment key={key}>
                  <dt className="text-muted-foreground">{label}</dt>
                  <dd data-testid={`attr-${key}`}>{deviceAttributes[key] ?? ""}</dd>
                </React.Fragment>
              ))}
            </dl>
          )}
          <div className="flex flex-wrap gap-2">
            <Gated op={OP_EXISTS}>
              <Button
                variant="outline"
                onClick={() => void refresh()}
                disabled={exists.isFetching || attributes.isFetching}
              >
                Refresh
              </Button>
            </Gated>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>IDevID certificate and TPM contexts</CardTitle>
          <CardDescription>Install the IDevID certificate the CA issued, or flush transient TPM contexts</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="idevid-certificate">IDevID certificate (PEM)</Label>
            <Textarea
              id="idevid-certificate"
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
            <Gated op={OP_FLUSH}>
              <Button variant="destructive" onClick={onFlush} disabled={flush.isLoading}>
                {flush.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Flush transient contexts
              </Button>
            </Gated>
          </div>
          {flushedCount !== null && (
            <p data-testid="flushed-count" className="text-sm">
              {`Flushed ${flushedCount} transient contexts`}
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Activate credential</CardTitle>
          <CardDescription>
            Have the TPM decrypt a credential challenge (TPM2_ActivateCredential); the fields are base64
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="activate-credential-blob">Credential blob (base64)</Label>
            <Textarea
              id="activate-credential-blob"
              rows={4}
              className="font-mono text-xs"
              value={credentialBlob}
              onChange={(e) => setCredentialBlob(e.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="activate-encrypted-secret">Encrypted secret (base64)</Label>
            <Textarea
              id="activate-encrypted-secret"
              rows={4}
              className="font-mono text-xs"
              value={encryptedSecret}
              onChange={(e) => setEncryptedSecret(e.target.value)}
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <Gated op={OP_ACTIVATE}>
              <Button
                onClick={onActivate}
                disabled={!credentialBlob.trim() || !encryptedSecret.trim() || activate.isLoading}
              >
                {activate.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Activate credential
              </Button>
            </Gated>
          </div>
          {decryptedSecret !== null && (
            <p data-testid="decrypted-secret" className="break-all font-mono text-xs">
              {decryptedSecret}
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Locally significant identity (LDevID)</CardTitle>
          <CardDescription>
            Create an LDevID key on the TPM and have the platform CA issue its certificate
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="ldevid-common-name">LDevID common name</Label>
            <Input id="ldevid-common-name" value={ldevidName} onChange={(e) => setLdevidName(e.target.value)} />
          </div>
          <div className="flex flex-wrap gap-2">
            <Gated op={OP_LDEVID}>
              <Button onClick={onCreateLDevID} disabled={!ldevidName.trim() || ldevid.isLoading}>
                {ldevid.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Create LDevID
              </Button>
            </Gated>
          </div>
          {ldevidCertificate !== null && (
            <dl
              data-testid="ldevid-certificate"
              className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm"
            >
              <dt className="text-muted-foreground">Subject</dt>
              <dd>{ldevidCertificate.subjectCn ?? ""}</dd>
              <dt className="text-muted-foreground">Issuer</dt>
              <dd>{ldevidCertificate.issuerCn ?? ""}</dd>
              <dt className="text-muted-foreground">Serial number</dt>
              <dd className="font-mono">{ldevidCertificate.serialNumber ?? ""}</dd>
              <dt className="text-muted-foreground">Expires</dt>
              <dd>{ldevidCertificate.expiresAt ?? ""}</dd>
            </dl>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
