"use client";

/**
 * EAB Credentials Page (#2050, EABService slices 1, 2 and 3)
 *
 * - ListCredentials: the credentials table, filtered by status
 * - CreateCredential: a dialog; the returned HMAC key is shown once
 * - GetCredential: a row opens its detail
 * - RevokeCredential / DeleteCredential: behind window.confirm
 * - GetCredentialByKeyID: the Key ID lookup
 * - ValidateCredential: key ID + HMAC key check (the key is never echoed)
 * - GetCredentialQRCode / GetEnrollmentURL: buttons in the detail panel
 * - MarkCredentialUsed: the detail panel's Mark used, behind window.confirm
 * - CleanupExpiredCredentials: the Credentials card's Clean up expired
 *   (optional tenant), behind window.confirm; shows the removed count
 *
 * Every control is gated on the server's capabilities listing, and the list
 * is not fetched when its op is off.
 */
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Loader2 } from "lucide-react";
import { Gated } from "@/components/features/capabilities/gated";
import { useCapabilities, useEAB, useEABList, useMutation, useToast } from "@/hooks";
import type {
  CreateEABCredentialRequest,
  EABCredential,
  EABCredentialStatus,
  EABCredentialSummary,
  GetEABCredentialByKeyIdResponse,
  GetEABCredentialResponse,
  GetEABQRCodeResponse,
  GetEnrollmentURLResponse,
  ValidateEABCredentialRequest,
  ValidateEABCredentialResponse,
} from "trusted-platform-sdk";

const LIST_OP = "GET /api/v1/eab/credentials";
const CREATE_OP = "POST /api/v1/eab/credentials";
const GET_OP = "GET /api/v1/eab/credentials/{id:[0-9]+}";
const REVOKE_OP = "POST /api/v1/eab/credentials/{id:[0-9]+}/revoke";
const DELETE_OP = "DELETE /api/v1/eab/credentials/{id:[0-9]+}";
const KEY_OP = "GET /api/v1/eab/credentials/key/{key}";
const VALIDATE_OP = "POST /api/v1/eab/credentials/validate";
const QRCODE_OP = "GET /api/v1/eab/credentials/{id:[0-9]+}/qrcode";
const URL_OP = "GET /api/v1/eab/credentials/{id:[0-9]+}/url";
const USED_OP = "POST /api/v1/eab/credentials/{id:[0-9]+}/used";
const CLEANUP_OP = "POST /api/v1/eab/credentials/cleanup";

const QR_SIZE = 256;
// The longest lifetime the server can hold: it multiplies the seconds into a
// Go time.Duration (int64 nanoseconds), so anything above
// floor(MaxInt64 / 1e9) seconds would wrap to a near-immediate expiry.
const MAX_EXPIRY_SECONDS = 9223372036;

const STATUSES: EABCredentialStatus[] = ["ACTIVE", "REVOKED", "EXPIRED", "USED"];

/** failureMessage reads the server's reason from a refused call. */
function failureMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err !== null && typeof err === "object" && typeof (err as { message?: unknown }).message === "string") {
    return (err as { message: string }).message;
  }
  return String(err);
}

export default function EABCredentialsPage() {
  const { toast } = useToast();
  const { loading: capsLoading, capability } = useCapabilities();
  const listCap = capability(LIST_OP);
  const { service, create, revoke, deleteCredential } = useEAB();

  const [status, setStatus] = React.useState<EABCredentialStatus | "">("");
  const list = useEABList({
    enabled: !capsLoading && listCap.enabled,
    filters: status ? { status } : undefined,
  });

  const getCredential = useMutation<GetEABCredentialResponse, number>((id: number) => service.get(id));
  const getByKey = useMutation<GetEABCredentialByKeyIdResponse, string>((keyId: string) =>
    service.getByKeyId(keyId),
  );
  const validateCredential = useMutation<ValidateEABCredentialResponse, ValidateEABCredentialRequest>(
    (request: ValidateEABCredentialRequest) => service.validate(request),
  );
  const getQRCode = useMutation<GetEABQRCodeResponse, number>((id: number) => service.getQRCode(id, QR_SIZE));
  const getURL = useMutation<GetEnrollmentURLResponse, number>((id: number) => service.getEnrollmentURL(id));
  // The SDK index does not re-export these two response types; the hook infers them.
  const markUsed = useMutation((id: number) => service.markUsed(id));
  const cleanup = useMutation((tenant: string) =>
    service.cleanupExpired(tenant ? { tenantId: tenant } : undefined),
  );

  const [lookupKey, setLookupKey] = React.useState("");
  const [found, setFound] = React.useState<EABCredentialSummary | undefined>(undefined);
  const [validateKey, setValidateKey] = React.useState("");
  const [validateHmac, setValidateHmac] = React.useState("");
  // A verdict keeps the pair it was asked for and shows only while the inputs
  // still hold that pair: an edit clears it, and an answer for a pair the
  // operator has since changed is dropped (Codex round 12, #2513).
  const [validation, setValidation] = React.useState<
    { keyId: string; hmacKey: string; resp: ValidateEABCredentialResponse } | undefined
  >(undefined);
  const validateInputs = React.useRef({ keyId: "", hmacKey: "" });
  validateInputs.current = { keyId: validateKey.trim(), hmacKey: validateHmac };
  const verdict =
    validation && validation.keyId === validateKey.trim() && validation.hmacKey === validateHmac
      ? validation.resp
      : undefined;
  // Each delivery result keeps the credential it was asked for, so a late
  // answer for one credential never shows under another (Codex round 2, #2513).
  const [qrCode, setQRCode] = React.useState<{ id: number; code: GetEABQRCodeResponse } | undefined>(undefined);
  const [enrollmentURL, setEnrollmentURL] = React.useState<{ id: number; url: string } | undefined>(undefined);

  const [createOpen, setCreateOpen] = React.useState(false);
  const [profileId, setProfileId] = React.useState("");
  const [tenantId, setTenantId] = React.useState("");
  const [expiresIn, setExpiresIn] = React.useState("");
  // Empty means no expiry; anything else must be a whole number of seconds
  // from 1 up to MAX_EXPIRY_SECONDS. An invalid value is refused, never sent
  // as an unlimited lifetime or as one the server's duration would wrap.
  const expiry = expiresIn.trim();
  const expiryValid =
    expiry === "" || (/^[1-9]\d*$/.test(expiry) && Number.isSafeInteger(Number(expiry)) && Number(expiry) <= MAX_EXPIRY_SECONDS);
  const [created, setCreated] = React.useState<EABCredential | undefined>(undefined);
  const [detail, setDetail] = React.useState<EABCredentialSummary | undefined>(undefined);
  // The credential the operator opened last. The View buttons stay enabled
  // while a request is in flight, so an answer is applied only while it still
  // belongs to this credential: a late one never swaps the panel back.
  const selected = React.useRef<number | undefined>(undefined);
  // Counts detail reads, so of two Views of one credential only the later
  // answer is applied.
  const detailRead = React.useRef(0);
  // Counts lifecycle writes (Revoke, Mark used) per credential. A write bumps
  // its credential's count when it starts and again when it succeeds, so a View
  // of that credential still in flight that captured the state before the
  // write, or while it was pending, is dropped and never puts an ACTIVE status
  // back over REVOKED or USED. A write to one credential never drops a read of
  // another (Codex round 12, #2513).
  const writes = React.useRef(new Map<number, number>());
  const bumpWrites = (id: number) => writes.current.set(id, (writes.current.get(id) ?? 0) + 1);
  const [cleanupTenant, setCleanupTenant] = React.useState("");
  const [cleaned, setCleaned] = React.useState<number | undefined>(undefined);

  const fail = (title: string, err: unknown) => {
    toast({ title, description: failureMessage(err), variant: "destructive" });
  };

  const openCreate = () => {
    setCreated(undefined);
    setProfileId("");
    setTenantId("");
    setExpiresIn("");
    setCreateOpen(true);
  };

  const onCreate = async () => {
    const request: CreateEABCredentialRequest = {
      // A uint64 kept as its decimal string: Number() rounds past 2^53 - 1.
      profileId: profileId.trim(),
      tenantId: tenantId.trim(),
    };
    if (!expiryValid) return;
    if (expiry) request.expiresInSeconds = Number(expiry);
    try {
      const resp = await create.mutateAsync(request);
      setCreated(resp.credential);
      list.refetch?.();
    } catch (err) {
      fail("CreateCredential failed", err);
    }
  };

  const onCopy = async () => {
    if (!created?.hmacKey) return;
    try {
      await navigator.clipboard.writeText(created.hmacKey);
      toast({ title: "HMAC key copied", variant: "success" });
    } catch (err) {
      fail("Copy failed", err);
    }
  };

  const onView = async (id: number) => {
    setQRCode(undefined);
    setEnrollmentURL(undefined);
    selected.current = id;
    const seq = ++detailRead.current;
    const written = writes.current.get(id) ?? 0;
    try {
      const resp = await getCredential.mutateAsync(id);
      if (selected.current === id && detailRead.current === seq && (writes.current.get(id) ?? 0) === written) {
        setDetail(resp.credential);
      }
    } catch (err) {
      fail("GetCredential failed", err);
    }
  };

  const onLookup = async () => {
    setFound(undefined);
    try {
      const resp = await getByKey.mutateAsync(lookupKey.trim());
      setFound(resp.credential);
    } catch (err) {
      fail("GetCredentialByKeyID failed", err);
    }
  };

  const onValidate = async () => {
    setValidation(undefined);
    const pair = { keyId: validateKey.trim(), hmacKey: validateHmac };
    try {
      const resp = await validateCredential.mutateAsync(pair);
      const now = validateInputs.current;
      if (now.keyId === pair.keyId && now.hmacKey === pair.hmacKey) setValidation({ ...pair, resp });
    } catch (err) {
      fail("ValidateCredential failed", err);
    }
  };

  const onQRCode = async (id: number) => {
    try {
      setQRCode({ id, code: await getQRCode.mutateAsync(id) });
    } catch (err) {
      fail("GetCredentialQRCode failed", err);
    }
  };

  const onEnrollmentURL = async (id: number) => {
    try {
      const resp = await getURL.mutateAsync(id);
      setEnrollmentURL({ id, url: resp.url });
    } catch (err) {
      fail("GetEnrollmentURL failed", err);
    }
  };

  const onRevoke = async (c: EABCredentialSummary) => {
    if (!window.confirm(`Revoke EAB credential ${c.keyId}? ACME clients can no longer bind with it.`)) return;
    bumpWrites(c.id);
    try {
      await revoke.mutateAsync(c.id);
      // A View sent while the revocation was pending may still answer ACTIVE.
      bumpWrites(c.id);
      toast({ title: "Credential revoked", variant: "success" });
      // The open panel shows the revocation, so Mark used cannot overwrite
      // it; another credential opened while the request was in flight stays.
      setDetail((d) => (d?.id === c.id ? { ...d, status: "REVOKED" } : d));
      list.refetch?.();
    } catch (err) {
      fail("RevokeCredential failed", err);
    }
  };

  const onMarkUsed = async (c: EABCredentialSummary) => {
    if (!window.confirm(`Mark EAB credential ${c.keyId} used? ACME clients can no longer bind with it.`)) return;
    bumpWrites(c.id);
    try {
      await markUsed.mutateAsync(c.id);
      // A View sent while Mark used was pending may still answer ACTIVE.
      bumpWrites(c.id);
      toast({ title: "Credential marked used", variant: "success" });
      // Only the open credential's panel changes: another one opened while
      // the request was in flight stays.
      setDetail((d) => (d?.id === c.id ? { ...d, status: "USED" } : d));
      list.refetch?.();
    } catch (err) {
      fail("MarkCredentialUsed failed", err);
    }
  };

  const onCleanup = async () => {
    const tenant = cleanupTenant.trim();
    const question = tenant
      ? `Delete the expired EAB credentials of tenant ${tenant}?`
      : "Delete the expired EAB credentials of every tenant?";
    if (!window.confirm(question)) return;
    try {
      const resp = await cleanup.mutateAsync(tenant);
      // protojson omits a zero count.
      setCleaned(resp.deletedCount ?? 0);
      list.refetch?.();
    } catch (err) {
      fail("CleanupExpiredCredentials failed", err);
    }
  };

  const onDelete = async (c: EABCredentialSummary) => {
    if (!window.confirm(`Delete EAB credential ${c.keyId}? This cannot be undone.`)) return;
    try {
      await deleteCredential.mutateAsync(c.id);
      toast({ title: "Credential deleted", variant: "success" });
      // Applied to the selection current when the answer arrives, not the one
      // captured when Delete was clicked: the operator may have opened another
      // credential, or the deleted one, while the request was in flight.
      setDetail((d) => (d?.id === c.id ? undefined : d));
      if (selected.current === c.id) selected.current = undefined;
      list.refetch?.();
    } catch (err) {
      fail("DeleteCredential failed", err);
    }
  };

  const credentials = list.data?.credentials ?? [];

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">EAB Credentials</h1>
          <p className="text-muted-foreground">
            External Account Binding credentials for ACME certificate enrollment
          </p>
        </div>
        <Gated op={CREATE_OP}>
          <Button onClick={openCreate}>Create</Button>
        </Gated>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Credentials</CardTitle>
          <CardDescription>The HMAC key is shown only when a credential is created</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center gap-2">
            <Label htmlFor="eab-status">Status</Label>
            <select
              id="eab-status"
              className="h-9 rounded-md border bg-background px-2 text-sm"
              value={status}
              onChange={(e) => setStatus(e.target.value as EABCredentialStatus | "")}
            >
              <option value="">All</option>
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            <Label htmlFor="eab-cleanup-tenant">Cleanup tenant ID (optional)</Label>
            <Input
              id="eab-cleanup-tenant"
              className="w-48"
              value={cleanupTenant}
              onChange={(e) => setCleanupTenant(e.target.value)}
            />
            <Gated op={CLEANUP_OP}>
              <Button variant="outline" onClick={onCleanup} disabled={cleanup.isLoading}>
                Clean up expired
              </Button>
            </Gated>
          </div>
          {cleaned !== undefined && (
            <p data-testid="eab-cleanup-result" className="text-sm">
              Removed {cleaned} expired credentials
            </p>
          )}

          {!capsLoading && !listCap.enabled ? (
            <p data-testid="eab-list-withheld" className="text-sm text-muted-foreground">
              {listCap.reason ?? "The server does not offer this list"}
            </p>
          ) : list.isLoading ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : list.error ? (
            <p data-testid="eab-list-error" className="text-sm text-destructive">
              {failureMessage(list.error)}
            </p>
          ) : credentials.length === 0 ? (
            <p data-testid="eab-list-empty" className="text-sm text-muted-foreground">
              No EAB credentials
            </p>
          ) : (
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left">
                  <th>Key ID</th>
                  <th>Profile</th>
                  <th>Status</th>
                  <th>Expires</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {credentials.map((c) => (
                  <tr key={c.id} data-testid="eab-row">
                    <td className="font-mono">{c.keyId}</td>
                    <td>{c.profileId}</td>
                    <td>{c.status}</td>
                    <td>{c.expiresAt}</td>
                    <td className="flex gap-2 justify-end">
                      <Gated op={GET_OP}>
                        <Button
                          variant="outline"
                          size="sm"
                          aria-label={`View ${c.keyId}`}
                          onClick={() => onView(c.id)}
                        >
                          View
                        </Button>
                      </Gated>
                      <Gated op={REVOKE_OP}>
                        <Button
                          variant="outline"
                          size="sm"
                          aria-label={`Revoke ${c.keyId}`}
                          onClick={() => onRevoke(c)}
                          disabled={c.status !== "ACTIVE" || revoke.isLoading || markUsed.isLoading}
                        >
                          Revoke
                        </Button>
                      </Gated>
                      <Gated op={DELETE_OP}>
                        <Button
                          variant="destructive"
                          size="sm"
                          aria-label={`Delete ${c.keyId}`}
                          onClick={() => onDelete(c)}
                          disabled={deleteCredential.isLoading}
                        >
                          Delete
                        </Button>
                      </Gated>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Look up and validate</CardTitle>
          <CardDescription>Find a credential by its key ID, or check a key ID and HMAC key pair</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-6 md:grid-cols-2">
          <div data-testid="eab-lookup" className="space-y-2">
            <Label htmlFor="eab-lookup-key-id">Key ID</Label>
            <Input id="eab-lookup-key-id" value={lookupKey} onChange={(e) => setLookupKey(e.target.value)} />
            <Gated op={KEY_OP}>
              <Button onClick={onLookup} disabled={!lookupKey.trim() || getByKey.isLoading}>
                Look up
              </Button>
            </Gated>
            {found && (
              <p data-testid="eab-lookup-result" className="text-sm">
                <span className="font-mono">{found.keyId}</span> profile {found.profileId}, {found.status}, expires{" "}
                {found.expiresAt}
              </p>
            )}
          </div>
          <div data-testid="eab-validate" className="space-y-2">
            <Label htmlFor="eab-validate-key-id">Key ID</Label>
            <Input id="eab-validate-key-id" value={validateKey} onChange={(e) => {
                setValidateKey(e.target.value);
                setValidation(undefined);
              }} />
            <Label htmlFor="eab-validate-hmac">HMAC key</Label>
            <Input
              id="eab-validate-hmac"
              type="password"
              autoComplete="off"
              value={validateHmac}
              onChange={(e) => {
                setValidateHmac(e.target.value);
                setValidation(undefined);
              }}
            />
            <Gated op={VALIDATE_OP}>
              <Button
                onClick={onValidate}
                disabled={!validateKey.trim() || !validateHmac || validateCredential.isLoading}
              >
                Validate
              </Button>
            </Gated>
            {verdict && (
              <p
                data-testid="eab-validate-result"
                className={verdict.valid ? "text-sm" : "text-sm text-destructive"}
              >
                {verdict.valid ? "Valid" : verdict.errorMessage || "Invalid"}
              </p>
            )}
          </div>
        </CardContent>
      </Card>

      {detail && (
        <Card>
          <CardHeader>
            <CardTitle>Credential {detail.id}</CardTitle>
          </CardHeader>
          <CardContent>
            <dl data-testid="eab-detail" className="grid grid-cols-2 gap-1 text-sm">
              <dt>Key ID</dt>
              <dd className="font-mono">{detail.keyId}</dd>
              <dt>Profile</dt>
              <dd>{detail.profileId}</dd>
              <dt>Tenant</dt>
              <dd>{detail.tenantId}</dd>
              <dt>Status</dt>
              <dd>{detail.status}</dd>
              <dt>Expires</dt>
              <dd>{detail.expiresAt}</dd>
              <dt>Created</dt>
              <dd>{detail.createdAt}</dd>
            </dl>
            <div className="flex gap-2">
              <Gated op={QRCODE_OP}>
                <Button variant="outline" size="sm" onClick={() => onQRCode(detail.id)} disabled={getQRCode.isLoading}>
                  Show QR code
                </Button>
              </Gated>
              <Gated op={URL_OP}>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => onEnrollmentURL(detail.id)}
                  disabled={getURL.isLoading}
                >
                  Get enrollment URL
                </Button>
              </Gated>
              <Gated op={USED_OP}>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => onMarkUsed(detail)}
                  disabled={detail.status !== "ACTIVE" || markUsed.isLoading || revoke.isLoading}
                >
                  Mark used
                </Button>
              </Gated>
            </div>
            {qrCode?.id === detail.id && (
              // eslint-disable-next-line @next/next/no-img-element -- a data: URL from the server
              <img
                data-testid="eab-qrcode"
                alt={`QR code for ${detail.keyId}`}
                width={QR_SIZE}
                height={QR_SIZE}
                src={`data:${qrCode.code.contentType};base64,${qrCode.code.qrCode}`}
              />
            )}
            {enrollmentURL?.id === detail.id && (
              <code data-testid="eab-enrollment-url" className="block text-xs break-all">
                {enrollmentURL.url}
              </code>
            )}
          </CardContent>
        </Card>
      )}

      {/* Closing does not cancel CreateCredential and its HMAC key is returned
          only once, so the dialog stays open until the answer is shown. */}
      <Dialog
        open={createOpen}
        onOpenChange={(open) => {
          if (!open && create.isLoading) return;
          setCreateOpen(open);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Create EAB credential</DialogTitle>
            <DialogDescription>
              Bind ACME accounts to a certificate profile
            </DialogDescription>
          </DialogHeader>
          {created ? (
            <div className="space-y-2">
              <p className="text-sm">
                Key ID <span className="font-mono">{created.keyId}</span>
              </p>
              <p className="text-sm font-medium">HMAC key</p>
              <code data-testid="eab-hmac-key" className="block text-xs break-all">
                {created.hmacKey}
              </code>
              <p className="text-sm text-muted-foreground">
                Copy it now: the HMAC key is not shown again.
              </p>
              <Button variant="outline" size="sm" onClick={onCopy}>
                Copy HMAC key
              </Button>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="eab-profile-id">Profile ID</Label>
                <Input
                  id="eab-profile-id"
                  type="text"
                  inputMode="numeric"
                  value={profileId}
                  onChange={(e) => setProfileId(e.target.value)}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="eab-tenant-id">Tenant ID (optional)</Label>
                <Input id="eab-tenant-id" value={tenantId} onChange={(e) => setTenantId(e.target.value)} />
              </div>
              <div className="space-y-2">
                <Label htmlFor="eab-expires-in">Expires in (seconds)</Label>
                <Input
                  id="eab-expires-in"
                  type="number"
                  min={1}
                  max={MAX_EXPIRY_SECONDS}
                  value={expiresIn}
                  onChange={(e) => setExpiresIn(e.target.value)}
                />
              </div>
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)} disabled={create.isLoading}>
              {created ? "Done" : "Cancel"}
            </Button>
            {!created && (
              <Gated op={CREATE_OP}>
                <Button onClick={onCreate} disabled={!(/^\d+$/.test(profileId.trim()) && !/^0+$/.test(profileId.trim())) || !expiryValid || create.isLoading}>
                  {create.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                  Create credential
                </Button>
              </Gated>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
