"use client";

/**
 * TPM Admin Page (#2068)
 *
 * - GetCapabilities and GetPlatformAttributes, read on load and on Refresh
 * - Provision: create the ticked EK, SRK and AK
 * - Clear: clear the TPM, only after the confirm dialog
 * - The attestation key: show it, create a new one, delete it by its handle
 *
 * Every control is gated on the server's capabilities listing, and a read
 * whose op is off is never sent. Certify has no SDK method yet, and EK/SRK
 * writes stay on /tpm/keys.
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
import { Loader2 } from "lucide-react";
import { Gated } from "@/components/features/capabilities/gated";
import { useCapabilities, useTPMOps, useToast } from "@/hooks";

const TPM_CAPS_OP = "GET /api/v1/tpm/capabilities";
const PLATFORM_OP = "GET /api/v1/tpm/platform";
const PROVISION_OP = "POST /api/v1/tpm/provision";
const CLEAR_OP = "POST /api/v1/tpm/clear";
const GET_AK_OP = "GET /api/v1/tpm/ak";
const CREATE_AK_OP = "POST /api/v1/tpm/ak";
const DELETE_AK_OP = "DELETE /api/v1/tpm/ak";

/**
 * failureMessage reads the server's reason from a refused mutation:
 * useMutation rejects with a MutationError object, not an Error (#2069).
 */
function failureMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err !== null && typeof err === "object" && typeof (err as { message?: unknown }).message === "string") {
    return (err as { message: string }).message;
  }
  return String(err);
}

/** handleHex shows a TPM handle as 0x followed by eight hex digits. */
function handleHex(handle: number | undefined): string {
  if (handle === undefined) return "-";
  return `0x${handle.toString(16).padStart(8, "0")}`;
}

function yesNo(value: boolean | undefined): string {
  if (value === undefined) return "-";
  return value ? "yes" : "no";
}

function NameList({ title, names }: { title: string; names: string[] | undefined }) {
  return (
    <div className="space-y-1">
      <p className="text-sm font-medium">{title}</p>
      {names && names.length > 0 ? (
        <ul className="flex flex-wrap gap-2 text-xs">
          {names.map((name) => (
            <li key={name}>
              <code>{name}</code>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-xs text-muted-foreground">None reported</p>
      )}
    </div>
  );
}

export default function TPMAdminPage() {
  const { toast } = useToast();
  const { capability } = useCapabilities();
  const ops = useTPMOps();
  const { getCapabilities, getPlatformAttributes, provision, clear, getAK, createAK, deleteAK } = ops;

  const [createEk, setCreateEk] = React.useState(true);
  const [createSrk, setCreateSrk] = React.useState(true);
  const [createAk, setCreateAk] = React.useState(true);
  const [ownerPassword, setOwnerPassword] = React.useState("");
  const [persistent, setPersistent] = React.useState(false);

  const capsOn = capability(TPM_CAPS_OP).enabled;
  const platformOn = capability(PLATFORM_OP).enabled;
  const akOn = capability(GET_AK_OP).enabled;

  // opsRef keeps the latest mutations so the load effect runs only when an
  // op's capability changes, not on every render. It is updated in an effect
  // declared before the read effects, so they see the current mutations.
  const opsRef = React.useRef(ops);
  React.useEffect(() => {
    opsRef.current = ops;
  });

  const readCapabilities = React.useCallback(() => {
    if (capsOn) opsRef.current.getCapabilities.mutate(undefined);
  }, [capsOn]);
  const readPlatform = React.useCallback(() => {
    if (platformOn) opsRef.current.getPlatformAttributes.mutate(undefined);
  }, [platformOn]);
  const readAK = React.useCallback(() => {
    if (akOn) opsRef.current.getAK.mutate(undefined);
  }, [akOn]);

  React.useEffect(readCapabilities, [readCapabilities]);
  React.useEffect(readPlatform, [readPlatform]);
  React.useEffect(readAK, [readAK]);

  const refresh = () => {
    readCapabilities();
    readPlatform();
    readAK();
  };

  const fail = (title: string, err: unknown) => {
    toast({ title, description: failureMessage(err), variant: "destructive" });
  };

  const onProvision = async () => {
    try {
      await provision.mutateAsync({
        ownerPassword: ownerPassword || undefined,
        createEk,
        createSrk,
        createAk,
      });
      toast({ title: "TPM provisioned", variant: "success" });
      refresh();
    } catch (err) {
      fail("Provision failed", err);
    }
  };

  const onClear = async () => {
    if (!window.confirm("Clear the TPM? Every key in the owner hierarchy is lost.")) {
      return;
    }
    try {
      await clear.mutateAsync({ ownerPassword, confirm: true });
      toast({ title: "TPM cleared", variant: "success" });
      refresh();
    } catch (err) {
      fail("Clear failed", err);
    }
  };

  const onCreateAK = async () => {
    try {
      await createAK.mutateAsync({ persistent });
      toast({ title: "AK created", variant: "success" });
      readAK();
    } catch (err) {
      fail("Create AK failed", err);
    }
  };

  const currentAK = getAK.data;
  const onDeleteAK = async () => {
    if (!currentAK) return;
    try {
      await deleteAK.mutateAsync({ handle: currentAK.handle });
      toast({ title: "AK deleted", variant: "success" });
      readAK();
    } catch (err) {
      fail("Delete AK failed", err);
    }
  };

  const tpmCaps = getCapabilities.data;
  const platform = getPlatformAttributes.data;

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">TPM Admin</h1>
          <p className="text-muted-foreground">
            Read the TPM&apos;s capabilities and platform attributes, provision or clear it, and manage its attestation key
          </p>
        </div>
        <Gated op={TPM_CAPS_OP}>
          <Button variant="outline" onClick={refresh}>
            Refresh
          </Button>
        </Gated>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Capabilities</CardTitle>
          <CardDescription>Algorithms, commands and ECC curves (TPM2_GetCapability)</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {getCapabilities.error && (
            <p data-testid="capabilities-error" className="text-sm text-destructive">
              {failureMessage(getCapabilities.error)}
            </p>
          )}
          {getCapabilities.isLoading && <Loader2 className="h-4 w-4 animate-spin" />}
          {tpmCaps && (
            <>
              <NameList title="Algorithms" names={tpmCaps.algorithms} />
              <NameList title="Commands" names={tpmCaps.commands} />
              <NameList title="ECC curves" names={tpmCaps.eccCurves} />
            </>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Platform</CardTitle>
          <CardDescription>The TPM device and the platform&apos;s key handles</CardDescription>
        </CardHeader>
        <CardContent>
          {getPlatformAttributes.error && (
            <p data-testid="platform-error" className="text-sm text-destructive">
              {failureMessage(getPlatformAttributes.error)}
            </p>
          )}
          {platform && (
            <dl className="grid grid-cols-2 gap-2 text-sm">
              <dt className="font-medium">Device</dt>
              <dd>{platform.device ?? "-"}</dd>
              <dt className="font-medium">Manufacturer</dt>
              <dd>{platform.manufacturer ?? "-"}</dd>
              <dt className="font-medium">FIPS</dt>
              <dd data-testid="platform-fips">{yesNo(platform.isFips)}</dd>
              <dt className="font-medium">Simulator</dt>
              <dd>{yesNo(platform.isSimulator)}</dd>
              <dt className="font-medium">Can seal</dt>
              <dd>{yesNo(platform.canSeal)}</dd>
              <dt className="font-medium">PCRs extended</dt>
              <dd>{yesNo(platform.pcrExtended)}</dd>
              <dt className="font-medium">EK handle</dt>
              <dd>{handleHex(platform.ek?.handle)}</dd>
              <dt className="font-medium">SRK handle</dt>
              <dd>{handleHex(platform.srk?.handle)}</dd>
            </dl>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Provision and Clear</CardTitle>
          <CardDescription>Create the platform keys, or clear the owner hierarchy</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-4 text-sm">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={createEk} onChange={(e) => setCreateEk(e.target.checked)} />
              Create EK
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={createSrk} onChange={(e) => setCreateSrk(e.target.checked)} />
              Create SRK
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={createAk} onChange={(e) => setCreateAk(e.target.checked)} />
              Create AK
            </label>
          </div>
          <div className="space-y-2">
            <Label htmlFor="owner-password">Owner password</Label>
            <Input
              id="owner-password"
              type="password"
              value={ownerPassword}
              onChange={(e) => setOwnerPassword(e.target.value)}
            />
          </div>
          <div className="flex gap-2">
            <Gated op={PROVISION_OP}>
              <Button onClick={onProvision} disabled={provision.isLoading}>
                {provision.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Provision
              </Button>
            </Gated>
            <Gated op={CLEAR_OP}>
              <Button variant="destructive" onClick={onClear} disabled={clear.isLoading}>
                {clear.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Clear
              </Button>
            </Gated>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Attestation Key</CardTitle>
          <CardDescription>The platform AK: create a new one or delete it by its handle</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {getAK.error && (
            <p data-testid="ak-error" className="text-sm text-destructive">
              {failureMessage(getAK.error)}
            </p>
          )}
          {currentAK && (
            <dl className="grid grid-cols-2 gap-2 text-sm">
              <dt className="font-medium">Handle</dt>
              <dd data-testid="ak-handle">{handleHex(currentAK.handle)}</dd>
              <dt className="font-medium">Algorithm</dt>
              <dd>{currentAK.algorithm}</dd>
            </dl>
          )}
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={persistent} onChange={(e) => setPersistent(e.target.checked)} />
            Persistent
          </label>
          <div className="flex gap-2">
            <Gated op={CREATE_AK_OP}>
              <Button onClick={onCreateAK} disabled={createAK.isLoading}>
                {createAK.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Create AK
              </Button>
            </Gated>
            <Gated op={DELETE_AK_OP}>
              <Button variant="destructive" onClick={onDeleteAK} disabled={!currentAK || deleteAK.isLoading}>
                {deleteAK.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Delete AK
              </Button>
            </Gated>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
