"use client";

/**
 * Device lookup page (#2049, DeviceService slice 4)
 *
 * - CountDevices / CountProfiles: the counts row
 * - FindDeviceBySerial + FindProfileBySerial: "Find by serial"
 * - FindProfileByMACAddress: "Find profile by MAC"
 * - FindMatchingProfile: "Match profile" (MAC, serial, model)
 * - FindConfigForDevice / AssignProfileToDevice / UnassignProfileFromDevice:
 *   the "Device config" card (assign and unassign behind a confirm)
 *
 * Every read and control is gated on the server's capabilities listing: a
 * read whose op is off is not fetched, and its control is disabled with the
 * server's reason as its title.
 */
import * as React from "react";
import Link from "next/link";
import type { ApiResponse, Device, DeviceProfile } from "trusted-platform-sdk";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Label } from "@/components/ui/label";
import { Loader2 } from "lucide-react";
import { Gated } from "@/components/features/capabilities/gated";
import { useCapabilities } from "@/hooks/use-capabilities";
import { useDevice } from "@/hooks";
import { useToast } from "@/hooks/use-toast";

const OP_COUNT_DEVICES = "GET /api/v1/devices/count";
const OP_COUNT_PROFILES = "GET /api/v1/device/profiles/count";
const OP_DEVICE_SERIAL = "GET /api/v1/devices/serial/{serial}";
const OP_PROFILE_SERIAL = "GET /api/v1/device/profiles/serial/{serial}";
const OP_PROFILE_MAC = "GET /api/v1/device/profiles/mac/{mac}";
const OP_PROFILE_MATCH = "POST /api/v1/device/profiles/match";
const FIND_CONFIG_OP = "GET /api/v1/device/profiles/find-config";
const ASSIGN_OP = "POST /api/v1/device/profiles/{id:[0-9]+}/assign";
const UNASSIGN_OP = "POST /api/v1/device/profiles/{id:[0-9]+}/unassign";

/** One lookup's outcome: what the server found, or why it found nothing. */
type Lookup<T> =
  | { state: "found"; value: T }
  | { state: "not-found" }
  | { state: "failed"; message: string };

function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err !== null && typeof err === "object" && typeof (err as { message?: unknown }).message === "string") {
    return (err as { message: string }).message;
  }
  return String(err);
}

/**
 * settle turns an SDK answer into a Lookup. The handlers return the device
 * or profile itself as the payload; the SDK types wrap it under key, so both
 * shapes are read.
 */
async function settle<T>(call: Promise<ApiResponse<unknown>>, key: "device" | "profile"): Promise<Lookup<T>> {
  try {
    const resp = await call;
    if (!resp.success) {
      const status = (resp.error as { status?: number; code?: number } | undefined)?.status;
      const message = resp.error?.message ?? "request failed";
      if (status === 404 || /not found/i.test(message)) return { state: "not-found" };
      return { state: "failed", message };
    }
    const data = resp.data as Record<string, unknown> | undefined;
    const value = (data && typeof data[key] === "object" ? data[key] : data) as T | undefined;
    if (!value || typeof value !== "object") return { state: "not-found" };
    return { state: "found", value };
  } catch (err) {
    const message = errorMessage(err);
    if (/not found|404/i.test(message)) return { state: "not-found" };
    return { state: "failed", message };
  }
}

/**
 * bindingConflict returns why Assign must not bind sent to profile, or
 * undefined. FindConfigForDevice can prefix-match a profile already bound to
 * another device; Assign would overwrite its identifiers but keep that
 * device's EK certificate (pkg/device AssignToDeviceWithEK), so the new device
 * would be refused config delivery. Such a profile must be unassigned first.
 */
function bindingConflict(
  profile: DeviceProfile,
  sent: { ekSerial: string; macAddress: string },
): string | undefined {
  const ek = profile.ek_serial ?? "";
  const mac = profile.mac_address ?? "";
  const bound = profile.assigned === true || ek !== "" || mac !== "";
  if (!bound) return undefined;
  // Only the identifiers the lookup supplied can conflict: the server keeps
  // the ones Assign omits (AssignToDeviceWithEK) and matches both
  // case-insensitively (strings.EqualFold in the profile DAO).
  const ekDiffers = sent.ekSerial !== "" && ek !== "" && ek.toLowerCase() !== sent.ekSerial.toLowerCase();
  const macDiffers = sent.macAddress !== "" && mac !== "" && mac.toLowerCase() !== sent.macAddress.toLowerCase();
  if (!ekDiffers && !macDiffers) return undefined;
  const held = [ek && `EK serial ${ek}`, mac && `MAC ${mac}`].filter(Boolean).join(", ");
  return `Profile "${profile.name}" is bound to another device (${held}): Unassign it first`;
}

function LookupResult<T>({
  testId,
  lookup,
  render,
}: {
  testId: string;
  lookup: Lookup<T> | undefined;
  render: (value: T) => React.ReactNode;
}) {
  if (!lookup) return null;
  return (
    <div data-testid={testId} className="text-sm">
      {lookup.state === "found" && render(lookup.value)}
      {lookup.state === "not-found" && <span className="text-muted-foreground">not found</span>}
      {lookup.state === "failed" && <span className="text-destructive">{lookup.message}</span>}
    </div>
  );
}

function DeviceLine({ device }: { device: Device }) {
  return (
    <span>
      Device{" "}
      <Link href={`/devices/${encodeURIComponent(device.id)}`} className="font-mono underline">
        {device.id}
      </Link>
      {device.model ? ` (${device.model})` : null}
    </span>
  );
}

function ProfileLine({ profile, testId }: { profile: DeviceProfile; testId: string }) {
  return (
    <span>
      Profile{" "}
      <span data-testid={testId} className="font-medium">
        {profile.name}
      </span>
    </span>
  );
}

function useCount(op: string, read: () => Promise<ApiResponse<{ count: number }>>) {
  const { capability } = useCapabilities();
  const answer = capability(op);
  const [count, setCount] = React.useState<number | undefined>(undefined);
  const [error, setError] = React.useState<string | undefined>(undefined);

  React.useEffect(() => {
    if (!answer.enabled) return;
    let live = true;
    read()
      .then((resp) => {
        if (!live) return;
        if (resp.success && resp.data) setCount(resp.data.count);
        else setError(resp.error?.message ?? "request failed");
      })
      .catch((err: unknown) => {
        if (live) setError(errorMessage(err));
      });
    return () => {
      live = false;
    };
    // read is a fresh closure each render; the op's answer drives the read.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [answer.enabled]);

  return { answer, count, error };
}

function CountCard({
  title,
  testId,
  state,
}: {
  title: string;
  testId: string;
  state: ReturnType<typeof useCount>;
}) {
  const { answer, count, error } = state;
  let shown: string;
  if (!answer.enabled) shown = "—";
  else if (error) shown = error;
  else if (count === undefined) shown = "…";
  else shown = String(count);
  return (
    <Card>
      <CardHeader className="pb-2">
        <CardDescription>{title}</CardDescription>
        <CardTitle
          className="text-2xl"
          data-testid={testId}
          title={answer.enabled ? undefined : answer.reason}
        >
          {shown}
        </CardTitle>
      </CardHeader>
    </Card>
  );
}

export default function DeviceLookupPage() {
  const device = useDevice();

  const devicesCount = useCount(OP_COUNT_DEVICES, () => device.countDevices());
  const profilesCount = useCount(OP_COUNT_PROFILES, () => device.countProfiles());

  const [serial, setSerial] = React.useState("");
  const [serialBusy, setSerialBusy] = React.useState(false);
  const [serialDevice, setSerialDevice] = React.useState<Lookup<Device>>();
  const [serialProfile, setSerialProfile] = React.useState<Lookup<DeviceProfile>>();

  const [mac, setMac] = React.useState("");
  const [macBusy, setMacBusy] = React.useState(false);
  const [macProfile, setMacProfile] = React.useState<Lookup<DeviceProfile>>();

  const [matchMac, setMatchMac] = React.useState("");
  const [matchSerial, setMatchSerial] = React.useState("");
  const [matchModel, setMatchModel] = React.useState("");
  const [matchBusy, setMatchBusy] = React.useState(false);
  const [matchProfile, setMatchProfile] = React.useState<Lookup<DeviceProfile>>();

  const [configEk, setConfigEk] = React.useState("");
  const [configMac, setConfigMac] = React.useState("");
  const [configBusy, setConfigBusy] = React.useState(false);
  const [configProfile, setConfigProfile] = React.useState<Lookup<DeviceProfile>>();
  // The identifiers configProfile was found for: Assign sends these, never the
  // inputs, so a profile found for one device is not bound to another.
  const [configFor, setConfigFor] = React.useState<{ ekSerial: string; macAddress: string }>();
  // Bumped by every Find config and every identifier edit; a reply whose
  // generation is no longer current answers superseded identifiers and is dropped.
  const configGeneration = React.useRef(0);
  // Assignment inputs, not lookup identifiers: editing them keeps the found
  // profile. Config delivery needs a prestaged EK certificate; the server
  // derives it from a registered device ID or takes it as PEM.
  const [assignDeviceId, setAssignDeviceId] = React.useState("");
  const [assignEkCert, setAssignEkCert] = React.useState("");

  const onConfigInput = (set: (value: string) => void) => (e: React.ChangeEvent<HTMLInputElement>) => {
    set(e.target.value);
    configGeneration.current += 1;
    setConfigProfile(undefined);
    setConfigFor(undefined);
  };

  const { capability } = useCapabilities();
  const { toast } = useToast();

  const onFindSerial = async () => {
    const value = serial.trim();
    if (!value) return;
    setSerialBusy(true);
    const [d, p] = await Promise.all([
      capability(OP_DEVICE_SERIAL).enabled
        ? settle<Device>(device.findDeviceBySerial(value), "device")
        : Promise.resolve(undefined),
      capability(OP_PROFILE_SERIAL).enabled
        ? settle<DeviceProfile>(device.findProfileBySerial(value), "profile")
        : Promise.resolve(undefined),
    ]);
    setSerialDevice(d);
    setSerialProfile(p);
    setSerialBusy(false);
  };

  const onFindMac = async () => {
    const value = mac.trim();
    if (!value) return;
    setMacBusy(true);
    setMacProfile(await settle<DeviceProfile>(device.findProfileByMACAddress(value), "profile"));
    setMacBusy(false);
  };

  const onMatch = async () => {
    setMatchBusy(true);
    setMatchProfile(
      await settle<DeviceProfile>(
        device.findMatchingProfile({
          macAddress: matchMac.trim() || undefined,
          serial: matchSerial.trim() || undefined,
          model: matchModel.trim() || undefined,
        }),
        "profile",
      ),
    );
    setMatchBusy(false);
  };

  const onFindConfig = async () => {
    if (!capability(FIND_CONFIG_OP).enabled) return;
    const ekSerial = configEk.trim();
    const macAddress = configMac.trim();
    if (!ekSerial && !macAddress) return;
    const generation = ++configGeneration.current;
    setConfigBusy(true);
    setConfigProfile(undefined);
    setConfigFor(undefined);
    const found = await settle<DeviceProfile>(
      device.findConfigForDevice({ ekSerial: ekSerial || undefined, macAddress: macAddress || undefined }),
      "profile",
    );
    setConfigBusy(false);
    if (generation !== configGeneration.current) return;
    setConfigProfile(found);
    setConfigFor({ ekSerial, macAddress });
  };

  const configCurrent =
    configFor !== undefined && configFor.ekSerial === configEk.trim() && configFor.macAddress === configMac.trim();
  const foundConfig = configCurrent && configProfile?.state === "found" ? configProfile.value : undefined;
  // The server emits uint64 profile ids as decimal strings (pkg/device/wire_id.go);
  // Number() would round one above 2^53 to another profile's id.
  const configId = foundConfig?.id;
  // A found profile bound to another device is never re-bound by Assign.
  const configConflict = foundConfig && configFor ? bindingConflict(foundConfig, configFor) : undefined;

  // Config delivery refuses a profile with no prestaged EK certificate
  // (verifyEKBinding): unless the found profile carries one, Assign needs a
  // registered device ID or the certificate itself.
  const configNeedsEk =
    foundConfig !== undefined && !foundConfig.ek_cert && !/^[0-9]+$/.test(assignDeviceId.trim()) && !assignEkCert.trim();

  const onAssign = async () => {
    if (!foundConfig || !configFor || configId === undefined || !/^[0-9]+$/.test(configId)) return;
    if (configConflict || configNeedsEk) return;
    if (!window.confirm(`Assign profile "${foundConfig.name}" to this device?`)) return;
    setConfigBusy(true);
    try {
      const resp = await device.assignProfileToDevice({
        profileId: configId,
        // A profile already bound to an EK serial asserts it, so the server
        // refuses a device ID whose own EK certificate names other hardware.
        ekSerial: configFor.ekSerial || foundConfig.ek_serial || undefined,
        macAddress: configFor.macAddress || undefined,
        deviceId: assignDeviceId.trim() || undefined,
        ekCert: assignEkCert.trim() || undefined,
      });
      if (resp.success) {
        const data = resp.data as Record<string, unknown> | undefined;
        const answered = data && typeof data.profile === "object" ? data.profile : data;
        const hasCert =
          !!answered && typeof answered === "object" && !!(answered as DeviceProfile).ek_cert;
        if (hasCert) toast({ title: "Profile assigned", description: foundConfig.name, variant: "success" });
        else
          toast({
            title: "Profile assigned without an EK certificate",
            description: `${foundConfig.name}: config delivery will refuse this device`,
            variant: "destructive",
          });
      } else toast({ title: "Error assigning profile", description: resp.error?.message ?? "request failed", variant: "destructive" });
    } catch (err) {
      toast({ title: "Error assigning profile", description: errorMessage(err), variant: "destructive" });
    }
    setConfigBusy(false);
  };

  const onUnassign = async () => {
    if (!foundConfig || configId === undefined || !/^[0-9]+$/.test(configId)) return;
    if (!window.confirm(`Unassign profile "${foundConfig.name}" from its device?`)) return;
    const generation = configGeneration.current;
    setConfigBusy(true);
    try {
      const resp = await device.unassignProfileFromDevice(configId);
      if (resp.success) {
        // The server answers the unassigned profile; keep it as the found one
        // (the lookup identifiers stay) so Assign can bind it without another
        // Find config, which a profile with no match rules would not answer.
        // A reply for identifiers the operator has since edited is dropped.
        if (generation === configGeneration.current) {
          const data = resp.data as Record<string, unknown> | undefined;
          const unassigned = data && typeof data.profile === "object" ? data.profile : data;
          setConfigProfile({
            state: "found",
            value:
              unassigned && typeof unassigned === "object"
                ? (unassigned as DeviceProfile)
                : { ...foundConfig, assigned: false, ek_serial: "", mac_address: "" },
          });
        }
        toast({ title: "Profile unassigned", description: foundConfig.name, variant: "success" });
      } else toast({ title: "Error unassigning profile", description: resp.error?.message ?? "request failed", variant: "destructive" });
    } catch (err) {
      toast({ title: "Error unassigning profile", description: errorMessage(err), variant: "destructive" });
    }
    setConfigBusy(false);
  };

  const busy = serialBusy || macBusy || matchBusy || configBusy;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight">Device Lookup</h1>
        <p className="text-muted-foreground">
          Count devices and profiles, find them by serial or MAC address, and match a profile
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <CountCard title="Devices" testId="device-count" state={devicesCount} />
        <CountCard title="Profiles" testId="profile-count" state={profilesCount} />
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Find by serial</CardTitle>
          <CardDescription>The device and the profile for a serial number</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="lookup-serial">Serial number</Label>
            <Input id="lookup-serial" value={serial} onChange={(e) => setSerial(e.target.value)} />
          </div>
          <Gated op={OP_DEVICE_SERIAL}>
            <Button onClick={onFindSerial} disabled={!serial.trim() || serialBusy}>
              {serialBusy && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Find by serial
            </Button>
          </Gated>
          <LookupResult
            testId="serial-device-result"
            lookup={serialDevice}
            render={(d) => <DeviceLine device={d} />}
          />
          <LookupResult
            testId="serial-profile-result"
            lookup={serialProfile}
            render={(p) => <ProfileLine profile={p} testId="serial-profile-name" />}
          />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Find profile by MAC</CardTitle>
          <CardDescription>The profile for a MAC address</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="lookup-mac">MAC address</Label>
            <Input id="lookup-mac" value={mac} onChange={(e) => setMac(e.target.value)} />
          </div>
          <Gated op={OP_PROFILE_MAC}>
            <Button onClick={onFindMac} disabled={!mac.trim() || macBusy}>
              {macBusy && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Find by MAC
            </Button>
          </Gated>
          <LookupResult
            testId="mac-profile-result"
            lookup={macProfile}
            render={(p) => <ProfileLine profile={p} testId="mac-profile-name" />}
          />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Match profile</CardTitle>
          <CardDescription>The profile the server assigns to a MAC address, serial and model</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-4 md:grid-cols-3">
            <div className="space-y-2">
              <Label htmlFor="match-mac">Match MAC address</Label>
              <Input id="match-mac" value={matchMac} onChange={(e) => setMatchMac(e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="match-serial">Match serial number</Label>
              <Input id="match-serial" value={matchSerial} onChange={(e) => setMatchSerial(e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="match-model">Model</Label>
              <Input id="match-model" value={matchModel} onChange={(e) => setMatchModel(e.target.value)} />
            </div>
          </div>
          <Gated op={OP_PROFILE_MATCH}>
            <Button
              onClick={onMatch}
              disabled={(!matchMac.trim() && !matchSerial.trim() && !matchModel.trim()) || matchBusy}
            >
              {matchBusy && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Match profile
            </Button>
          </Gated>
          <LookupResult
            testId="match-profile-result"
            lookup={matchProfile}
            render={(p) => <ProfileLine profile={p} testId="match-profile-name" />}
          />
        </CardContent>
      </Card>

      <Card data-testid="device-config-card">
        <CardHeader>
          <CardTitle>Device config</CardTitle>
          <CardDescription>
            The config profile for a device&apos;s EK serial or MAC address, and its assignment
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="config-ek">EK serial</Label>
              <Input id="config-ek" value={configEk} onChange={onConfigInput(setConfigEk)} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="config-mac">Config MAC address</Label>
              <Input id="config-mac" value={configMac} onChange={onConfigInput(setConfigMac)} />
            </div>
          </div>
          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="config-device-id">Device ID</Label>
              <Input id="config-device-id" value={assignDeviceId} onChange={(e) => setAssignDeviceId(e.target.value)} />
            </div>
            <div className="space-y-2">
              <Label htmlFor="config-ek-cert">EK certificate (PEM)</Label>
              <Textarea id="config-ek-cert" value={assignEkCert} onChange={(e) => setAssignEkCert(e.target.value)} />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Gated op={FIND_CONFIG_OP}>
              <Button onClick={onFindConfig} disabled={(!configEk.trim() && !configMac.trim()) || configBusy}>
                {configBusy && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                Find config
              </Button>
            </Gated>
            <Gated op={ASSIGN_OP}>
              <Button
                variant="outline"
                onClick={onAssign}
                disabled={!foundConfig || !!configConflict || configNeedsEk || configBusy}
              >
                Assign
              </Button>
            </Gated>
            <Gated op={UNASSIGN_OP}>
              <Button variant="outline" onClick={onUnassign} disabled={!foundConfig || configBusy}>
                Unassign
              </Button>
            </Gated>
          </div>
          {configNeedsEk && (
            <p data-testid="device-config-needs-ek" className="text-sm text-muted-foreground">
              Config delivery needs the device&apos;s EK certificate: give a registered device ID or its EK certificate
              (PEM)
            </p>
          )}
          {configConflict && (
            <p data-testid="device-config-conflict" className="text-sm text-destructive">
              {configConflict}
            </p>
          )}
          <LookupResult
            testId="device-config-result"
            lookup={configCurrent ? configProfile : undefined}
            render={(p) => <ProfileLine profile={p} testId="device-config-profile-name" />}
          />
        </CardContent>
      </Card>

      {busy && <span data-testid="lookup-loading" className="sr-only">Loading</span>}
    </div>
  );
}
