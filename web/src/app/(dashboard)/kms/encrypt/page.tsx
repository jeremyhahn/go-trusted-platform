"use client";

/**
 * KMS Crypto Tools Page (#2057)
 *
 * One card per KMS crypto route the server serves: backend status, hash,
 * random bytes, HMAC compute and verify, data key, wrapped data key and
 * the versions of a named key.
 * Every control is gated on the server's capabilities listing, and the
 * status read is skipped when the server does not offer it.
 *
 * Rewrap and BatchEncrypt/BatchDecrypt have no REST route, so the page has
 * no control for them.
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
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Loader2 } from "lucide-react";
import { Gated } from "@/components/features/capabilities/gated";
import {
  base64ToHex,
  textToBase64,
  useApi,
  useCapabilities,
  useKMS,
  useMutation,
  useToast,
} from "@/hooks";
import type {
  GenerateDataKeyRequest,
  GenerateRandomRequest,
  GenerateWrappedDataKeyRequest,
  GetKeyVersionsRequest,
  HashAlgorithm,
  HashRequest,
  HMACRequest,
  VerifyHMACRequest,
} from "trusted-platform-sdk";

const STATUS_OP = "GET /api/v1/kms/backend/status";
const HASH_OP = "POST /api/v1/kms/hash";
const RANDOM_OP = "POST /api/v1/kms/random";
const HMAC_OP = "POST /api/v1/kms/hmac/{name}";
const VERIFY_OP = "POST /api/v1/kms/hmac/{name}/verify";
// The pinned go-quicbaas (v0.12.0-alpha) keys each MAC with a fresh random
// data key (go-quicbaas#1782), so a verify of a MAC it just computed answers
// Invalid. HMAC compute and verify stay withheld until the pin bump (#906,
// #937) adopts the fix; drop this and re-gate both buttons then, and restore
// with it the page.test.tsx HMAC tests this withholding removed: 'computes and
// verifies an HMAC through /kms/hmac/{name}' and the stale-verdict pair 'hides
// the HMAC verdict once an input changes' and 'never marks new inputs with a
// late verdict for old ones' (and Compute/Verify HMAC in the capability loop).
const HMAC_WITHHELD = "HMAC waits on the go-quicbaas pin bump (#906)";
const DATA_KEY_OP = "POST /api/v1/kms/data-keys";
const WRAPPED_OP = "POST /api/v1/kms/data-keys/wrapped";
const VERSIONS_OP = "GET /api/v1/kms/keys/{name}/versions";

// The REST hash handler honours SHA384 and SHA512 and treats every other
// name as SHA256, so the page offers only the three it applies.
const HASH_ALGORITHMS: HashAlgorithm[] = [
  "SHA256",
  "SHA384",
  "SHA512",
];

/**
 * failureMessage reads the server's reason from a refused call:
 * useMutation rejects with a MutationError object, not an Error.
 */
function failureMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (err !== null && typeof err === "object" && typeof (err as { message?: unknown }).message === "string") {
    return (err as { message: string }).message;
  }
  return String(err);
}

export default function KMSCryptoToolsPage() {
  const { toast } = useToast();
  const kms = useKMS();
  const { capability } = useCapabilities();
  const statusEnabled = capability(STATUS_OP).enabled;

  const status = useApi(() => kms.getBackendStatus(), [kms], { enabled: statusEnabled });
  const hash = useMutation((req: HashRequest) => kms.hash(req));
  const random = useMutation((req: GenerateRandomRequest) => kms.generateRandom(req));
  const hmac = useMutation((req: HMACRequest) => kms.hmac(req));
  const verify = useMutation((req: VerifyHMACRequest) => kms.verifyHMAC(req));
  const dataKey = useMutation((req: GenerateDataKeyRequest) => kms.generateDataKey(req));
  const wrapped = useMutation((req: GenerateWrappedDataKeyRequest) => kms.generateWrappedDataKey(req));
  const versions = useMutation((req: GetKeyVersionsRequest) => kms.getKeyVersions(req));

  const [hashData, setHashData] = React.useState("");
  const [hashAlgorithm, setHashAlgorithm] = React.useState<HashAlgorithm>("SHA256");
  const [numBytes, setNumBytes] = React.useState("32");
  const [hmacKey, setHmacKey] = React.useState("");
  const [hmacMessage, setHmacMessage] = React.useState("");
  const [hmacValue, setHmacValue] = React.useState("");
  // The verdict keeps the inputs it was computed for, so an edit hides it
  // and a late answer for old inputs never marks new inputs valid.
  const [verdict, setVerdict] = React.useState<{ valid: boolean; inputs: string } | undefined>(undefined);
  const hmacInputs = [hmacKey.trim(), hmacMessage, hmacValue.trim()].join("\u0000");
  const shownVerdict = verdict !== undefined && verdict.inputs === hmacInputs ? verdict.valid : undefined;
  const [kekName, setKekName] = React.useState("");
  const [wrappingKeyName, setWrappingKeyName] = React.useState("");
  // Generated keys keep the key name they were generated under: a new
  // attempt or a refusal drops them, and an edit of the name hides them.
  const [dataKeyResult, setDataKeyResult] = React.useState<
    { keyId: string; plaintextKey: string; encryptedKey: string } | undefined
  >(undefined);
  const [wrappedResult, setWrappedResult] = React.useState<{ keyId: string; wrappedKey: string } | undefined>(
    undefined,
  );
  const shownDataKey = dataKeyResult?.keyId === kekName.trim() ? dataKeyResult : undefined;
  // The digest and the version listing keep the inputs they were computed
  // for, so an edit hides them, a refusal clears them and a late answer for
  // old inputs is never shown under new ones.
  const [hashResult, setHashResult] = React.useState<{ inputs: string; digest: string } | undefined>(undefined);
  const hashInputs = [hashAlgorithm, hashData].join("\u0000");
  const shownHash = hashResult?.inputs === hashInputs ? hashResult : undefined;
  const [versionsResult, setVersionsResult] = React.useState<
    { keyId: string; versions: NonNullable<typeof versions.data>["versions"] } | undefined
  >(undefined);
  const shownWrapped = wrappedResult?.keyId === wrappingKeyName.trim() ? wrappedResult : undefined;
  const [versionsKey, setVersionsKey] = React.useState("");
  const shownVersions = versionsResult?.keyId === versionsKey.trim() ? versionsResult : undefined;

  const run = async <T,>(title: string, call: () => Promise<T>): Promise<T | undefined> => {
    try {
      return await call();
    } catch (err) {
      toast({ title, description: failureMessage(err), variant: "destructive" });
      return undefined;
    }
  };

  const onHash = async () => {
    const inputs = hashInputs;
    setHashResult(undefined);
    const resp = await run("Hash failed", () =>
      hash.mutateAsync({ data: textToBase64(hashData), algorithm: hashAlgorithm }),
    );
    if (resp) setHashResult({ inputs, digest: resp.hash });
  };

  const onRandom = () =>
    run("Random failed", () => random.mutateAsync({ numBytes: Number(numBytes) || 0 }));

  const onHMAC = async () => {
    setVerdict(undefined);
    const resp = await run("HMAC failed", () =>
      hmac.mutateAsync({ keyId: hmacKey.trim(), message: textToBase64(hmacMessage) }),
    );
    if (resp) setHmacValue(resp.hmac);
  };

  const onVerify = async () => {
    const inputs = hmacInputs;
    const resp = await run("Verify HMAC failed", () =>
      verify.mutateAsync({
        keyId: hmacKey.trim(),
        message: textToBase64(hmacMessage),
        hmac: hmacValue.trim(),
      }),
    );
    setVerdict(resp ? { valid: resp.valid, inputs } : undefined);
  };

  const onDataKey = async () => {
    const keyId = kekName.trim();
    setDataKeyResult(undefined);
    const resp = await run("Data key failed", () => dataKey.mutateAsync({ keyId }));
    if (resp) setDataKeyResult({ keyId, plaintextKey: resp.plaintextKey, encryptedKey: resp.encryptedKey });
  };

  const onWrapped = async () => {
    const keyId = wrappingKeyName.trim();
    setWrappedResult(undefined);
    const resp = await run("Wrapped data key failed", () => wrapped.mutateAsync({ wrappingKeyId: keyId }));
    if (resp) setWrappedResult({ keyId, wrappedKey: resp.wrappedKey });
  };

  const onVersions = async () => {
    const keyId = versionsKey.trim();
    setVersionsResult(undefined);
    const resp = await run("Key versions failed", () => versions.mutateAsync({ keyId }));
    if (resp) setVersionsResult({ keyId, versions: resp.versions });
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight">Crypto Tools</h1>
        <p className="text-muted-foreground">
          Hash, random bytes, HMAC and data keys from the platform KMS
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Backend Status</CardTitle>
          <CardDescription>The KMS backend this server uses</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {status.data && (
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
              <dt className="font-medium">Backend</dt>
              <dd>{status.data.backendType}</dd>
              <dt className="font-medium">Status</dt>
              <dd>{status.data.backendStatus}</dd>
              {status.data.device && (
                <>
                  <dt className="font-medium">Device</dt>
                  <dd>{status.data.device}</dd>
                </>
              )}
            </dl>
          )}
          {status.error && (
            <p className="text-sm text-destructive">{status.error.message}</p>
          )}
          <Gated op={STATUS_OP}>
            <Button variant="outline" size="sm" onClick={() => void status.refetch()} disabled={status.isFetching}>
              Refresh
            </Button>
          </Gated>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Hash</CardTitle>
          <CardDescription>Digest text with the KMS</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="hash-data">Data to hash</Label>
            <Input id="hash-data" value={hashData} onChange={(e) => setHashData(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="hash-algorithm">Hash algorithm</Label>
            <select
              id="hash-algorithm"
              className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm"
              value={hashAlgorithm}
              onChange={(e) => setHashAlgorithm(e.target.value as HashAlgorithm)}
            >
              {HASH_ALGORITHMS.map((alg) => (
                <option key={alg} value={alg}>
                  {alg}
                </option>
              ))}
            </select>
          </div>
          <Gated op={HASH_OP}>
            <Button onClick={() => void onHash()} disabled={hash.isLoading}>
              {hash.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Hash
            </Button>
          </Gated>
          {shownHash && (
            <code data-testid="hash-digest" className="block text-xs break-all">
              {base64ToHex(shownHash.digest)}
            </code>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Random Bytes</CardTitle>
          <CardDescription>Draw random bytes from the KMS</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="kms-num-bytes">Byte count</Label>
            <Input
              id="kms-num-bytes"
              type="number"
              min={1}
              max={1024}
              value={numBytes}
              onChange={(e) => setNumBytes(e.target.value)}
            />
          </div>
          <Gated op={RANDOM_OP}>
            <Button onClick={() => void onRandom()} disabled={random.isLoading}>
              {random.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Generate Random
            </Button>
          </Gated>
          {random.data && (
            <code data-testid="kms-random-bytes" className="block text-xs break-all">
              {base64ToHex(random.data.randomBytes)}
            </code>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>HMAC</CardTitle>
          <CardDescription>Compute and verify an HMAC with a named KMS key</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="hmac-key">HMAC key name</Label>
            <Input id="hmac-key" value={hmacKey} onChange={(e) => setHmacKey(e.target.value)} />
          </div>
          <div className="space-y-2">
            <Label htmlFor="hmac-message">Message</Label>
            <Input id="hmac-message" value={hmacMessage} onChange={(e) => setHmacMessage(e.target.value)} />
          </div>
          <p data-testid="hmac-withheld" className="text-sm text-muted-foreground">
            {HMAC_WITHHELD}
          </p>
          <Button
            data-capability-op={HMAC_OP}
            onClick={() => void onHMAC()}
            disabled
            title={HMAC_WITHHELD}
          >
            {hmac.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Compute HMAC
          </Button>
          <div className="space-y-2">
            <Label htmlFor="hmac-value">HMAC (base64)</Label>
            <Input id="hmac-value" value={hmacValue} onChange={(e) => setHmacValue(e.target.value)} />
          </div>
          <Button
            data-capability-op={VERIFY_OP}
            variant="outline"
            onClick={() => void onVerify()}
            disabled
            title={HMAC_WITHHELD}
          >
            {verify.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
            Verify HMAC
          </Button>
          {shownVerdict !== undefined && (
            <p data-testid="hmac-verdict" className={shownVerdict ? "text-sm text-green-600" : "text-sm text-destructive"}>
              {shownVerdict ? "Valid" : "Invalid"}
            </p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Data Key</CardTitle>
          <CardDescription>
            Generate a data key, returned in plaintext and encrypted under a key encryption key
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="kek-name">Key encryption key name</Label>
            <Input id="kek-name" value={kekName} onChange={(e) => setKekName(e.target.value)} />
          </div>
          <Gated op={DATA_KEY_OP}>
            <Button onClick={() => void onDataKey()} disabled={!kekName.trim() || dataKey.isLoading}>
              {dataKey.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Generate Data Key
            </Button>
          </Gated>
          {shownDataKey && (
            <div className="space-y-2">
              <div className="space-y-1">
                <p className="text-sm font-medium">Plaintext key (base64)</p>
                <code data-testid="data-key-plaintext" className="block text-xs break-all">
                  {shownDataKey.plaintextKey}
                </code>
              </div>
              <div className="space-y-1">
                <p className="text-sm font-medium">Encrypted key (base64)</p>
                <code data-testid="data-key-encrypted" className="block text-xs break-all">
                  {shownDataKey.encryptedKey}
                </code>
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Wrapped Data Key</CardTitle>
          <CardDescription>Generate a data key returned only wrapped under a wrapping key</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="wrapping-key-name">Wrapping key name</Label>
            <Input
              id="wrapping-key-name"
              value={wrappingKeyName}
              onChange={(e) => setWrappingKeyName(e.target.value)}
            />
          </div>
          <Gated op={WRAPPED_OP}>
            <Button onClick={() => void onWrapped()} disabled={!wrappingKeyName.trim() || wrapped.isLoading}>
              {wrapped.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              Generate Wrapped Key
            </Button>
          </Gated>
          {shownWrapped && (
            <code data-testid="wrapped-key" className="block text-xs break-all">
              {shownWrapped.wrappedKey}
            </code>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Key Versions</CardTitle>
          <CardDescription>The versions of a named KMS key</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="versions-key">Key name</Label>
            <Input id="versions-key" value={versionsKey} onChange={(e) => setVersionsKey(e.target.value)} />
          </div>
          <Gated op={VERSIONS_OP}>
            <Button onClick={() => void onVersions()} disabled={!versionsKey.trim() || versions.isLoading}>
              {versions.isLoading && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
              List Versions
            </Button>
          </Gated>
          {shownVersions && (
            <div data-testid="key-versions">
              {shownVersions.versions.length === 0 ? (
                <p data-testid="key-versions-empty" className="text-sm text-muted-foreground">
                  No versions
                </p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Version</TableHead>
                      <TableHead>Status</TableHead>
                      <TableHead>Algorithm</TableHead>
                      <TableHead>Created</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {shownVersions.versions.map((v) => (
                      <TableRow key={v.version} data-testid="key-version-row">
                        <TableCell>{v.version}</TableCell>
                        <TableCell>{v.status}</TableCell>
                        <TableCell>{v.algorithm}</TableCell>
                        <TableCell>
                          {v.createdAt ? new Date(v.createdAt * 1000).toISOString() : "-"}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
