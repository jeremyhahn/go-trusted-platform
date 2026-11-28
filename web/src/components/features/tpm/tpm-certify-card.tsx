'use client';

/**
 * TPMCertifyCard: asks the TPM to certify, under its IAK, that a key at a
 * persistent handle is resident (TPMService.Certify, POST /v1/tpm/certify,
 * #2068) and shows the signed result. A refusal is shown verbatim.
 */

import { useState } from 'react';
import { Gated } from '@/components/features/capabilities/gated';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { useTPMCertify, type TPMCertifyResult } from '@/hooks/use-tpm-certify';
import { base64ToHex, textToBase64 } from '@/hooks/use-tpm-ops';

const PERSISTENT_MIN = 0x81000000;
const PERSISTENT_MAX = 0x81ffffff;

/** "0x81000001" or "2164260865" -> the number when it is in 0x81000000-0x81FFFFFF; anything else (blank included) -> NaN. */
export function parsePersistentHandle(text: string): number {
  const s = text.trim();
  let n = NaN;
  if (/^0x[0-9a-f]+$/i.test(s)) {
    n = parseInt(s.slice(2), 16);
  } else if (/^[0-9]+$/.test(s)) {
    n = Number(s);
  }
  return n >= PERSISTENT_MIN && n <= PERSISTENT_MAX ? n : NaN;
}

/** Hex of base64 bytes, cut to the first 64 characters. */
function shortHex(b64?: string): string {
  const hex = b64 ? base64ToHex(b64) : '';
  return hex.length > 64 ? `${hex.slice(0, 64)}…` : hex;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function TPMCertifyCard() {
  const { certify, deleteAK } = useTPMCertify();
  const { toast } = useToast();
  const [handleText, setHandleText] = useState('');
  const [password, setPassword] = useState('');
  const [nonceText, setNonceText] = useState('');
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<TPMCertifyResult | null>(null);
  const [evictHandle, setEvictHandle] = useState<number | null>(null);

  const readHandle = (): number | null => {
    const handle = parsePersistentHandle(handleText);
    if (Number.isNaN(handle)) {
      toast({
        title: 'Invalid handle',
        description: 'a persistent handle is 0x81000000-0x81FFFFFF',
        variant: 'destructive',
      });
      return null;
    }
    return handle;
  };

  const handleCertify = async () => {
    const keyHandle = readHandle();
    if (keyHandle === null) return;
    setBusy(true);
    try {
      const res = await certify({
        keyHandle,
        keyPassword: password || undefined,
        nonce: nonceText ? textToBase64(nonceText) : undefined,
      });
      if (res.success && res.data) {
        setResult(res.data);
        toast({
          title: 'Key certified',
          description: `signed under ${res.data.signatureAlgorithm ?? 'the IAK'}`,
          variant: 'success',
        });
      } else {
        setResult(null);
        // The server's refusal rides in the title: the toast's one line says
        // why (tpm-keys.spec.ts reads it from the "Certify failed" text).
        toast({
          title: `Certify failed: ${res.error?.message || 'the TPM did not certify the key'}`,
          variant: 'destructive',
        });
      }
    } catch (err) {
      setResult(null);
      toast({ title: `Certify failed: ${errorMessage(err)}`, variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  const openEvict = () => {
    const handle = readHandle();
    if (handle !== null) setEvictHandle(handle);
  };

  const handleEvict = async () => {
    const handle = evictHandle;
    setEvictHandle(null);
    if (handle === null) return;
    setBusy(true);
    try {
      const res = await deleteAK({ handle });
      if (res.success) {
        toast({
          title: 'AK evicted',
          description: res.data?.status?.message ?? 'done',
          variant: 'success',
        });
      } else {
        toast({
          title: 'Evict AK refused',
          description: res.error?.message || 'the TPM did not evict the AK',
          variant: 'destructive',
        });
      }
    } catch (err) {
      toast({ title: 'Evict AK refused', description: errorMessage(err), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card data-testid="tpm-certify-card">
      <CardHeader>
        <CardTitle>Certify a key</CardTitle>
        <CardDescription>
          The TPM signs, under its IAK, that a key at a persistent handle is resident.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-3">
          <div className="space-y-1">
            <Label htmlFor="tpm-certify-handle">Key handle</Label>
            <Input
              id="tpm-certify-handle"
              aria-label="Key handle"
              placeholder="0x81000001"
              value={handleText}
              onChange={(e) => setHandleText(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="tpm-certify-password">Key password</Label>
            <Input
              id="tpm-certify-password"
              aria-label="Key password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="tpm-certify-nonce">Nonce (text)</Label>
            <Input
              id="tpm-certify-nonce"
              aria-label="Nonce (text)"
              value={nonceText}
              onChange={(e) => setNonceText(e.target.value)}
            />
          </div>
        </div>
        <Gated op="POST /api/v1/tpm/certify">
          <Button onClick={handleCertify} disabled={busy}>
            Certify
          </Button>
        </Gated>

        {result && (
          <dl data-testid="tpm-certify-result" className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-muted-foreground">Signature algorithm</dt>
            <dd>{result.signatureAlgorithm ?? '-'}</dd>
            <dt className="text-muted-foreground">Nonce</dt>
            <dd className="font-mono break-all">{result.nonce ? base64ToHex(result.nonce) : '-'}</dd>
            <dt className="text-muted-foreground">Certify info</dt>
            <dd className="font-mono break-all">{shortHex(result.certifyInfo) || '-'}</dd>
            <dt className="text-muted-foreground">Signature</dt>
            <dd className="font-mono break-all">{shortHex(result.signature) || '-'}</dd>
          </dl>
        )}

        <section className="space-y-2 border-t pt-4" aria-label="Attestation key">
          <h3 className="text-sm font-medium">Attestation key</h3>
          <p className="text-sm text-muted-foreground">
            The IAK is the device identity; the server refuses to evict it.
          </p>
          <Gated op="DELETE /api/v1/tpm/ak">
            <Button variant="outline" onClick={openEvict} disabled={busy}>
              Evict AK
            </Button>
          </Gated>
        </section>
      </CardContent>

      <Dialog
        open={evictHandle !== null}
        onOpenChange={(open) => {
          if (!open) setEvictHandle(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Evict the AK?</DialogTitle>
            <DialogDescription>
              The attestation key at {evictHandle !== null ? `0x${evictHandle.toString(16)}` : ''} is
              removed from the TPM.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEvictHandle(null)}>
              Cancel
            </Button>
            <Button variant="destructive" onClick={handleEvict}>
              Evict
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
