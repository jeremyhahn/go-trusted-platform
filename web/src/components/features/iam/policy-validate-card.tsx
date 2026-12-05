'use client';

/**
 * PolicyValidateCard — validates an IAM policy spec through the SDK
 * validatePolicy (POST /api/v1/iam/tenants/{tenant}/policies/validate, #2054)
 * and shows the server's verdict and the rule errors it returns.
 */

import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Gated } from '@/components/features/capabilities/gated';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';

export interface PolicyValidateResult {
  valid: boolean;
  errors?: string[];
}

export interface PolicyValidateCardProps {
  specYaml: string;
  validate: (specYaml: string) => Promise<PolicyValidateResult>;
}

/** The server's op the Validate button performs (#2054). */
export const VALIDATE_POLICY_OP = 'POST /api/v1/iam/tenants/{tenant}/policies/validate';

export function PolicyValidateCard({ specYaml, validate }: PolicyValidateCardProps) {
  // The pinned server's GetPolicy omits spec_yaml, so the operator may paste
  // or edit the YAML to validate; the server's copy only seeds the field.
  const [draft, setDraft] = useState(specYaml);
  const [seed, setSeed] = useState(specYaml);
  if (seed !== specYaml) {
    setSeed(specYaml);
    setDraft(specYaml);
  }
  const [pending, setPending] = useState(false);
  // The verdict is kept with the YAML it was given for and shown only while
  // the field still holds that YAML: an edit, even one made while the request
  // was pending, hides it.
  const [outcome, setOutcome] = useState<{
    input: string;
    result?: PolicyValidateResult;
    error?: string;
  } | null>(null);

  const onValidate = async () => {
    const input = draft;
    setPending(true);
    setOutcome(null);
    try {
      setOutcome({ input, result: await validate(input) });
    } catch (err) {
      setOutcome({ input, error: err instanceof Error ? err.message : 'Unknown error' });
    } finally {
      setPending(false);
    }
  };

  const current = outcome !== null && outcome.input === draft ? outcome : null;
  const result = current?.result ?? null;
  const error = current?.error ?? null;
  const errors = result?.errors ?? [];

  return (
    <Card>
      <CardHeader>
        <CardTitle>Validate</CardTitle>
        <CardDescription>Check the policy spec against the server&apos;s policy rules.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <label htmlFor="policy-validate-yaml" className="text-sm font-medium">
          Policy YAML to validate
        </label>
        <textarea
          id="policy-validate-yaml"
          className="w-full min-h-[160px] rounded-md border bg-background p-2 font-mono text-xs"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
        />
        <Gated op={VALIDATE_POLICY_OP}>
          <Button onClick={onValidate} disabled={!draft.trim() || pending}>
            {pending ? 'Validating' : 'Validate'}
          </Button>
        </Gated>
        {!specYaml && (
          <p data-testid="policy-validate-no-spec" className="text-sm text-muted-foreground">
            The server returned no policy spec; paste the YAML to validate
          </p>
        )}
        {result && (
          <div className="space-y-2">
            <p role="status" className={result.valid ? 'text-sm' : 'text-sm text-destructive'}>
              {result.valid ? 'Policy is valid' : 'Policy is not valid'}
            </p>
            {!result.valid && errors.length > 0 && (
              <ul className="list-disc pl-5 text-sm text-destructive">
                {errors.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            )}
          </div>
        )}
        {error && (
          <p role="status" className="text-sm text-destructive">
            Validation failed: {error}
          </p>
        )}
      </CardContent>
    </Card>
  );
}
