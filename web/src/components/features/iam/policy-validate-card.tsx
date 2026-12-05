'use client';

/**
 * PolicyValidateCard — validates an IAM policy spec through the SDK
 * validatePolicy (POST /api/v1/iam/tenants/{tenant}/policies/validate, #2054)
 * and shows the server's verdict and the rule errors it returns.
 */

import { useEffect, useState } from 'react';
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
  /** The stored spec the server returned; empty when it returns none. */
  specYaml: string;
  /**
   * The spec the box starts with when the server returns none (the pinned
   * IAM service stores flat rules and answers GetPolicy without spec_yaml),
   * so Validate is never left with nothing to check.
   */
  starterYaml?: string;
  validate: (specYaml: string) => Promise<PolicyValidateResult>;
}

/** The server's op the Validate button performs (#2054). */
export const VALIDATE_POLICY_OP = 'POST /api/v1/iam/tenants/{tenant}/policies/validate';

export function PolicyValidateCard({ specYaml, starterYaml = '', validate }: PolicyValidateCardProps) {
  const initial = specYaml || starterYaml;
  const [text, setText] = useState(initial);
  // The policy loads after the first render: take its spec when it arrives.
  useEffect(() => {
    setText(initial);
  }, [initial]);
  const [pending, setPending] = useState(false);
  const [result, setResult] = useState<PolicyValidateResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const onValidate = async () => {
    setPending(true);
    setResult(null);
    setError(null);
    try {
      setResult(await validate(text));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unknown error');
    } finally {
      setPending(false);
    }
  };

  const errors = result?.errors ?? [];

  return (
    <Card>
      <CardHeader>
        <CardTitle>Validate</CardTitle>
        <CardDescription>Check the policy spec against the server&apos;s policy rules.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {!specYaml && (
          <p className="text-sm text-muted-foreground">
            The server returned no spec for this policy; the box holds a starter spec to edit and validate.
          </p>
        )}
        <label htmlFor="policy-validate-spec" className="text-sm font-medium">
          Spec to validate (YAML)
        </label>
        <textarea
          id="policy-validate-spec"
          className="w-full min-h-[160px] rounded-md border bg-background p-2 font-mono text-xs"
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <Gated op={VALIDATE_POLICY_OP}>
          <Button onClick={onValidate} disabled={!text.trim() || pending}>
            {pending ? 'Validating' : 'Validate'}
          </Button>
        </Gated>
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
