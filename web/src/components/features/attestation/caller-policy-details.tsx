import type { CallerPolicyDescription } from "trusted-platform-sdk";

function yesNo(v: boolean | undefined): string {
  return v ? "yes" : "no";
}

// CallerPolicyDetails lists the fields of the node's machine-caller admission
// policy (AttestationService.DescribeCallerPolicy). The caller policy page and
// the device verdicts page both show it.
export function CallerPolicyDetails({ policy }: { policy: CallerPolicyDescription }) {
  const identities = policy.identities ?? [];
  const invalid = policy.invalid_entries ?? [];
  return (
    <dl className="grid grid-cols-2 gap-2 text-sm max-w-2xl">
      <dt className="text-muted-foreground">Strategy</dt>
      <dd className="font-mono">{policy.strategy}</dd>
      <dt className="text-muted-foreground">Identities</dt>
      <dd>
        {identities.length === 0 ? (
          <span className="text-muted-foreground">none</span>
        ) : (
          <ul className="space-y-1">
            {identities.map((id) => (
              <li key={id} className="font-mono break-all">
                {id}
              </li>
            ))}
          </ul>
        )}
      </dd>
      <dt className="text-muted-foreground">Identities source</dt>
      <dd>{policy.identities_source || "-"}</dd>
      <dt className="text-muted-foreground">List valid</dt>
      <dd>{yesNo(policy.list_valid)}</dd>
      <dt className="text-muted-foreground">Invalid entries</dt>
      <dd>
        {invalid.length === 0 ? (
          <span className="text-muted-foreground">none</span>
        ) : (
          <ul className="space-y-1">
            {invalid.map((entry) => (
              <li key={entry} className="font-mono break-all">
                {entry}
              </li>
            ))}
          </ul>
        )}
      </dd>
      <dt className="text-muted-foreground">Anchors configured</dt>
      <dd>{yesNo(policy.anchors_configured)}</dd>
      <dt className="text-muted-foreground">Anchor source</dt>
      <dd>{policy.anchor_source || "-"}</dd>
      <dt className="text-muted-foreground">Attested peers available</dt>
      <dd>{yesNo(policy.attested_peers_available)}</dd>
    </dl>
  );
}
