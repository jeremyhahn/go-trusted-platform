# P2P control plane

> **Status: PROPOSED (not normative)** · Scope: the platform side of the peer-to-peer control plane; SPEC row `dht` (future) · Last verified: 2026-12-01
> Proposed design under architect review; not a specification. Nothing on this page is approved, and no code may be written for it until the owner approves the design and SPEC rows carry it.
> Design only: nothing on these pages is built. Every row named here is `future`; row names marked *proposed* are not yet in [SPEC.md](../SPEC.md).
> The feature folder is: [README.md](README.md) · [modes.md](modes.md) · [claims.md](claims.md) · [ingress.md](ingress.md) · [launch-stages.md](launch-stages.md).

---

The P2P network is the platform's control plane running across attested nodes
that belong to many operators. A tenant gets an account at any gateway,
pre-registers devices, and the devices enrol and are managed without the
tenant running a server. No site operator can read a tenant's state, use a CA
key or rewrite history.

These pages hold only what go-trusted-platform owns and the seams it consumes.
The directory, the cells, the threshold CA, the trust log and governance are
built in lower projects and reach the platform through the go-quicbaas SDK, as
every lower capability does ([SPEC](../SPEC.md), Boundaries). Their designs
live in those projects; this folder names them only as providers behind that
seam.

| Page | What it covers |
|---|---|
| [modes.md](modes.md) | Local, Hybrid and P2P modes, and how they differ from the hosted control plane |
| [claims.md](claims.md) | From an account to a provisioned device: claims, signed configuration, signed commands, hardware identifiers |
| [ingress.md](ingress.md) | Anycast front door, health-based withdraw, routing security, denial of service |
| [launch-stages.md](launch-stages.md) | Testnet to open governance, and the gates between stages |

## 1. Ownership

| Layer | What it is | Owner |
|---|---|---|
| Directory | Signed, expiring records (nodes, services, cell locations, device claim pointers) in a Kademlia overlay | A new Layer 0 routing library, attached to go-qrdb as a discovery backend; reached through the go-quicbaas service registry |
| Cells | A tenant's control-plane state, replicated by Raft on attested nodes | go-qrdb (the `raft` isolation rung), through go-quicbaas |
| Trust | Threshold CA, trust log, co-signers, governance | go-xkms, through go-quicbaas |
| Ingress | Anycast front door, then unicast | go-trusted-platform (`gatewayd` BGP) |
| Platform | Modes, claims, the device flow, network search, roles and score, launch stages | go-trusted-platform |

go-trusted-platform owns:

- the **modes**: Local, Hybrid and P2P, and the choice between them per
  deployment ([modes.md](modes.md));
- the **device flow** in every mode: account, pre-registration, claim,
  enrolment, the outbound session ([claims.md](claims.md));
- the **consumer side** of signed configuration and signed commands: the
  device agent that verifies them and the admin path that produces them;
- **network search** over the services and resources published in the
  directory, with attested attributes shown apart from a provider's own
  claims;
- **roles and the score**: which attested capability qualifies a node for a
  role, and the score computed from the trust log;
- the **enrolment and access gates** on posture, and the signed platform
  manifest a tenant may share;
- **anycast ingress**: prefix origination, health-based withdraw and QUIC
  address validation in `gatewayd` ([ingress.md](ingress.md));
- **launch stages**: what each stage opens and the gates between them
  ([launch-stages.md](launch-stages.md)).

The platform never builds the directory, a cell engine, a CA, a log or a
governance store of its own. Each is a provider row in its owning project,
re-exported by go-quicbaas.

## 2. Seams on both sides

Each seam is three rows: the provider's row, the go-quicbaas re-export row and
the platform's consumer row. Every platform row below is *proposed* and
`future`. Provider and re-export names are the plan's proposals unless the
row already exists; the owning project's SPEC is the source of truth for them.

| Capability | Provider row | go-quicbaas re-export row | gtp consumer row (*proposed*) |
|---|---|---|---|
| Directory records (node, service, cell location, claim pointer) | go-qrdb `directory-discovery` (*proposed*), over the new Layer 0 routing library | `service-registry` (exists; records become signed) | `p2p-mode`, `network-search` |
| Cells on other operators' nodes | go-qrdb `strict-tenant-isolation` (in progress), `placement-constraints`, `tenant-log-encryption`, `ephemeral-replica-join` (*proposed*) | Placement constraints re-export (*proposed*) | `p2p-mode` |
| Governed feature activation | go-qrdb `governed-activation` (*proposed*) | Governed activation re-export (*proposed*) | `launch-stages` |
| Threshold CA | go-xkms `threshold-ca` (*proposed*) | Threshold CA re-export (*proposed*) | `p2p-mode`, `hybrid-mode` |
| Trust log and co-signing | go-xkms `transparency-log` (in progress), `log-entry-kinds` (*proposed*); go-qrdb `log-cosigning` (*proposed*) | `transparency-log` (planned); log and co-signing re-export (*proposed*) | `device-claims`, `hybrid-mode`, `roles-and-score` |
| Governance | go-xkms `governance` (*proposed*) | Governance re-export (*proposed*) | `roles-and-score`, `launch-stages` |
| Signed device configuration | go-xkms `device-configuration` (planned) | Device configuration re-export (*proposed*) | `signed-configuration` |
| Signed destructive commands | go-xkms signing and verification | `operation-signatures` (*proposed*) | `command-signatures` |
| Continuous attestation | go-xkms `continuous-attestation` (planned) | `attestation` (exists) | `device-claims`, `roles-and-score` |

The full list of platform rows proposed for Pass 2 (a separate change to
[SPEC.md](../SPEC.md)):

| Row (*proposed*) | Requirement in one line |
|---|---|
| `p2p-mode` | Run a tenant's control plane in a cell hosted by network nodes |
| `hybrid-mode` | Run the control plane on the tenant's own cluster while it publishes records, uses the network CA and log, and may co-sign |
| `device-claims` | Log a claim (digest of hardware ID to tenant) that takes effect only when the device attests the same tenant |
| `signed-configuration` | Deliver device configuration as a signed, sequence-numbered object the device verifies, secrets encrypted to the device key (consumer of go-xkms `device-configuration`) |
| `command-signatures` | Require the administrator's hardware-key signature on destructive commands, checked by the device in every mode (consumer of go-quicbaas `operation-signatures`) |
| `network-search` | Search published services and resources, attested attributes shown apart from claims |
| `roles-and-score` | Grant roles by attested capability; compute the score from the log |
| `anycast-ingress` | Originate the anycast service prefix from `gatewayd`, withdraw it on failed health or attestation, validate client addresses on QUIC |
| `launch-stages` | Open the network in stages by governed lists only, with gates between stages |

`hosted-control-plane` (future) stays its own row and mode; see
[modes.md](modes.md).

### What exists today

- No P2P control-plane code exists.
- `pkg/sdn/gateway/p2p/` holds libp2p peer discovery. It is compiled only
  under the `platform_p2p` build tag and is not wired into any daemon.
- `pkg/sdn/ipam/backends/dht.go` is a DHT IPAM backend under the same tag,
  registered by `pkg/app/sdn_ipam_backends_p2p.go`; the default build uses
  `pkg/app/sdn_ipam_backends.go` (`!platform_p2p`). See
  [IPAM](../sdn/ipam/README.md).
- **Removal:** the libp2p code in `pkg/sdn/gateway/p2p/`, the
  `platform_p2p` tag and the DHT IPAM backend are removed when the directory
  backend lands. Peer discovery belongs to go-qrdb, and the platform never
  implements it ([SPEC](../SPEC.md), `cluster` row).

## 3. Rejected alternatives

| Alternative | Why it is rejected |
|---|---|
| A platform-owned DHT (`pkg/dht`) or the existing libp2p path | Peer discovery is go-qrdb's; the platform would run a second discovery stack and import below go-quicbaas |
| A second Raft host or datastore for cells | One cluster engine and one datastore per deployment ([SPEC](../SPEC.md), Boundaries) |
| A platform CA or a threshold CA in the platform | The go-xkms CA is never replaced; the platform has no CA of its own (`ca` row) |
| A BFT consensus protocol, or PBFT with VRF coordinator selection | Needs 3f+1 replicas and a new engine, and does not protect confidentiality: a replica whose boundary is broken reads the data under either protocol. Integrity rests on signatures checked at the ends and on independent co-signers |
| Reputation computed by a node and reported | The score is a public function of the public log, so anyone recomputes it instead |
| Bearer tokens alone for destructive commands | A replica or a stolen session could forge them. The administrator's hardware-key signature is checked by the device; sender-constrained tokens stay for the API |
| Unsigned configuration over an authenticated channel | A hosting replica could change it. The device verifies a signed object itself |
| Plain hardware identifiers in claims | They link a device across tenants and networks. Only digests leave the cell |
| Merging P2P into `hosted-control-plane` | A managed control plane run by one provider is a different trust model; it stays a separate mode |

## 4. Prerequisites

Existing [SPEC](../SPEC.md) rows the design builds on:

| Row | Status | Why |
|---|---|---|
| `attestation` | in progress | Continuous attestation; roles and the anycast health withdraw need a fresh verdict |
| `auth` | in progress | One identity from a certificate; sender-constrained API tokens |
| `ca` | shipped | ACME `enroll-01`, `device-attest-01`, `endorse-01` through the go-xkms CA |
| `cluster` | shipped | The one cluster per deployment; no consensus of the platform's own |
| `device`, `device-enrollment` | shipped, in progress | Profiles, templates, the device record, enrolment against a pre-defined configuration |
| `provisioning` | in progress | Zero-touch provisioning and configuration delivery |
| `tenant` | in progress | Strict tenant isolation, each tenant its own go-qrdb tenant |
| `iam`, `kms`, `trust` | shipped | Identity, keys and the platform anchor, all re-exported |
| `gateway`, `gateway-supervisor` | in progress, planned | `gatewayd` BGP for ingress; one process owns routing state |
| `dns` | shipped | DNS served on anycast |
| `vpn` | in progress | Admission and revocation on the attestation verdict, extended with posture |
| `ntp` | shipped | Expiry and freshness are wrong on a wrong clock |
| `factory-image`, `firmware` | in progress | Signed images a claimed device boots |
| `sdk` | in progress | Every lower capability arrives through the go-quicbaas re-export |
| `sev-snp` | planned | Confidential-VM attestation, a gate before open hosting |
| `hosted-control-plane` | future | The separate managed mode |
| `dht` | future | This design |

## 5. Non-goals

- Any payment or reward scheme between operators. Why an operator hosts is open question 5.
- A BFT consensus protocol, or PBFT with VRF coordinator selection.
- A browser extension.
- AI arbitration of disputes.
- Content distribution over the network. It is kept as a later feature, a
  separate `future` row, with no design here.

## 6. Open questions

| # | Question | Blocks |
|---|---|---|
| 1 | Network model: does a cell's replica set span several operators' clusters, or live in one hosting cluster whose nodes belong to several operators? Settled by go-qrdb's design page | `p2p-mode`, placement, activation |
| 2 | Directory privacy: what an observer learns about where a tenant's cell lives; whether hardware-ID digests must be keyed, or Direct Anonymous Attestation replaces them, and whether our TPMs and enclaves support it | `device-claims`, admission |
| 3 | Break-glass for a sealed image with no operator shell | Privileged nodes |
| 4 | How expiry is judged on a node with a wrong clock | Directory records, certificates, claims |
| 5 | What the score buys an operator: why an operator hosts a cell for others | `roles-and-score`, stage 2 |
| 6 | Abuse, takedown and acceptable-use terms (legal review) | Stage 1 |
| 7 | The genesis ceremony: who holds the first governance keys, and how the genesis document is published | Testnet |
| 8 | Recovery of the trust log and of the governance key set | Stage 1 |
| 9 | Whether hybrid ML-KEM key exchange is available through the stack's QUIC library | Transport, ingress |
| 10 | Which project owns the posture score and its engine | Posture gates, `roles-and-score` |
| 11 | Who may run a scan against a tenant's devices, and what a hosted cell's operators may see of the findings | Posture gates |
