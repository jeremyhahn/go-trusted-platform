# P2P control plane — Launch stages

> **Status: PROPOSED (not normative)** · Scope: row `launch-stages` (*proposed*, `future`) · Last verified: 2026-12-01
> Proposed design under architect review; not a specification. Nothing on this page is approved, and no code may be written for it until the owner approves the design and SPEC rows carry it.
> Design only: nothing on this page is built. See [README.md](README.md) for ownership and seams.
> The feature folder is: [README.md](README.md) · [modes.md](modes.md) · [claims.md](claims.md) · [ingress.md](ingress.md) · [launch-stages.md](launch-stages.md).

---

No stage changes a format or a protocol. Only governed lists change: which
measurements, roles, seats and features are allowed. The compatibility
contract (signed envelopes, schema rules, network identity) is frozen at
stage 1; before it, formats change freely.

## 1. Stages

| Stage | Open to everyone | Company-run |
|---|---|---|
| 0. Testnet | Invited nodes, on a separate network ID; formats may still break | Everything else |
| 1. Public launch (contract frozen) | Join with qualifying hardware, publish resources and services, appear in search, run Hybrid mode, enrol devices, serve as a co-signer | Hosted cells, CA issuers, log nodes, anycast sites, governance |
| 2. Open hosting | Host cells and hold CA issuer seats, by governance vote per operator | Anycast sites, the governance majority |
| 3. Open governance | Governance seats; operator anycast sites | Nothing |

A testnet has its own network ID, the hash of its genesis document, so its
objects never verify on the production network.

## 2. Gates before stage 1

- The compatibility contract proven by test vectors and a
  current-with-previous compatibility matrix in CI.
- One rehearsal on the testnet of each of: an upgrade, a feature activation, a
  share refresh, a resharing, a governance key rotation, a disaster recovery
  and an anycast failover.
- A fault-injection soak on go-qrdb's `cluster-verification` harness.
- Formal models of reconfiguration, refresh, resharing and the co-signer
  quorum rule.
- An independent security audit of the trust layer.
- Reproducible builds and an SBOM for every governed image.
- Answers to open questions 6 (abuse and takedown terms) and 8 (trust-log and
  governance recovery) in [README.md](README.md#6-open-questions).

## 3. Gates before stage 2

- Confidential-VM attestation shipped (`sev-snp` in this
  [SPEC](../SPEC.md); the verifier in go-xkms).
- Two hardware vendors available, so a cell's replicas can span vendors.
- Robust threshold signing in go-xkms.
- An answer to open question 5: what the score buys an operator.

## 4. Work in the platform (`launch-stages`, *proposed*)

- The platform reads the stage from governed lists through the go-quicbaas
  SDK and opens each capability (Hybrid mode, cell hosting, issuer seats,
  anycast-gateway role) only when the list allows it.
- Features that span the network activate by governance vote at a named epoch
  (go-qrdb `governed-activation`, *proposed*, re-exported by go-quicbaas),
  beside go-qrdb's existing per-cluster feature gate.
