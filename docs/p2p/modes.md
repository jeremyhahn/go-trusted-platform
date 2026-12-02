# P2P control plane — Modes

> **Status: PROPOSED (not normative)** · Scope: rows `p2p-mode` and `hybrid-mode` (*proposed*, `future`) · Last verified: 2026-12-01
> Proposed design under architect review; not a specification. Nothing on this page is approved, and no code may be written for it until the owner approves the design and SPEC rows carry it.
> Design only: nothing on this page is built. See [README.md](README.md) for ownership and seams.
> The feature folder is: [README.md](README.md) · [modes.md](modes.md) · [claims.md](claims.md) · [ingress.md](ingress.md) · [launch-stages.md](launch-stages.md).

---

## 1. The three modes

| Mode | Control plane runs | Joined to the network |
|---|---|---|
| Local | On the tenant's own cluster | No |
| Hybrid | On the tenant's own cluster | Yes: it publishes records, uses the network CA and log, and may co-sign |
| P2P | In a cell hosted by network nodes | Yes |

Local is what the platform is today: one deployment, one cluster engine and
one datastore, go-qrdb's, reached through go-quicbaas.

`hosted-control-plane` (future) is a fourth, separate mode: a managed control
plane run by one provider. It is not P2P mode, and these pages do not change
its row.

## 2. Local

No change. Nothing in the P2P design is required for a Local deployment, and a
Local deployment publishes nothing.

## 3. Hybrid (`hybrid-mode`, *proposed*)

The tenant keeps its own cluster and its own data. It joins the network to:

- publish node and service records to the directory, so its services appear
  in network search;
- take certificates from the network's threshold CA and log its effects
  (admissions, claims, certificates) on the trust log;
- serve as a co-signer of trust-log checkpoints.

Every one of these reaches the platform through the go-quicbaas SDK: records
through the service registry, the CA and log through the go-xkms re-exports.
A Hybrid deployment never hosts another tenant's cell.

## 4. P2P (`p2p-mode`, *proposed*)

The tenant runs no server. Its control-plane state is a **cell**: its
databases under go-qrdb's `raft` isolation rung, a dedicated Raft group per
database, with three to five replicas on attested nodes that other operators
run.

What the platform relies on from below, each a provider row:

- **Placement** by operator, site, hardware vendor and jurisdiction, chosen
  unpredictably and verifiably (go-qrdb).
- **Per-tenant encryption of the Raft log**, required before another operator
  hosts a cell; today the rung's log sits in the shared host log store
  (go-qrdb).
- **Ephemeral replicas**: a replica joins with a fresh attestation and takes
  state from the group, never from its own disk (go-qrdb).
- **Logged, attestation-gated reconfiguration**, one member at a time.
- **Strict tenant isolation** (go-qrdb, in progress).

What the platform adds:

- the mode switch and the tenant-facing flow: an account at any gateway, a
  cell created for it, the cell's location published as a directory record;
- the device flow in [claims.md](claims.md), which is the same in every mode;
- moving a cell between hosted and self-run nodes, which is replica
  replacement; for a self-managed tenant each new replica needs the tenant's
  recovery share quorum.

## 5. Fault model, as the platform sees it

- A cell stays available while a majority of its replicas are live and
  honest.
- Its confidentiality holds while the custody boundary of every replica
  holds.
- Its integrity holds if the tenant's administrators' keys and the co-signer
  threshold hold. A replica can forge neither a command (signed by the
  administrator) nor configuration (signed for the device), and co-signed
  checkpoints expose a rollback or a fork.
- Operators are assumed hostile to availability.

## 6. Open questions

See [README.md](README.md#6-open-questions): the network model (1) decides how
a cell is hosted; directory privacy (2) decides what a cell location record
reveals.
