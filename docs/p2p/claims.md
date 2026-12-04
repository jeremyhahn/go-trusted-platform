# P2P control plane — Account to provisioned device

> **Status: PROPOSED (not normative)** · Scope: rows `device-claims`, `signed-configuration`, `command-signatures`, `network-search`, `roles-and-score` (*proposed*, `future`) · Last verified: 2026-12-01
> Proposed design under architect review; not a specification. Nothing on this page is approved, and no code may be written for it until the owner approves the design and SPEC rows carry it.
> Design only: nothing on this page is built. See [README.md](README.md) for ownership and seams.
> The feature folder is: [README.md](README.md) · [modes.md](modes.md) · [claims.md](claims.md) · [ingress.md](ingress.md) · [launch-stages.md](launch-stages.md).

---

## 1. The flow

1. A person creates an account at any gateway.
2. They pre-register devices with the existing templates and profiles
   ([device](../device/architecture.md), [provisioning](../provisioning/architecture.md)).
3. The cell logs a **claim**: a digest of the hardware ID mapped to the
   tenant.
4. The device boots a signed image.
5. A gateway finds the claim through the directory and routes the device to
   the cell.
6. The device enrols by ACME: `enroll-01`, `device-attest-01`, and
   `endorse-01` where the device is endorsed first ([ca](../ca/architecture.md)).
7. The device holds an outbound session for configuration, fleet commands and
   pushed attestation.

Steps 2, 6 and 7 exist today in Local mode. Steps 3 and 5 are new
(`device-claims`, *proposed*). Step 1 at any gateway needs `p2p-mode` or
`hybrid-mode` ([modes.md](modes.md)).

## 2. Claims (`device-claims`, *proposed*)

- A claim **takes effect only** when the device, booted from that tenant's
  signed image or given an enrolment code, attests and names the same tenant.
  A claim on someone else's hardware ID does nothing.
- A claim is a trust-log entry (a new go-xkms entry kind, *proposed*) and
  counts only under a co-signed checkpoint.
- The directory holds a claim **pointer**, not the claim.

## 3. Hardware identifiers

Only digests of hardware identifiers leave the cell.

Today the device record keeps the EK certificate and the EK serial as plain
fields (`DeviceBinding{EKSerial, MAC, EKCert}`, `pkg/device/binding.go`), and
the daemon logs the EK serial (`pkg/api/daemon/device_grpc_service.go`,
`pkg/api/daemon/quic_configdelivery.go`). That is acceptable inside one
deployment. Before a record is published to the
network, these become digests. Whether the digests must be keyed, or Direct
Anonymous Attestation replaces them, is open question 2 in
[README.md](README.md#6-open-questions).

## 4. Signed configuration (`signed-configuration`, *proposed* consumer)

Configuration is a signed, sequence-numbered object that the device verifies
itself, with each secret encrypted to the device key. A hosting replica cannot
change it, and a replayed older object is refused by its sequence number.

- Provider: go-xkms `device-configuration` (planned), re-exported by
  go-quicbaas.
- Today the platform delivers configuration over an authenticated channel,
  and the configuration object carries no signature of its own
  ([config delivery](../provisioning/config-delivery.md)),
  though its [SPEC](../SPEC.md) Interfaces require configuration signed by the
  CA with every secret encrypted to the device's key. This row closes that
  gap in every mode, not only P2P.

## 5. Signed commands (`command-signatures`, *proposed* consumer)

Destructive commands (wipe, firmware, policy, key release) carry the
administrator's hardware-key signature, which the device checks, in every
mode. A replica or a stolen API session cannot forge one.

- Provider: go-quicbaas `operation-signatures` (*proposed*), over go-xkms
  signing and verification.
- Sender-constrained tokens stay for the API; they are not enough for a
  destructive command.

## 6. Continuous attestation, roles and score

- **Continuous attestation** with disconnect on drift. The platform already
  admits and revokes overlay endpoints on a fresh attestation verdict
  (`VTEPAdmitter.AdmitVTEP` and `RevokeDevice` in
  `pkg/sdn/gateway/vtep_admission.go`, with `DefaultOverlayVerdictMaxAge` of
  15 minutes) and VPN peers (`Service.Admit` and `Revoke` in
  `pkg/sdn/gateway/services/vpn/admission.go`). The P2P design reuses that
  pattern.
- **Roles** (`roles-and-score`, *proposed*): a node gets a role (cell host,
  co-signer, scanner, anycast gateway) by attested capability and a governance
  vote, not by its own claim.
- **Score** (`roles-and-score`, *proposed*): a public function of the public
  trust log, so anyone recomputes it. It is not reported by a node.
- **Posture.** A tenant policy may require a posture scan with a minimum score
  before enrolment completes, and the access gates (overlay, VPN) may require
  it beside the attestation verdict, with a maximum age. The gates and a
  signed platform manifest the tenant may share are the platform's; the
  scanner and scoring engine are not (open questions 10 and 11 in
  [README.md](README.md#6-open-questions)).

## 7. Network search (`network-search`, *proposed*)

Published services and resources are searchable across the network. Service
records carry attested attributes, which search shows apart from the
provider's own claims. Records reach the platform through the go-quicbaas
service registry, whose records become signed. A governed delist entry on the
trust log removes a record from search and from gateway routing.
