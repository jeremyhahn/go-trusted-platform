# P2P control plane — Anycast ingress

> **Status: PROPOSED (not normative)** · Scope: row `anycast-ingress` (*proposed*, `future`) · Last verified: 2026-12-01
> Proposed design under architect review; not a specification. Nothing on this page is approved, and no code may be written for it until the owner approves the design and SPEC rows carry it.
> Design only: nothing on this page is built. See [README.md](README.md) for ownership and seams.
> The feature folder is: [README.md](README.md) · [modes.md](modes.md) · [claims.md](claims.md) · [ingress.md](ingress.md) · [launch-stages.md](launch-stages.md).

---

Public repositories never carry the company's AS number, its prefixes, host
names or addresses. This page describes them and never writes them.

## 1. What exists

- The company holds its own AS number, one IPv4 prefix and one IPv6 block,
  announced from two hosted sites, one primary and one as a prepended backup.
  That routing is done outside the platform today.
- `gatewayd` embeds GoBGP ([BGP](../bgp/architecture.md)). It originates EVPN
  routes for the overlay but no transit prefix.
- It has no health-based withdraw.
- `pkg/sdn/bgp/rpki.go` has an RPKI validator (`NewRPKIValidator`) that no
  production code constructs.
- The platform's QUIC listeners do no address validation, and the QUIC
  library has no server preferred-address handoff.

## 2. Design

1. **Address plan.** The IPv4 prefix is the anycast service prefix. The IPv6
   block is split into an anycast part, one unicast part per site, and node
   addresses.
2. **Announcers.** Company sites first. An anycast-gateway role admits other
   operators later, by governance vote, route authorisation and a trust-log
   entry ([launch-stages.md](launch-stages.md)).
3. **What runs on anycast:** DNS, directory bootstrap, device first contact
   and the API front door. Long-lived sessions move to a site's unicast
   address at the application level.
4. **Announce only while healthy and attested.** A gateway originates the
   prefix only while its health checks pass and its attestation verdict is
   fresh, and withdraws it otherwise. This reuses the pattern that admits and
   revokes overlay endpoints on a fresh verdict (`VTEPAdmitter` in
   `pkg/sdn/gateway/vtep_admission.go`).
5. **Routing security.** Route authorisations with exact maximum lengths, so a
   more-specific hijack is invalid. Origin monitoring is a scored audit duty. A
   hijacker can drop traffic but cannot impersonate a service, because every
   service authenticates with a certificate from the network CA.
6. **Denial of service.** Upstream blackholing, QUIC address validation,
   firewall connection limits and per-identity limits.
7. **Reachability.** A control-plane node without a public address gets one
   from the IPv6 block, tunnelled from a site. That gives Raft its pairwise UDP
   path without hole punching.

## 3. Work in the platform (`anycast-ingress`, *proposed*)

- Prefix origination from `gatewayd`'s transit speaker.
- Health- and attestation-based withdraw.
- QUIC address validation on the public listeners.
- The anycast-gateway role in `roles-and-score` ([claims.md](claims.md)).

## 4. Limits

- All IPv4 anycast services share one prefix, a stated single point of
  failure.
- The platform's DNS has no secondary mode.
- TCP-AO is unavailable from the upstream providers.
- Whether hybrid ML-KEM key exchange is available through the stack's QUIC
  library is open question 9 in [README.md](README.md#6-open-questions).
