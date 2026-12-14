# VAID / Shrike Security interoperability test

## 1. Purpose

This is an independent verifier interoperability test: can a second,
independently written implementation correctly check VAID badges,
delegation and revocation against a shared set of test vectors. Shrike
Security built its own VAID verifier at its policy enforcement point and
ran it against the shared VAID pack.

## 2. Setup

- **Test pack**: Shrike Security ran v3 of the VAID interoperability vector
  pack on 8 December against Shrike's Go verifier. This note also reports
  VAID's own verification of v4, which fixes one defect in v3 (section 4).
  Both packs are six fixtures: a positive control
  (`valid_single_hop`), a one-hop delegation (`valid_one_hop_delegation`),
  a refused delegation (`scope_widened_on_delegation` / Shrike's
  `scope_escalation`), an expired badge (`expired_badge`), a revoked badge
  (`revoked_before_action`), and a badge with a deliberately incomplete
  lineage (`incomplete_chain`).
- **Test issuer**: the `vaid.example` trust domain, pinned by its kernel
  key's RFC 7638 thumbprint, unchanged between v3 and v4.
- **Revocation list**: a shared `revocation-list.json` test fixture
  listing two revoked VAID ids, unchanged between v3 and v4.
- **Shrike's environment**, as Shrike Security described it: Shrike's development
  service, using a test tenant, with the test issuer pinned by
  thumbprint, the VAID revocation list loaded, and the tenant configured to
  hold an action for human review whenever a badge fails verification.

## 3. Results

| Vector | Verification | Authority | Revocation | Shrike policy |
|---|---|---|---|---|
| `valid_single_hop` | PASS (badge + request signatures) | VALID | NotRevoked | Allowed |
| `valid_one_hop_delegation` | v3: PASS (both badge signatures; no signed request in the file); v4: PASS (both badge signatures and the child's signed request) | VALID | v3: Revoked (root on the shared list); v4: NotRevoked | v3: held for a person; v4: Allowed |
| `scope_widened_on_delegation` | FAIL | NOT_AUTHORISED (Shrike: `scope_escalation`; VAID: `scope_widened`) | n/a, no child VAID exists | Not run live (no child badge to present) |
| `expired_badge` | PASS (request); fails standing | NOT_AUTHORISED (`expired`) | not checked (expiry decided first) | Held for a person |
| `revoked_before_action` | PASS (request) | REVOKED | Revoked | Held for a person |
| `incomplete_chain` | FAIL | UNAVAILABLE (`incomplete_lineage`) | Unavailable | Held for a person |

The Shrike policy decisions and reasons on the five presented vectors
come from Shrike's live runs: v3 on 8 December, and the v4
valid_one_hop_delegation rerun on 9 December. The request-signature
results on `expired_badge` and `revoked_before_action`, and the
`scope_widened_on_delegation` row, come from Shrike's verifier tests on
the same files, not the live run (there is no child badge in that
fixture to present live, so there was nothing for the policy engine to
act on). Because the pack does not carry the refused child's requested
scope, Shrike's test applies the same containment rule to a child scope
wider than the root's.

## 4. Notes

- **One verified result vs. four.** Shrike's runtime reports a single
  verified-or-not result per badge: a badge is verified only when its
  signature, its standing (not expired, not revoked), and the request's
  own signature all pass. The VAID table separates the first three columns
  (Verification, Authority, Revocation) because VAID's verifier checks and
  reports each independently; the fourth column, Shrike's resulting policy
  decision, is Shrike's policy engine acting on those results, not VAID
  verifier output. The two are different views of the same underlying
  checks, not disagreeing results.
- **`scope_escalation` and `scope_widened` are the same refusal.** Shrike's
  verifier reports a delegation whose requested scope exceeds its
  parent's as `scope_escalation`; the VAID pack's own `mint_child` refuses the
  same condition and reports `scope_widened`. Both describe the identical
  refusal (a child scope not contained by its parent's) under different
  reason words from the two implementations.
- **The `valid_one_hop_delegation` issue in v3, and what v4 changes.** This
  is the VAID pack's fault, not Shrike's. In v1 through v3, this fixture's root
  badge was one of the two ids listed in the shared
  `revocation-list.json`. Once a verifier checks the fixture's lineage
  against `revocation-list.json`, as both VAID's verifier and Shrike's
  correctly do, revocation is inherited down the lineage, so the child
  correctly resolves to `Revoked`. Shrike Security's 8 December report of
  `Revocation Revoked` for this vector was Shrike's verifier working
  correctly against a flawed fixture, not a defect at Shrike's end. v4
  gives this vector a fresh root and child, neither of which appears in
  `revocation-list.json`, and adds the child's own signed request (v3
  shipped none). Shrike reran this vector from v4 on 9 December:
  verified, not revoked, and allowed.

## 5. Shrike Security's statement

Shrike Security performed the interop test on its development service
using a test tenant. In this implementation, the VAID badge
identifies the actor, and the Shrike runtime governance policy decides the
enforcement action. This capability is currently under development and is
not yet active for production customer accounts.

## 6. The verifier, published

Shrike Security's verifier is published as
[vaid-go](https://github.com/Shrike-Security/vaid-go): an independent Go
implementation written from VAID's published specification. It includes
no code from the VAID repository. It is Apache-2.0, pre-release, and its test
suite is the standard's frozen conformance vectors, copied verbatim from
the VAID repository, run alongside Shrike's own tests. The interop pack
used for this test is pinned in its test data at VAID's conformance-v4
tag and checked by hash.

## 7. Scope of this claim

This is an independent verification exercise between two parties on a
shared test pack, run on Shrike's development service against a test
tenant. It is not a production integration. The accurate description is
that Shrike Security's independently written verifier produced the
expected result on all six vectors: five presented live on its
development service (four from v3 on 8 December, and
valid_one_hop_delegation from v4 on 9 December), and
scope_widened_on_delegation in its verifier's tests, since that vector
has no badge to present.
