# vaid-go

A Go verifier for VAID, the open standard for portable, signed agent
identities with attenuating delegation (https://github.com/solara-associates/vaid).

An independent implementation, written from the published specification and
checked against the standard's frozen conformance vectors. It verifies; it
does not mint.

Status: pre-release. The API may change before v1.

Interop results: the joint VAID / Shrike Security write-up of the six-scenario
interop test, with the results table, is in
[docs/VAID-Shrike-interop-writeup.md](docs/VAID-Shrike-interop-writeup.md).

## What it checks

- A presented document parses strictly (a duplicate member name at any depth
  is not a document) and is canonicalised exactly as presented.
- The kernel signature: RFC 8785 canonical form with `kernel_signature`
  nulled, SHA-256, pure Ed25519 over the digest.
- Standing, with the graded verdict vocabulary of the standard's
  `verdict_v1.json`: signature version, trust-domain grammar, key commitment,
  lineage hash, signature, expiry, scope-kind evaluability, revocation.
- Detached delegation chains: every presented document authenticated, the
  lineage assembled root first, fail closed on any gap, refuse a lapsed
  ancestor, containment at every hop (tenant pair, scope, capabilities,
  expiry).
- Revocation over the whole lineage through a three-state seam
  (not revoked, revoked, unavailable): a revoked ancestor revokes every
  descendant, and an unavailable answer never vouches.
- Per-request proof of possession: the holder's Ed25519 signature over the
  camelCase `RequestAuthPayload` of VAID's `vaid-pop` packages (method, path,
  body SHA-256, timestamp, nonce, bound to the badge's `vaid_id` and
  `tenant_id`), as carried in the `x-synthera-*` request headers.

## What it does not do yet

- Cross-issuer hops (consent attestations). Reported as inauthentic.
- Revocation lookups. The `RevocationCheck` seam is here, with a static list
  that implements it; a deployment supplies the check that reads its
  issuer's published list.
- Request freshness. `VerifyRequestAuth` establishes possession of the holder
  key. The timestamp window and nonce reuse are the deployment's policy,
  applied to the same fields.

## Trust anchor

```go
keys, err := vaid.LoadKeyMap(publishedKeyMapJSON, []string{pinnedThumbprint})
```

The pinned thumbprint must come from a channel the key map's host does not
control. Every entry's thumbprint is recomputed from its key material and
compared with the map key it was listed under, and every pin must be
satisfied, or the whole map is refused.

## Verifying

One call, for a policy engine:

```go
leaf, err := vaid.Parse(presentedJSON)
a := vaid.Assess(ctx, keys, leaf, vaid.NewBundle(ancestors...), revocationCheck, time.Now())
if !a.Authorised {
	// a.Reason is one of: inauthentic, incomplete_lineage, not_attenuated,
	// ancestor_expired, expired, unknown_scope_kind, revoked,
	// revocation_unavailable
}
```

`Assess` keeps the parts apart (`Chain`, `Lineage`, `Standing`,
`Revocation`) so a caller can record which one failed. A nil revocation
check answers unavailable, so a caller with no list fails closed.

The parts on their own:

```go
verdict := vaid.VerifyStanding(key, doc, time.Now(), revocationStatus)
chainVerdict, lineage := vaid.VerifyChainAt(keys, leaf, vaid.NewBundle(ancestors...), time.Now())
ok := vaid.VerifyRequestAuth(doc, vaid.RequestAuth{
	Method: method, Path: path, Body: body,
	Timestamp: timestampHeader, Nonce: nonceHeader, Signature: signatureHeader,
})
```

## Tests

```
go test ./...
```

The suite is the standard's frozen conformance vectors (see `NOTICE` for
provenance), the RFC 8037 Appendix A.3 thumbprint vector, the VAID interop
vector pack, and this package's own tests for `Assess` and request signatures.

The interop pack is six scenarios: a valid badge, a one-hop delegation, a
refused widening, an expired badge, a revoked badge and an incomplete chain.
It is copied unmodified from the VAID repository at its `conformance-v4` tag
and checked by hash on every run; see `testdata/interop/conformance-v4/SOURCE.md`.
A vector that looks wrong is reported to the VAID repository, never edited here.

## Licence

Apache License 2.0. See `LICENSE` and `NOTICE`.
