// Package vaid verifies VAID documents: portable, signed agent identities with
// attenuating delegation chains, as specified by the open VAID standard
// (github.com/solara-associates/vaid, Apache-2.0).
//
// This is an independent verifier written from the published prose
// specification (docs/spec/encoding.md revision 3, scope.md revision 2,
// revocation.md revision 2, delegation.md revision 1) and the architecture
// decision records it cites, and checked against the frozen conformance
// vectors shipped with the standard. It verifies; it does not mint.
//
// What it does:
//
//   - Parses a presented document strictly (encoding.md E.7a: a duplicate
//     member name at any depth is not a document) and permissively
//     (E.1a: the values are canonicalised exactly as presented).
//   - Recomputes the signing digest (E.2: RFC 8785 canonicalisation of the
//     document with kernel_signature nulled, then SHA-256) and verifies the
//     pure Ed25519 kernel signature over that digest.
//   - Grades a document's standing with the verdict vocabulary of
//     verdict_v1.json, in the reference order: signature version, trust
//     domain grammar, key commitment (issuer), lineage hash, signature,
//     expiry, scope-kind evaluability, revocation.
//   - Verifies a detached delegation chain (ADR-0003, amended by ADR-0007):
//     authenticates every presented document, assembles the lineage root
//     first, fails closed on any gap, refuses a chain with a lapsed
//     ancestor, and checks containment at every hop: tenant pair, scope
//     (scope.md S.3), capabilities, expiry.
//
// What it does not do, by design in this version:
//
//   - Cross-issuer hops. A hop whose parent and child were signed by
//     different kernel keys needs a consent attestation; this verifier has
//     no attestation support and reports such a hop as inauthentic, which
//     is the fail-closed reading.
//   - Revocation lookups. Revocation is outside the standard's conformance
//     surface. The RevocationCheck seam is here (three states, never a
//     boolean) and a static list implements it; a deployment supplies the
//     check that reads its issuer's published list.
//
// Trust decisions belong to the caller. A KeyResolver answers "which kernel
// key signed this thumbprint", and answering is an assertion of trust. Load
// keys from a published key map, recompute every thumbprint, and compare it
// against a thumbprint pinned from a channel the document's author does not
// control. The in-document thumbprint anchors nothing on its own.
package vaid
