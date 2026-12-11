package vaid

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// Verdict is a graded standing verdict, in the wire vocabulary of
// verdict_v1.json. Only Valid is usable; every other value, Indeterminate
// included, fails closed.
type Verdict string

const (
	// Valid: authentic, unexpired, evaluable, and not revoked.
	Valid Verdict = "valid"
	// Unparseable: the bytes are not a VAID document.
	Unparseable Verdict = "unparseable"
	// UnsupportedSigVersion: parsed, but sig_version is not the current one
	// (a v2 document, or no sig_version at all).
	UnsupportedSigVersion Verdict = "unsupported_sig_version"
	// MalformedTrustDomain: parsed, but trust_domain fails the E.15 grammar.
	MalformedTrustDomain Verdict = "malformed_trust_domain"
	// IssuerMismatch: the document commits to a key other than the one it is
	// being verified against. A stranger's valid document, not a forgery.
	IssuerMismatch Verdict = "issuer_mismatch"
	// LineageInconsistent: lineage_hash does not recompute from parent_vaid
	// and agent_id.
	LineageInconsistent Verdict = "lineage_inconsistent"
	// Inauthentic: the kernel signature does not verify over the presented
	// bytes.
	Inauthentic Verdict = "inauthentic"
	// Expired: authentic and past expires_at.
	Expired Verdict = "expired"
	// VerdictUnknownScopeKind: authentic and unexpired, with a boundary kind this
	// verifier cannot evaluate (S.10). Not Unparseable: the document is well
	// formed and correctly signed; it is from a future the verifier does not
	// know, and it fails closed.
	VerdictUnknownScopeKind Verdict = "unknown_scope_kind"
	// VerdictRevoked: authentic and unexpired, and some document in its lineage is
	// revoked.
	VerdictRevoked Verdict = "revoked"
	// Indeterminate: standing could not be determined. The third state,
	// reported as itself, and not usable.
	Indeterminate Verdict = "indeterminate"
)

// IsValid is true for Valid alone.
func (v Verdict) IsValid() bool { return v == Valid }

// AllVerdicts lists every verdict this verifier can return, so a vector and
// the implementation can police each other in both directions.
var AllVerdicts = []Verdict{
	Valid, Unparseable, UnsupportedSigVersion, MalformedTrustDomain, IssuerMismatch,
	LineageInconsistent, Inauthentic, Expired, VerdictUnknownScopeKind, VerdictRevoked, Indeterminate,
}

// ExpectedLineageHash is the lowercase-hex SHA-256 of "GENESIS:{agent_id}"
// for a root and "{parent_vaid}:{agent_id}" for a child (encoding.md E.10).
func ExpectedLineageHash(parentVaid *string, agentID string) string {
	material := "GENESIS:" + agentID
	if parentVaid != nil {
		material = *parentVaid + ":" + agentID
	}
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:])
}

// VerifyAuthenticity grades a document's authenticity against one kernel
// key, in the reference order, which is load-bearing: sig_version, trust
// domain grammar, key commitment, lineage hash, signature. It never returns
// Expired, Revoked or Indeterminate; authenticity is not standing.
func VerifyAuthenticity(key ed25519.PublicKey, d *Document) Verdict {
	if d.SigVersion != SigVersionV4 {
		return UnsupportedSigVersion
	}
	if !IsValidTrustDomain(d.TrustDomain) {
		return MalformedTrustDomain
	}
	if d.KernelKeyThumbprint != Thumbprint(key) {
		return IssuerMismatch
	}
	if d.LineageHash != ExpectedLineageHash(d.ParentVaid, d.AgentID) {
		return LineageInconsistent
	}
	if !signatureVerifies(key, d) {
		return Inauthentic
	}
	return Valid
}

// VerifyStanding is the full standing verdict: authenticity, then expiry at
// now, then scope-kind evaluability, then the revocation status the caller
// obtained for the assembled lineage. Expiry is checked before revocation so
// a definite answer is never displaced by Indeterminate.
func VerifyStanding(key ed25519.PublicKey, d *Document, now time.Time, revocation RevocationStatus) Verdict {
	if v := VerifyAuthenticity(key, d); !v.IsValid() {
		return v
	}
	if d.IsExpiredAt(now) {
		return Expired
	}
	if !BoundaryIsEvaluable(d.ScopeBoundary) {
		return VerdictUnknownScopeKind
	}
	switch revocation {
	case NotRevoked:
		return Valid
	case Revoked:
		return VerdictRevoked
	default:
		return Indeterminate
	}
}

// VerifyStandingJSON is VerifyStanding over presented text, so "these bytes
// are not a VAID" is a verdict rather than an error the caller has to catch.
func VerifyStandingJSON(key ed25519.PublicKey, raw []byte, now time.Time, revocation RevocationStatus) Verdict {
	d, err := Parse(raw)
	if err != nil {
		return Unparseable
	}
	return VerifyStanding(key, d, now, revocation)
}
