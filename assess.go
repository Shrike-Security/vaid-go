package vaid

import (
	"context"
	"time"
)

// Assessment is the result of evaluating a presented VAID, with the chain
// presented alongside it, at one instant, against one set of pinned keys
// and one revocation check. The parts are kept apart so a policy engine can
// read which one failed; Authorised is their conjunction.
type Assessment struct {
	// Chain is the delegation chain verdict. A root presented alone is a
	// complete chain of one and reads ChainAttenuated.
	Chain ChainVerdict
	// Lineage is root first, leaf last, when assembly completed; nil
	// otherwise.
	Lineage []string
	// Standing is the leaf's standing at the instant, including revocation
	// once the seam has answered.
	Standing Verdict
	// Revocation is the seam's answer over the assembled lineage. It reads
	// Unavailable whenever the seam was never reached, which is the fail-
	// closed reading of an incomplete chain (revocation.md R.4.2, R.4.5).
	Revocation RevocationStatus
	// Authorised is true only when the chain is attenuated, the leaf stands,
	// and the lineage is not revoked.
	Authorised bool
	// Reason names the first fault found, in a small fixed vocabulary:
	// inauthentic, incomplete_lineage, not_attenuated, ancestor_expired,
	// expired, unknown_scope_kind, revoked, revocation_unavailable. Empty
	// when Authorised.
	Reason string
}

// Assess evaluates leaf with its presented bundle at now. The order is the
// reference order: authenticity of every presented document and chain
// assembly first, ancestor expiry and containment at every hop, then the
// leaf's own expiry and evaluability, then revocation over the complete
// lineage. A nil revocation check answers Unavailable, so a caller that has
// no list fails closed rather than silently vouching.
func Assess(ctx context.Context, keys KeyResolver, leaf *Document, bundle Bundle, revocation RevocationCheck, now time.Time) Assessment {
	a := Assessment{Revocation: Unavailable, Standing: Indeterminate}
	a.Chain, a.Lineage = VerifyChainAt(keys, leaf, bundle, now)
	switch a.Chain {
	case ChainAttenuated:
	case ChainUnverifiable:
		a.Reason = "incomplete_lineage"
		return a
	case ChainInauthentic:
		a.Standing = leafAuthenticity(keys, leaf)
		a.Reason = "inauthentic"
		return a
	case ChainNotAttenuated:
		a.Standing = leafAuthenticity(keys, leaf)
		a.Reason = "not_attenuated"
		return a
	default:
		a.Standing = leafAuthenticity(keys, leaf)
		a.Reason = "ancestor_expired"
		return a
	}
	if leaf.IsExpiredAt(now) {
		a.Standing = Expired
		a.Reason = "expired"
		return a
	}
	if !BoundaryIsEvaluable(leaf.ScopeBoundary) {
		a.Standing = VerdictUnknownScopeKind
		a.Reason = "unknown_scope_kind"
		return a
	}
	if revocation != nil {
		a.Revocation = revocation.CheckLineage(ctx, a.Lineage)
	}
	switch a.Revocation {
	case NotRevoked:
		a.Standing = Valid
		a.Authorised = true
	case Revoked:
		a.Standing = VerdictRevoked
		a.Reason = "revoked"
	default:
		a.Standing = Indeterminate
		a.Reason = "revocation_unavailable"
	}
	return a
}

// leafAuthenticity grades the leaf alone, for the record, when the chain
// around it failed. Indeterminate when no pinned key answers to the
// thumbprint the leaf names.
func leafAuthenticity(keys KeyResolver, leaf *Document) Verdict {
	if leaf == nil {
		return Unparseable
	}
	key := keys.ResolveKey(leaf.KernelKeyThumbprint)
	if key == nil {
		return Indeterminate
	}
	return VerifyAuthenticity(key, leaf)
}
