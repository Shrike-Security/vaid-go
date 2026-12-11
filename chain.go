package vaid

import "time"

// MaxLineageDepth bounds lineage assembly. A chain deeper than this, or a
// cycle, cannot be vouched for and assembles as incomplete, which fails
// closed. It is the same defensive bound the reference uses; a deployment's
// own delegation-depth policy is a separate matter (delegation.md D.2).
const MaxLineageDepth = 1024

// ChainVerdict is the outcome of verifying a detached delegation chain. Only
// Attenuated is success; the failure states are kept apart so that
// "attenuation unverifiable" is never reported as "attenuation satisfied".
type ChainVerdict string

const (
	// ChainAttenuated: every presented document is authentic, the chain
	// assembles completely to a root, no ancestor has lapsed, and authority
	// is contained at every hop.
	ChainAttenuated ChainVerdict = "attenuated"
	// ChainInauthentic: the leaf or a presented document failed
	// authentication, or a hop crosses kernel keys without a consent
	// attestation this verifier can check. Nothing further was checked.
	ChainInauthentic ChainVerdict = "inauthentic"
	// ChainUnverifiable: the chain could not be assembled: a parent named in
	// signed bytes was not presented, or assembly hit a cycle or the depth
	// bound.
	ChainUnverifiable ChainVerdict = "unverifiable"
	// ChainNotAttenuated: complete and authentic, but some child claims
	// authority its parent does not hold: tenant, scope, capabilities or
	// expiry.
	ChainNotAttenuated ChainVerdict = "not_attenuated"
	// ChainExpired: an ancestor of the leaf has passed its own expires_at at
	// the verification instant. Authentic, complete, contained, and run out.
	ChainExpired ChainVerdict = "expired"
	// ChainConsentExpired is part of the shared vocabulary for cross-key
	// hops. This verifier has no attestation support and never returns it.
	ChainConsentExpired ChainVerdict = "consent_expired"
)

// IsAttenuated is true for ChainAttenuated alone.
func (v ChainVerdict) IsAttenuated() bool { return v == ChainAttenuated }

// Bundle is the set of ancestor documents presented alongside a leaf, keyed
// by vaid_id. The leaf itself need not be in it.
type Bundle map[string]*Document

// NewBundle files each document under its vaid_id. A later document with the
// same id replaces an earlier one; a presenter gains nothing by it, since
// every document is authenticated before it can influence assembly.
func NewBundle(docs ...*Document) Bundle {
	b := Bundle{}
	for _, d := range docs {
		b[d.VaidID] = d
	}
	return b
}

// AssembleLineage resolves the leaf's ancestry against the bundle and
// returns the ordered chain, root first, leaf last. The second return is
// false when assembly is incomplete: a parent named in signed bytes is not
// presented, a cycle, or the depth bound. An incomplete lineage must never
// be handed to a revocation check as though it were whole.
func AssembleLineage(leaf *Document, bundle Bundle) ([]string, bool) {
	chain := []string{leaf.VaidID}
	seen := map[string]struct{}{leaf.VaidID: {}}
	next := leaf.ParentVaid
	for next != nil {
		pid := *next
		if _, cyc := seen[pid]; cyc || len(chain) >= MaxLineageDepth {
			return nil, false
		}
		chain = append(chain, pid)
		seen[pid] = struct{}{}
		parent, ok := bundle[pid]
		if !ok {
			return nil, false
		}
		next = parent.ParentVaid
	}
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return chain, true
}

// VerifyChainAt verifies a detached delegation chain at the instant now,
// per ADR-0003 as amended by ADR-0007:
//
//  1. Authenticate the leaf and every presented document, selecting the key
//     by each document's own kernel_key_thumbprint through keys. A
//     thumbprint the resolver does not accept is inauthentic; so is a failed
//     signature or any other authenticity fault.
//  2. Pin each hop by vaid_id == parent_vaid and fail closed on any gap.
//  3. Refuse a chain whose ancestor (never the leaf itself) has lapsed at
//     now. The leaf's own standing is the caller's to check with
//     VerifyStanding.
//  4. Check containment at every hop, root first: the qualified tenant pair,
//     scope, capabilities, expiry. A hop whose parent and child were signed
//     by different kernel keys needs a consent attestation; without
//     attestation support it is reported as inauthentic.
//
// Where a chain breaks more than one rule the first fault found is reported,
// in this order, so independent verifiers reject the same chain for the same
// reason.
func VerifyChainAt(keys KeyResolver, leaf *Document, bundle Bundle, now time.Time) (ChainVerdict, []string) {
	authentic := func(d *Document) bool {
		key := keys.ResolveKey(d.KernelKeyThumbprint)
		if key == nil {
			return false
		}
		return VerifyAuthenticity(key, d).IsValid()
	}
	if !authentic(leaf) {
		return ChainInauthentic, nil
	}
	for _, d := range bundle {
		if !authentic(d) {
			return ChainInauthentic, nil
		}
	}

	ids, complete := AssembleLineage(leaf, bundle)
	if !complete {
		return ChainUnverifiable, nil
	}
	docs := make([]*Document, 0, len(ids))
	for _, id := range ids {
		if id == leaf.VaidID {
			docs = append(docs, leaf)
			continue
		}
		d, ok := bundle[id]
		if !ok {
			return ChainUnverifiable, nil
		}
		docs = append(docs, d)
	}

	for _, ancestor := range docs[:len(docs)-1] {
		if ancestor.IsExpiredAt(now) {
			return ChainExpired, ids
		}
	}

	for i := 1; i < len(docs); i++ {
		parent, child := docs[i-1], docs[i]
		if parent.KernelKeyThumbprint != child.KernelKeyThumbprint {
			return ChainInauthentic, ids
		}
		if parent.TrustDomain != child.TrustDomain || parent.TenantID != child.TenantID {
			return ChainNotAttenuated, ids
		}
		if ScopeAttenuation(parent.ScopeBoundary, child.ScopeBoundary) != Attenuated {
			return ChainNotAttenuated, ids
		}
		if !CapabilitiesAttenuate(parent.CapabilitySet, child.CapabilitySet) {
			return ChainNotAttenuated, ids
		}
		if !ExpiryContained(&child.ExpiresAt, &parent.ExpiresAt) {
			return ChainNotAttenuated, ids
		}
	}
	return ChainAttenuated, ids
}

// VerifyChain is VerifyChainAt against the system clock. Anything that needs
// a reproducible verdict must call VerifyChainAt with an explicit instant.
func VerifyChain(keys KeyResolver, leaf *Document, bundle Bundle) (ChainVerdict, []string) {
	return VerifyChainAt(keys, leaf, bundle, time.Now().UTC())
}
