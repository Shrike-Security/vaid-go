package vaid

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"
)

// assessChain loads chain_v1.json: a root, an intermediate and a leaf, all
// signed by the standard's test-only kernel key, with the instant at which
// the standard expects the chain to verify.
func assessChain(t *testing.T) (KeyResolver, *Document, Bundle, []string, time.Time) {
	t.Helper()
	var v struct {
		Chain   []chainVectorEntry `json:"chain"`
		Ed25519 struct {
			Seed string `json:"kernel_private_key_seed_hex"`
		} `json:"ed25519"`
		Expected struct {
			Lineage []string `json:"assembled_lineage"`
			Instant string   `json:"verification_instant"`
		} `json:"expected"`
	}
	decodeVector(t, "chain_v1.json", &v)
	pub := ed25519.NewKeyFromSeed(mustHex(t, v.Ed25519.Seed)).Public().(ed25519.PublicKey)
	leaf, bundle := chainDocuments(t, v.Chain)
	return NewSingleKey(pub), leaf, bundle, v.Expected.Lineage, mustInstant(t, v.Expected.Instant)
}

func sameLineage(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func expectAssessment(t *testing.T, got Assessment, authorised bool, reason string, standing Verdict, revocation RevocationStatus) {
	t.Helper()
	if got.Authorised != authorised || got.Reason != reason || got.Standing != standing || got.Revocation != revocation {
		t.Fatalf("got %+v; want authorised=%v reason=%q standing=%s revocation=%s",
			got, authorised, reason, standing, revocation)
	}
}

// TestAssessChainVector walks the standard's three-document chain through
// every outcome Assess can reach from it: authorised, revoked at any hop,
// no usable revocation answer, a missing hop, a lapsed chain, an unknown
// key, and the root presented alone.
func TestAssessChainVector(t *testing.T) {
	ctx := context.Background()
	keys, leaf, bundle, lineage, at := assessChain(t)

	t.Run("authorised", func(t *testing.T) {
		a := Assess(ctx, keys, leaf, bundle, NewRevocationList(), at)
		expectAssessment(t, a, true, "", Valid, NotRevoked)
		if a.Chain != ChainAttenuated || !sameLineage(a.Lineage, lineage) {
			t.Fatalf("chain %s lineage %v", a.Chain, a.Lineage)
		}
	})

	// Revocation is inherited: listing any document on the lineage revokes
	// the leaf, whichever hop it is.
	for i, id := range lineage {
		t.Run("revoked/hop-"+itoa(i), func(t *testing.T) {
			a := Assess(ctx, keys, leaf, bundle, NewRevocationList(id), at)
			expectAssessment(t, a, false, "revoked", VerdictRevoked, Revoked)
		})
	}

	t.Run("revoked/unrelated-id", func(t *testing.T) {
		a := Assess(ctx, keys, leaf, bundle, NewRevocationList("c0000000-0000-0000-0000-0000000000ff"), at)
		expectAssessment(t, a, true, "", Valid, NotRevoked)
	})

	// With no revocation answer the leaf is never vouched for: a nil check
	// and an unavailable list both fail closed.
	t.Run("revocation/nil", func(t *testing.T) {
		a := Assess(ctx, keys, leaf, bundle, nil, at)
		expectAssessment(t, a, false, "revocation_unavailable", Indeterminate, Unavailable)
	})
	t.Run("revocation/unavailable", func(t *testing.T) {
		a := Assess(ctx, keys, leaf, bundle, NewUnavailableRevocationList(), at)
		expectAssessment(t, a, false, "revocation_unavailable", Indeterminate, Unavailable)
	})

	// A missing hop is incomplete lineage, and revocation is never consulted
	// over a partial lineage, even when the list would vouch.
	t.Run("missing-hop", func(t *testing.T) {
		short := Bundle{}
		for id, d := range bundle {
			if d.Role() == "root" {
				short[id] = d
			}
		}
		a := Assess(ctx, keys, leaf, short, NewRevocationList(), at)
		expectAssessment(t, a, false, "incomplete_lineage", Indeterminate, Unavailable)
		if a.Chain != ChainUnverifiable || a.Lineage != nil {
			t.Fatalf("chain %s lineage %v", a.Chain, a.Lineage)
		}
	})

	// Every document in the vector expires at the same instant, so a second
	// later the ancestors have lapsed and that is the first fault found.
	t.Run("lapsed-chain", func(t *testing.T) {
		a := Assess(ctx, keys, leaf, bundle, NewRevocationList(), mustInstant(t, "2026-06-05T12:00:01Z"))
		if a.Authorised || a.Reason != "ancestor_expired" || a.Chain != ChainExpired {
			t.Fatalf("got %+v", a)
		}
	})

	// A resolver that does not answer for the kernel key the documents name
	// makes the chain inauthentic.
	t.Run("unknown-kernel-key", func(t *testing.T) {
		other := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
		a := Assess(ctx, NewSingleKey(other), leaf, bundle, NewRevocationList(), at)
		if a.Authorised || a.Reason != "inauthentic" || a.Chain != ChainInauthentic {
			t.Fatalf("got %+v", a)
		}
	})

	// The root presented alone is a complete chain of one: authorised while
	// it stands, and its own expiry is the fault once it lapses.
	t.Run("root-alone", func(t *testing.T) {
		var root *Document
		for _, d := range bundle {
			if d.Role() == "root" {
				root = d
			}
		}
		if root == nil {
			t.Fatal("vector has no root")
		}
		a := Assess(ctx, keys, root, NewBundle(), NewRevocationList(), at)
		expectAssessment(t, a, true, "", Valid, NotRevoked)
		if !sameLineage(a.Lineage, []string{root.VaidID}) {
			t.Fatalf("lineage %v", a.Lineage)
		}
		a = Assess(ctx, keys, root, NewBundle(), NewRevocationList(), mustInstant(t, "2026-06-05T12:00:01Z"))
		expectAssessment(t, a, false, "expired", Expired, Unavailable)
	})
}
