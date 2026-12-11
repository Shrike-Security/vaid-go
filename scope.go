package vaid

import (
	"strings"
	"time"
)

// scopeSeparators are the reserved hierarchy separators (scope.md S.2).
// Both are always honoured; the set is closed.
var scopeSeparators = []string{"/", "."}

// entryContains answers whether a single entry contains resource. The
// second return is false when the entry's kind cannot be evaluated here
// (S.10); that is a property of the entry alone, never of the resource.
func entryContains(entry ScopeEntry, resource string) (contained, evaluable bool) {
	if entry.Kind != ScopeKindPrefix {
		return false, false
	}
	prefix, ok := entry.Value.(string)
	if !ok {
		return false, false
	}
	return prefixContains(prefix, resource), true
}

// prefixContains is the S.3 rule, stated once, with only equality,
// starts_with, ends_with and concatenation.
func prefixContains(prefix, resource string) bool {
	if prefix == "" {
		return true
	}
	if resource == prefix {
		return true
	}
	for _, sep := range scopeSeparators {
		if strings.HasSuffix(prefix, sep) {
			return strings.HasPrefix(resource, prefix)
		}
	}
	for _, sep := range scopeSeparators {
		if strings.HasPrefix(resource, prefix+sep) {
			return true
		}
	}
	return false
}

// BoundaryIsEvaluable reports whether every entry of boundary has a kind this
// verifier can evaluate (S.10). False is the refusal condition, and it is a
// property of the boundary alone.
func BoundaryIsEvaluable(boundary []ScopeEntry) bool {
	for _, e := range boundary {
		if _, evaluable := entryContains(e, ""); !evaluable {
			return false
		}
	}
	return true
}

// ScopeContains reports whether resource is within boundary. An empty
// boundary is unrestricted. A boundary carrying an unevaluable entry
// contains nothing, even when another entry would have matched.
func ScopeContains(boundary []ScopeEntry, resource string) bool {
	contained := false
	for _, e := range boundary {
		c, evaluable := entryContains(e, resource)
		if !evaluable {
			return false
		}
		if c {
			contained = true
		}
	}
	return len(boundary) == 0 || contained
}

// AttenuationReason says why a child boundary does or does not attenuate its
// parent's. Three outcomes, not two: an unevaluable boundary is not an
// escalation, it is a boundary the verifier cannot read.
type AttenuationReason string

const (
	// Attenuated: every entry of the child's boundary is within the parent's.
	Attenuated AttenuationReason = "attenuated"
	// ScopeEscalation: the child names authority the parent does not hold.
	ScopeEscalation AttenuationReason = "scope_escalation"
	// UnknownScopeKind: one side carries a kind this verifier cannot evaluate.
	UnknownScopeKind AttenuationReason = "unknown_scope_kind"
)

// ScopeAttenuation is the attenuation rule over two boundaries, the same
// predicate a mint applies before issuing and a verifier re-applies at every
// hop of a presented chain. Both sides are checked for evaluability. An
// empty child (unrestricted) attenuates only an empty parent.
func ScopeAttenuation(parent, child []ScopeEntry) AttenuationReason {
	if !BoundaryIsEvaluable(parent) || !BoundaryIsEvaluable(child) {
		return UnknownScopeKind
	}
	if len(child) == 0 {
		if len(parent) == 0 {
			return Attenuated
		}
		return ScopeEscalation
	}
	for _, e := range child {
		resource, _ := e.Value.(string) // evaluable above, so a prefix string
		if !ScopeContains(parent, resource) {
			return ScopeEscalation
		}
	}
	return Attenuated
}

// CapabilitiesAttenuate reports whether every capability of child is held by
// parent, by exact membership. Capabilities are explicit grants where an
// empty set is nothing, so no empty-child guard exists: an empty child is
// contained by anything and an empty parent contains nothing.
func CapabilitiesAttenuate(parent, child []string) bool {
	for _, c := range child {
		found := false
		for _, p := range parent {
			if p == c {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// parseInstant reads an RFC 3339 timestamp in any valid offset form and
// returns the instant. A naive timestamp (no offset) and anything else that
// is not RFC 3339 is an error; a verifier never invents a zone.
func parseInstant(s string) (time.Time, error) {
	return time.Parse(time.RFC3339, s)
}

// ExpiryContained reports whether a child expiring at childExpiresAt is
// contained by a parent expiring at parentExpiresAt: child <= parent, compared
// as instants, not as strings (ADR-0007). An absent or unreadable expiry on
// either side is refused, never permitted.
func ExpiryContained(childExpiresAt, parentExpiresAt *string) bool {
	if childExpiresAt == nil || parentExpiresAt == nil {
		return false
	}
	child, err := parseInstant(*childExpiresAt)
	if err != nil {
		return false
	}
	parent, err := parseInstant(*parentExpiresAt)
	if err != nil {
		return false
	}
	return !child.After(parent)
}

// IsExpiredAt reports whether the document's expires_at has passed at now.
// An unreadable expiry is expired: an expiry that cannot be read cannot be
// shown to be in the future.
func (d *Document) IsExpiredAt(now time.Time) bool {
	exp, err := parseInstant(d.ExpiresAt)
	if err != nil {
		return true
	}
	return !exp.After(now)
}
