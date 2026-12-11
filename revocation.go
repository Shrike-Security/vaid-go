package vaid

import (
	"context"
	"sync"
)

// RevocationStatus is the three-state answer of a revocation check
// (revocation.md R.4.3). It is never a boolean: a caller must be able to
// tell "nothing in this lineage is revoked" from "I could not find out".
type RevocationStatus string

const (
	// NotRevoked: the check completed against a complete lineage and nothing
	// in it is revoked.
	NotRevoked RevocationStatus = "not_revoked"
	// Revoked: at least one document in the lineage is revoked. Revocation is
	// inherited (R.4.4): revoking a parent revokes every descendant.
	Revoked RevocationStatus = "revoked"
	// Unavailable: the status could not be determined, because the store
	// could not be consulted or the lineage could not be assembled. A
	// verifier fails closed on it (R.4.5).
	Unavailable RevocationStatus = "unavailable"
)

// RevocationCheck answers about a lineage it is handed, root first, leaf
// last. It performs no lookups of its own and is not given the means to; the
// verifier assembles the lineage (R.4.1). A deployment implements this
// against its issuer's published revocation list and returns Unavailable,
// not NotRevoked, when that list cannot be read.
type RevocationCheck interface {
	CheckLineage(ctx context.Context, lineage []string) RevocationStatus
}

// StaticRevocationList is an in-memory RevocationCheck for tests and for
// wiring the seam before a published list is read. It keeps two conditions
// apart that must never be conflated: absent (cannot vouch, answers
// Unavailable) and vouching (answers from its contents, which may be empty).
type StaticRevocationList struct {
	mu       sync.RWMutex
	vouching bool
	revoked  map[string]struct{}
}

// NewUnavailableRevocationList returns a list that cannot vouch for anything
// yet: every check answers Unavailable.
func NewUnavailableRevocationList() *StaticRevocationList {
	return &StaticRevocationList{revoked: map[string]struct{}{}}
}

// NewRevocationList returns a vouching list holding the given revoked ids.
func NewRevocationList(revoked ...string) *StaticRevocationList {
	l := &StaticRevocationList{vouching: true, revoked: map[string]struct{}{}}
	for _, id := range revoked {
		l.revoked[id] = struct{}{}
	}
	return l
}

// Revoke adds an id and makes the list vouch for its contents.
func (l *StaticRevocationList) Revoke(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.vouching = true
	l.revoked[id] = struct{}{}
}

// MarkUnavailable makes every subsequent check answer Unavailable.
func (l *StaticRevocationList) MarkUnavailable() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.vouching = false
}

// CheckLineage implements RevocationCheck.
func (l *StaticRevocationList) CheckLineage(_ context.Context, lineage []string) RevocationStatus {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if !l.vouching {
		return Unavailable
	}
	for _, id := range lineage {
		if _, revoked := l.revoked[id]; revoked {
			return Revoked
		}
	}
	return NotRevoked
}
