// Package servicepolicy defines authorization checks for a future isolated
// local input component. It does not open devices, install services, inject
// input, or authenticate callers. Evidence must come from the local trusted
// component; never deserialize Evidence or Consent from a network packet.
package servicepolicy

import "time"

type Scope uint8

const (
	ElevatedWindow Scope = 1 << iota
	ElevationPrompt
	LockScreen
)
const allScopes = ElevatedWindow | ElevationPrompt | LockScreen

type Surface uint8

const (
	Unknown Surface = iota
	OrdinaryElevatedWindow
	UACPrompt
	LockedDesktop
)

func (s Surface) scope() Scope {
	switch s {
	case OrdinaryElevatedWindow:
		return ElevatedWindow
	case UACPrompt:
		return ElevationPrompt
	case LockedDesktop:
		return LockScreen
	default:
		return 0
	}
}

// Binding identifies a single local logon and authenticated peer connection.
// A new link, logon, or peer requires a fresh live authorization.
type Binding struct {
	UserSID string
	SessionID uint32
	LogonID uint64
	PeerIdentity [32]byte
	LinkEpoch uint64
}
func (b Binding) valid() bool {
	return b.UserSID != "" && b.LogonID != 0 &&
		b.PeerIdentity != [32]byte{} && b.LinkEpoch != 0
}

// Evidence is a snapshot of independently verified local prerequisites.
// A caller-provided assertion is not verification.
type Evidence struct {
	ComponentVerified bool
	ProtectedConfiguration bool
	LocalCallerVerified bool
	PeerAuthenticated bool
	SessionCurrent bool
	LinkLive bool
}
func (e Evidence) valid() bool {
	return e.ComponentVerified && e.ProtectedConfiguration &&
		e.LocalCallerVerified && e.PeerAuthenticated && e.SessionCurrent && e.LinkLive
}

// Consent records separate locally approved scopes. The future protected
// configuration store owns its persistence and revision; it is not peer state.
type Consent struct {
	LocalAdminApproved bool
	Scopes Scope
	Revision uint64
}
func (c Consent) valid() bool {
	return c.LocalAdminApproved && c.Revision != 0 &&
		c.Scopes != 0 && c.Scopes & ^allScopes == 0
}

// Grant is ephemeral; never persist it or reuse it after a restart.
// Its fields cannot be constructed by other packages.
type Grant struct {
	binding Binding
	scopes Scope
	revision uint64
	expires time.Time
}

// A short renewable lease bounds stale authorization even if a disconnect
// notification is missed. Renewal needs fresh locally verified evidence.
const MaxLease = 30 * time.Second

func Authorize(e Evidence, c Consent, b Binding, now time.Time, ttl time.Duration) (Grant, bool) {
	if !e.valid() || !c.valid() || !b.valid() || now.IsZero() ||
		ttl <= 0 || ttl > MaxLease {
		return Grant{}, false
	}
	return Grant{b,c.Scopes,c.Revision,now.Add(ttl)}, true
}

// Allows rechecks the live connection and current local consent on each use.
// Unknown surfaces, scope removal, revision changes, and expired grants deny.
func (g Grant) Allows(e Evidence, c Consent, b Binding, s Surface, now time.Time) bool {
	scope := s.scope()
	return scope != 0 && e.valid() && c.valid() && b.valid() &&
		g.binding == b && g.revision == c.Revision &&
		g.scopes & scope != 0 && c.Scopes & scope != 0 &&
		!now.IsZero() && now.Before(g.expires)
}
