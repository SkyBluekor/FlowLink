// Package servicestate owns the local service lifecycle and invalidates
// authorizations at every session boundary. No network or input is exposed.
package servicestate

import (
	"sync"
	"time"
	"flowlink/internal/servicepolicy"
)

type Runtime struct {
	mu sync.Mutex
	running bool
	generation uint64
	grant servicepolicy.Grant
}

func (r *Runtime) Start() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running {return false}
	r.running=true
	r.generation++
	r.grant=servicepolicy.Grant{}
	return true
}
func (r *Runtime) Stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.running=false
	r.generation++
	r.grant=servicepolicy.Grant{}
}
func (r *Runtime) Invalidate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.generation++
	r.grant=servicepolicy.Grant{}
}
func (r *Runtime) Snapshot() (bool,uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running,r.generation
}
// Only a locally verified evidence collector may call this. Generation is
// sampled before collecting evidence; any intervening invalidation rejects it.
func (r *Runtime) SetGrant(generation uint64,e servicepolicy.Evidence,c servicepolicy.Consent,b servicepolicy.Binding,now time.Time,ttl time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.running || generation!=r.generation {return false}
	g,ok:=servicepolicy.Authorize(e,c,b,now,ttl)
	r.grant=g
	return ok
}
func (r *Runtime) Allows(e servicepolicy.Evidence,c servicepolicy.Consent,b servicepolicy.Binding,s servicepolicy.Surface,now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running && r.grant.Allows(e,c,b,s,now)
}
