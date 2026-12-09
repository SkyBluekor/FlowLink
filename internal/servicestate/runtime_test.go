package servicestate

import (
	"testing"
	"time"
	"flowlink/internal/servicepolicy"
)
func TestLifecycleInvalidation(t *testing.T) {
	var r Runtime
	e:=servicepolicy.Evidence{ComponentVerified:true,ProtectedConfiguration:true,LocalCallerVerified:true,PeerAuthenticated:true,SessionCurrent:true,LinkLive:true}
	c:=servicepolicy.Consent{LocalAdminApproved:true,Scopes:servicepolicy.ElevatedWindow,Revision:1}
	b:=servicepolicy.Binding{UserSID:"test",SessionID:1,LogonID:2,PeerIdentity:[32]byte{1},LinkEpoch:3}
	now:=time.Unix(100,0)
	_,old:=r.Snapshot()
	if r.SetGrant(old,e,c,b,now,time.Second) {t.Fatal("stopped service authorized")}
	if !r.Start() || r.Start() {t.Fatal("start state")}
	_,g:=r.Snapshot()
	if r.SetGrant(old,e,c,b,now,time.Second) {t.Fatal("stale generation")}
	if !r.SetGrant(g,e,c,b,now,time.Second) {t.Fatal("grant rejected")}
	if !r.Allows(e,c,b,servicepolicy.OrdinaryElevatedWindow,now) {t.Fatal("approved grant rejected")}
	r.Invalidate()
	if r.Allows(e,c,b,servicepolicy.OrdinaryElevatedWindow,now) || r.SetGrant(g,e,c,b,now,time.Second) {t.Fatal("session transition retained authority")}
	_,g=r.Snapshot()
	if !r.SetGrant(g,e,c,b,now,time.Second) {t.Fatal("new generation rejected")}
	r.Stop()
	if r.Allows(e,c,b,servicepolicy.OrdinaryElevatedWindow,now) {t.Fatal("stopped service retained authority")}
	if !r.Start() || r.SetGrant(g,e,c,b,now,time.Second) {t.Fatal("restart retained generation")}
}
