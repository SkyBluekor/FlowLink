package servicepolicy

import (
	"testing"
	"time"
)

func fixtures() (Evidence, Consent, Binding, time.Time) {
	return Evidence{true,true,true,true,true,true},
		Consent{true,ElevatedWindow|ElevationPrompt,1},
		Binding{UserSID:"S-1-5-21-test", SessionID:1, LogonID:7, PeerIdentity:[32]byte{1}, LinkEpoch:9},
		time.Unix(1000,0)
}
func TestDefaultDenied(t *testing.T) {
	e,c,b,now:=fixtures()
	if _,ok:=Authorize(Evidence{},c,b,now,time.Second);ok {t.Fatal("unverified evidence")}
	if _,ok:=Authorize(e,Consent{},b,now,time.Second);ok {t.Fatal("missing consent")}
	if _,ok:=Authorize(e,c,Binding{},now,time.Second);ok {t.Fatal("missing identity")}
	if (Grant{}).Allows(e,c,b,UACPrompt,now) {t.Fatal("zero grant")}
}
func TestSeparateScopes(t *testing.T) {
	e,c,b,now:=fixtures()
	g,ok:=Authorize(e,c,b,now,MaxLease)
	if !ok {t.Fatal("valid authorization refused")}
	if !g.Allows(e,c,b,OrdinaryElevatedWindow,now) || !g.Allows(e,c,b,UACPrompt,now) {t.Fatal("approved scope refused")}
	if g.Allows(e,c,b,LockedDesktop,now) || g.Allows(e,c,b,Unknown,now) {t.Fatal("unapproved surface")}
	c.Scopes=LockScreen;c.Revision++
	g,ok=Authorize(e,c,b,now,MaxLease)
	if !ok || !g.Allows(e,c,b,LockedDesktop,now) || g.Allows(e,c,b,UACPrompt,now) {t.Fatal("scopes not independent")}
}
func TestInvalidEvidenceAndRevocation(t *testing.T) {
	e,c,b,now:=fixtures()
	g,ok:=Authorize(e,c,b,now,MaxLease)
	if !ok {t.Fatal("fixture")}
	for i:=0;i<6;i++{
		x:=e
		v:=[]*bool{&x.ComponentVerified,&x.ProtectedConfiguration,&x.LocalCallerVerified,&x.PeerAuthenticated,&x.SessionCurrent,&x.LinkLive}
		*v[i]=false
		if _,ok:=Authorize(x,c,b,now,time.Second);ok {t.Fatal("authorized absent prerequisite",i)}
		if g.Allows(x,c,b,UACPrompt,now) {t.Fatal("continued after missing prerequisite",i)}
	}
	x:=c;x.LocalAdminApproved=false
	if g.Allows(e,x,b,UACPrompt,now) {t.Fatal("revoked consent")}
	x=c;x.Revision++
	if g.Allows(e,x,b,UACPrompt,now) {t.Fatal("stale revision")}
	x=c;x.Scopes=ElevatedWindow
	if g.Allows(e,x,b,UACPrompt,now) {t.Fatal("removed scope")}
	x=c;x.Scopes=128
	if _,ok:=Authorize(e,x,b,now,time.Second);ok {t.Fatal("unknown scope")}
}
func TestSessionAndPeerBinding(t *testing.T) {
	e,c,b,now:=fixtures()
	g,ok:=Authorize(e,c,b,now,time.Second)
	if !ok {t.Fatal("fixture")}
	for i:=0;i<5;i++ {
		x:=b
		switch i {case 0:x.UserSID+="x";case 1:x.SessionID++;case 2:x.LogonID++;case 3:x.PeerIdentity[0]++;case 4:x.LinkEpoch++}
		if g.Allows(e,c,x,UACPrompt,now) {t.Fatal("binding mismatch",i)}
	}
	if !g.Allows(e,c,b,UACPrompt,now.Add(999*time.Millisecond)) {t.Fatal("early expiry")}
	if g.Allows(e,c,b,UACPrompt,now.Add(time.Second)) {t.Fatal("expired lease")}
	for _,ttl:=range []time.Duration{0,-time.Second,MaxLease+time.Nanosecond} {
		if _,ok:=Authorize(e,c,b,now,ttl);ok {t.Fatal("invalid lease",ttl)}
	}
}
