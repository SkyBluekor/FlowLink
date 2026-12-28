package main
import ("testing";"time";"encoding/json")
func TestControlLeaseRequiresLiveMatchingReceiver(t *testing.T){
	now:=time.Now()
	l:=&controlLease{epoch:7,token:11,at:now}
	if !l.matches(7,11,now.Add(400*time.Millisecond),receiverLeaseFreshness){t.Fatal("live lease rejected")}
	if l.matches(8,11,now,receiverLeaseFreshness)||l.matches(7,12,now,receiverLeaseFreshness)||l.matches(7,11,now.Add(receiverLeaseFreshness),receiverLeaseFreshness)||(*controlLease)(nil).matches(7,11,now,receiverLeaseFreshness){t.Fatal("invalid lease accepted")}
	if controlLeaseExpired(now,now.Add(controlLeaseTimeout-time.Millisecond))||!controlLeaseExpired(now,now.Add(controlLeaseTimeout))||!controlLeaseExpired(time.Time{},now){t.Fatal("expiry")}
}
func TestStaleInputNeverReplays(t *testing.T){
	now:=time.Now()
	for _,typ:=range []string{"enter","move","mouse","key"} {
		if !staleRemoteInput(packet{T:typ},now.Add(-controlLeaseTimeout),now)||staleRemoteInput(packet{T:typ},now,now){t.Fatal("staleness",typ)}
	}
	if staleRemoteInput(packet{T:"leave"},now.Add(-time.Hour),now){t.Fatal("leave ignored")}
}

func TestControlLeaseHeartbeatWire(t *testing.T){
	p:=packet{T:"pong",N:123,A:featureControlLease,Control:42}
	b,e:=json.Marshal(p);if e!=nil{t.Fatal(e)}
	var got packet
	if e=json.Unmarshal(b,&got);e!=nil||!validInput(got)||got.A&featureControlLease==0||got.Control!=42||got.N!=123{t.Fatalf("bad heartbeat: %+v %v",got,e)}
	var old packet
	if e=json.Unmarshal([]byte(`{"t":"ping","n":123,"a":1}`),&old);e!=nil||old.A&featureControlLease!=0||old.Control!=0{t.Fatal("legacy heartbeat should not advertise safe input")}
}
