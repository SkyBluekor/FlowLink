package secureinput

import "testing"

func TestHealthFrameHasNoInputOrScopes(t *testing.T){
	r:=Request{Kind:KindHealth,Sequence:2}
	b,e:=r.Encode();if e!=nil{t.Fatal(e)}
	got,e:=DecodeRequest(b);if e!=nil||got!=r{t.Fatalf("health roundtrip: %v %v",got,e)}
	for _,bad:=range []Request{
		{Kind:KindHealth,Sequence:2,X:1},
		{Kind:KindHealth,Sequence:2,Flags:2},
		{Kind:KindHealth,Sequence:2,VK:65},
		{Kind:KindHealth,Sequence:2,ForceUp:true},
		{Kind:KindHealth,Sequence:2,AllowedScopes:1},
	}{
		b,e:=bad.Encode();if e!=nil{continue}
		if _,e=DecodeRequest(b);e==nil{t.Fatalf("accepted input in health frame: %+v",bad)}
	}
}
