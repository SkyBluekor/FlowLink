package secureinput

import (
	"bytes"
	"testing"
)
func TestHelloRoundTrip(t *testing.T){
	h:=Hello{Epoch:7,Peer:[32]byte{1,2,3}}
	got,e:=DecodeHello(h.Encode());if e!=nil||got!=h{t.Fatalf("%+v %v",got,e)}
	for _,bad:=range []Hello{{},{Epoch:1}}{if _,e:=DecodeHello(bad.Encode());e==nil{t.Fatal("accepted empty hello")}}
}
func TestRequestRoundTrip(t *testing.T){
	for _,r:=range []Request{
		{Kind:KindMove,X:65535,Y:32768,Sequence:1},
		{Kind:KindMouse,Flags:2,Data:120,Sequence:2},
		{Kind:KindKey,VK:65,Scan:30,WireFlags:1,Sequence:3},
		{Kind:KindKey,VK:65,ForceUp:true,Sequence:4},
		{Kind: KindMouse, Flags: 0x0800, Data: 120, Sequence: 5},
		{Kind: KindMouse, Flags: 0x1000, Data: 0xffffff88, Sequence: 6},
		{Kind: KindMouseTarget, Flags: 0x0002, Sequence: 7},
		{Kind: KindMouseTarget, Flags: 0x0100, Data: 2, Sequence: 8},
	}{
		b,e:=r.Encode();if e!=nil{t.Fatal(e)}
		got,e:=DecodeRequest(b);if e!=nil||got!=r{t.Fatalf("%+v != %+v (%v)",got,r,e)}
	}
}
func TestRejectMalformedFrames(t *testing.T){
	r:=Request{Kind:KindMove,X:2,Y:3,Sequence:1};b,_:=r.Encode()
	for _,bad:=range [][]byte{nil,b[:31],append([]byte(nil),b...)}{
		if len(bad)==RequestSize{bad[31]=1}
		if _,e:=DecodeRequest(bad);e==nil{t.Fatal("accepted malformed frame")}
	}
	bad:=append([]byte(nil),b...);bad[16]=0;bad[17]=0;bad[18]=1;bad[19]=0
	if _,e:=DecodeRequest(bad);e==nil{t.Fatal("accepted out of range coordinates")}
	resp:=Response{Status:StatusAccepted,X:100,Y:200,Sequence:9}
	got,e:=DecodeResponse(resp.Encode());if e!=nil||got!=resp{t.Fatalf("%+v %v",got,e)}
	badResp:=resp.Encode();badResp[6]=99;if _,e:=DecodeResponse(badResp);e==nil{t.Fatal("accepted unknown status")}
	if bytes.Equal(resp.Encode(),make([]byte,ResponseSize)){t.Fatal("empty response")}
}

func TestRejectUnsupportedMouseFlags(t *testing.T) {
	for _, flags := range []uint32{0, 0x2000, 0x10000} {
		request := Request{Kind: KindMouse, Flags: flags, Sequence: 1}
		frame, err := request.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeRequest(frame); err == nil {
			t.Errorf("accepted unsupported mouse flags %#x", flags)
		}
	}
}

func TestTargetedMouseRejectsNonButtonInput(t *testing.T) {
	for _, request := range []Request{
		{Flags: 0x0001},
		{Flags: 0x0800, Data: 120},
		{Flags: 0x0002 | 0x0004},
		{Flags: 0x0080, Data: 3},
		{Flags: 0x0002, X: 10},
		{Flags: 0x0002, VK: 13},
	} {
		request.Kind = KindMouseTarget
		request.Sequence = 1
		frame, err := request.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeRequest(frame); err == nil {
			t.Errorf("accepted invalid targeted mouse request %+v", request)
		}
	}
}
