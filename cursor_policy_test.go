package main

import ("testing"; "time")

func TestAbsoluteMouseAxis(t *testing.T) {
	for _,span:=range []int32{1,1920,2560,3840,7680} {
		for _,origin:=range []int32{-3840,0,1920} {
			for x:=int32(0);x<span;x++ {
				n:=absoluteMouseAxis(origin+x,origin,span)
				if n<0||n>65535||int64(n)*int64(span)/65536!=int64(x) {
					t.Fatalf("span %d origin %d x %d mapped %d",span,origin,x,n)
				}
			}
		}
	}
}
func TestPhysicalReturnEdge(t *testing.T) {
	if !physicalReturnEdge(0,-100,-100,100) || !physicalReturnEdge(1,99,-100,100) {t.Fatal("physical edge rejected")}
	for _,side:=range []uint32{0,1,2} {if physicalReturnEdge(side,0,-100,100){t.Fatal("interior position returned")}}
	if physicalReturnEdge(0,0,0,0){t.Fatal("invalid desktop returned")}
}

func TestCursorPositionMatches(t *testing.T) {
	for _,tc:=range []struct{x,y,tx,ty,tolerance int32; want bool}{
		{100,200,100,200,0,true},
		{101,199,100,200,2,true},
		{102,200,100,200,2,true},
		{100,202,100,200,2,true},
		{99,201,100,200,2,true},
		{103,200,100,200,2,false},
		{100,203,100,200,2,false},
	} {
		if got:=cursorPositionMatches(tc.x,tc.y,tc.tx,tc.ty,tc.tolerance);got!=tc.want {
			t.Fatalf("actual=(%d,%d) tolerance=%d got=%t want=%t",tc.x,tc.y,tc.tolerance,got,tc.want)
		}
	}
}
func TestCursorFailureExpired(t *testing.T) {
	now:=time.Unix(100,0)
	if cursorFailureExpired(time.Time{},now) {t.Fatal("zero failure time expired")}
	since:=now.Add(-cursorFailureTimeout+time.Millisecond)
	if cursorFailureExpired(since,now) {t.Fatal("failure expired too early")}
	if !cursorFailureExpired(now.Add(-cursorFailureTimeout),now) {t.Fatal("failure did not expire")}
}

func TestCursorConfirmationWindows(t *testing.T) {
	if cursorMoveConfirmTimeout < 16*time.Millisecond {
		t.Fatal("normal movement confirmation window is too short")
	}
	if cursorEnterConfirmTimeout < 64*time.Millisecond {
		t.Fatal("receiver entry confirmation window is too short")
	}
	if cursorEnterConfirmTimeout <= cursorMoveConfirmTimeout {
		t.Fatal("receiver entry should have a longer settling window")
	}
}

func TestConfirmedReturnEdge(t *testing.T) {
	for _, c:=range []struct{side uint32; target,observed int32; want bool}{
		{0,0,0,true},{0,0,1,true},{0,0,2,true},{0,0,3,false},
		{1,1919,1919,true},{1,1919,1918,true},{1,1919,1917,true},{1,1919,1916,false},
		{0,1,1,false},{1,1918,1918,false},{0,0,-1,false},{1,1919,1920,false},{2,0,0,false},
	} {
		if got:=confirmedReturnEdge(c.side,c.target,c.observed,0,1920);got!=c.want {t.Errorf("%+v got %t",c,got)}
	}
	if !confirmedReturnEdge(0,-1920,-1918,-1920,1920){t.Fatal("negative origin")}
	if confirmedReturnEdge(0,0,0,0,0){t.Fatal("empty desktop")}
}

func TestNearEdgeDeliberateReturn(t *testing.T) {
	now := time.Now()
	for _,side:=range []uint32{0,1} {
		var g returnGuard
		g.observe(side, 960, 0, 1920)
		edge,dx:=int32(0),int32(-1)
		if side==1 {edge,dx=1919,1}
		observed:=edge-dx
		if !confirmedReturnEdge(side,edge,observed,0,1920){t.Fatal("confirmed edge not recognized")}
		for i:=0;i<16;i++ {
			if got:=g.update(side,edge,dx,0,0,1920,true,now);got!=(i==15){t.Fatalf("side %d move %d returned=%t",side,i,got)}
		}
		for i:=0;i<20;i++ {if g.update(side,edge,dx,0,0,1920,false,now){t.Fatal("protected return")}}
	}
}

func TestControllerParkingTolerance(t *testing.T){
	if !cursorPositionMatches(970,544,960,540,controllerParkTolerance){t.Fatal("small controller movement rejected")}
	if cursorPositionMatches(1919,540,960,540,controllerParkTolerance)||cursorPositionMatches(973,540,960,540,controllerParkTolerance){t.Fatal("unconfirmed anchor accepted")}
	if cursorPositionMatches(970,544,960,540,cursorConfirmTolerance){t.Fatal("receiver tolerance was relaxed")}
}
