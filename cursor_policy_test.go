package main

import "testing"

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
