package main

// Map a virtual desktop pixel to its 16-bit SendInput cell center.
func absoluteMouseAxis(pixel, origin, span int32) int32 {
	if span <= 0 { return 0 }
	offset:=int64(pixel)-int64(origin)
	if offset<0 {offset=0}
	if offset>=int64(span) {offset=int64(span)-1}
	v:=((2*offset+1)*65536)/(2*int64(span))
	if v>65535 {v=65535}
	return int32(v)
}

func physicalReturnEdge(side uint32,x,left,right int32) bool {
	if right<=left {return false}
	if side==0 {return x<=left}
	if side==1 {return x>=right-1}
	return false
}
