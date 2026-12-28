package main

import "time"

// The receiver diagnostics show small differences between requested and
// observed absolute cursor positions, plus delayed placement on initial entry.
// Treat small coordinate differences as success; use a longer bounded wait
// only when initially entering the receiving desktop.
const cursorConfirmTolerance int32 = 2
// The sender anchors to the measured position, not the requested center.
// Accept a small physical mouse motion during parking, but never an edge
// or distant position. Receiver target confirmation remains strict.
const controllerParkTolerance int32 = 12
const cursorMoveConfirmTimeout = 16 * time.Millisecond
const cursorEnterConfirmTimeout = 64 * time.Millisecond
const cursorFailureTimeout = 900 * time.Millisecond

func cursorPositionMatches(actualX, actualY, targetX, targetY, tolerance int32) bool {
	dx:=int64(actualX)-int64(targetX)
	dy:=int64(actualY)-int64(targetY)
	if dx<0 {dx=-dx}
	if dy<0 {dy=-dy}
	return dx<=int64(tolerance)&&dy<=int64(tolerance)
}

func cursorFailureExpired(since, now time.Time) bool {
	return !since.IsZero() && now.Sub(since)>=cursorFailureTimeout
}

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

// confirmedReturnEdge permits only the same bounded pixel error already
 // accepted by remoteMoveTo, and only for a requested physical joining edge.
func confirmedReturnEdge(side uint32, target, observed, left, right int32) bool {
	if !physicalReturnEdge(side,target,left,right) || observed<left || observed>=right {return false}
	if side==0 {return int64(observed)-int64(left)<=int64(cursorConfirmTolerance)}
	if side==1 {return int64(right)-1-int64(observed)<=int64(cursorConfirmTolerance)}
	return false
}
