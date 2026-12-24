package main

import "time"

const edgeIntentLifetime = 500 * time.Millisecond

type edgeIntent struct {
	until time.Time
	window uintptr
	epoch, desktop uint64
	side int32
	mode int32
}

func (i edgeIntent) matches(now time.Time, window uintptr, epoch, desktop uint64, side int32) bool {
	return !i.until.IsZero() && now.Before(i.until) && window != 0 && i.window == window &&
		i.epoch == epoch && i.desktop == desktop && i.side == side
}

func atJoiningEdge(side, x, left, right int32) bool {
	return right > left && ((side == 0 && x >= right-1) || (side == 1 && x <= left))
}

func edgePoint(side, x, y, left, top, right, bottom int32) bool {
	return atJoiningEdge(side, x, left, right) && y > top+10 && y < bottom-11
}
