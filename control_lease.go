package main
import "time"
const featureControlLease uint32 = 1 << 2
const controlLeaseTimeout = 1200*time.Millisecond
const receiverLeaseFreshness = 650*time.Millisecond

// A live TLS socket does not prove the input worker is alive.
type controlLease struct { epoch uint64; token int64; at time.Time }
func (l *controlLease) matches(epoch uint64,token int64,now time.Time,limit time.Duration) bool {
	return l!=nil && token>0 && l.epoch==epoch && l.token==token && !l.at.IsZero() && !now.Before(l.at) && now.Sub(l.at)<limit
}
func controlLeaseExpired(last,now time.Time) bool {return last.IsZero() || now.Sub(last)>=controlLeaseTimeout}
func staleRemoteInput(p packet,received,now time.Time) bool {
	switch p.T {case "enter","move","key","mouse":return !received.IsZero() && now.Sub(received)>=controlLeaseTimeout}
	return false // leave must always release held inputs
}
