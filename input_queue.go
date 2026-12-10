package main

import (
	"sync"
	"time"
)

// Incoming input has a separate, bounded queue from clipboard/UI work.
// The epoch belongs to a single authenticated connection, not a saved pairing.
type incomingInput struct {
	epoch uint64
	p     packet
	received time.Time
}
type inputInbox struct {
	mu    sync.Mutex
	items []incomingInput
	wake  chan struct{}
}

func newInputInbox() *inputInbox { return &inputInbox{wake: make(chan struct{}, 1)} }
func (q *inputInbox) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}
func (q *inputInbox) push(epoch uint64, p packet) bool {
	return q.pushItem(incomingInput{epoch:epoch,p:p,received:time.Now()})
}
func (q *inputInbox) pushItem(item incomingInput) bool {
	epoch,p:=item.epoch,item.p
	q.mu.Lock()
	defer q.mu.Unlock()
	if n := len(q.items); n > 0 && q.items[n-1].epoch == epoch && q.items[n-1].p.T == "move" && p.T == "move" {
		q.items[n-1].p.X = clamp(q.items[n-1].p.X+p.X, -100000, 100000)
		q.items[n-1].p.Y = clamp(q.items[n-1].p.Y+p.Y, -100000, 100000)
		q.signal()
		return true
	}
	if len(q.items) >= 512 {
		return false
	}
	q.items = append(q.items, item)
	q.signal()
	return true
}
func (q *inputInbox) drain() []incomingInput {
	q.mu.Lock()
	defer q.mu.Unlock()
	items := q.items
	q.items = nil
	return items
}

// An edge return must be deliberate, not a cursor warp caused by foreground
// change, a minimize animation or a single small motion at the entry edge.
type returnGuard struct{ outward int32 }

func (g *returnGuard) update(side uint32, x, dx, left, right int32, eligible bool) bool {
	if !eligible {
		g.outward = 0
		return false
	}
	var overshoot int32
	if side == 0 && dx < 0 && x+dx < left {
		overshoot = left - (x + dx)
	}
	if side == 1 && dx > 0 && x+dx >= right {
		overshoot = x + dx - (right - 1)
	}
	if overshoot == 0 {
		g.outward = 0
		return false
	}
	g.outward += overshoot
	if g.outward < 16 {
		return false
	}
	g.outward = 0
	return true
}

// Zero is accepted for older peers; both sides should be updated.
func matchingReturn(active, incoming int64) bool { return incoming == 0 || active == incoming }
