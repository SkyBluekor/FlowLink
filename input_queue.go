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
	spare []incomingInput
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
	q.items = q.spare
	q.spare = nil
	return items
}

// recycle is called only after the consumer finishes reading the batch.
func (q *inputInbox) recycle(items []incomingInput) {
	if cap(items) == 0 { return }
	clear(items)
	q.mu.Lock()
	defer q.mu.Unlock()
	if cap(items) > cap(q.spare) {
		q.spare = items[:0]
	}
}

const returnEntryDelay = 150 * time.Millisecond
const returnEntryInset int32 = 24

// Arm return only after confirmed movement into the receiving display.
type returnGuard struct {
	outward int32
	armed   bool
	readyAt time.Time
}

func (g *returnGuard) observe(side uint32, x, left, right int32) {
	if g.armed || right <= left {
		return
	}
	inset := min(returnEntryInset, right-left-1)
	if (side == 0 && x-left >= inset) || (side == 1 && right-1-x >= inset) {
		g.armed = true
	}
}

func (g *returnGuard) update(side uint32, x, dx, dy, left, right int32, eligible bool, now time.Time) bool {
	if !g.armed || !eligible || now.Before(g.readyAt) {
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
	if overshoot == 0 || max(dy, -dy) >= max(dx, -dx) {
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
