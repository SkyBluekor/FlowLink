package main

import (
	"testing"
	"time"
)

func TestIncomingInputOrderAndEpoch(t *testing.T) {
	q := newInputInbox()
	q.push(1, packet{T: "move", X: 3})
	q.push(1, packet{T: "move", X: 4})
	q.push(1, packet{T: "mouse", A: 0x202})
	q.push(2, packet{T: "move", X: 5})
	q.push(2, packet{T: "move", X: 6})
	a := q.drain()
	if len(a) != 3 || a[0].p.X != 7 || a[1].p.A != 0x202 || a[2].epoch != 2 || a[2].p.X != 11 {
		t.Fatalf("unexpected batch: %+v", a)
	}
}
func TestIncomingQueueDoesNotDropClicks(t *testing.T) {
	q := newInputInbox()
	for i := 0; i < 512; i++ {
		if !q.push(1, packet{T: "mouse", A: 0x202}) {
			t.Fatal(i)
		}
	}
	if q.push(1, packet{T: "key", A: 65}) {
		t.Fatal("overflow must be reported")
	}
	if len(q.drain()) != 512 {
		t.Fatal("lost events")
	}
}
func TestReturnGuard(t *testing.T) {
	entered := time.Now()
	g := returnGuard{readyAt: entered.Add(returnEntryDelay)}
	now := g.readyAt
	g.observe(0, 2, 0, 1920)
	if g.update(0, 0, -100, 0, 0, 1920, true, now) {
		t.Fatal("entry edge armed before moving into the receiving display")
	}
	g.observe(0, returnEntryInset, 0, 1920)
	if g.update(0, 0, -100, 0, 0, 1920, true, entered.Add(15*time.Millisecond)) {
		t.Fatal("immediate return after entering")
	}
	if g.update(0, 0, -100, 120, 0, 1920, true, now) {
		t.Fatal("mainly vertical movement returned control")
	}
	if g.update(0, 2, -3, 0, 0, 1920, true, now) {
		t.Fatal("edge bounce")
	}
	if g.update(0, 0, -6, 0, 0, 1920, true, now) {
		t.Fatal("small motion")
	}
	if !g.update(0, 0, -9, 0, 0, 1920, true, now) {
		t.Fatal("intentional return")
	}
	g = returnGuard{readyAt: now}
	g.observe(1, 1919-returnEntryInset, 0, 1920)
	if g.update(1, 1919, 100, 0, 0, 1920, false, now) {
		t.Fatal("protected")
	}
	if !g.update(1, 1919, 16, 0, 0, 1920, true, now) {
		t.Fatal("right edge return")
	}
	if g.update(1, 1919, 10, 0, 0, 1920, true, now) ||
		g.update(1, 1919, -3, 0, 0, 1920, true, now) ||
		g.update(1, 1919, 10, 0, 0, 1920, true, now) {
		t.Fatal("inward resets")
	}
}

func TestStaleReturn(t *testing.T) {
	if matchingReturn(12, 11) || !matchingReturn(12, 12) {
		t.Fatal("wrong ownership token")
	}
}

func TestInputInboxRecycleOwnership(t *testing.T) {
	q := newInputInbox()
	q.push(1, packet{T: "key", A: 65})
	first := q.drain()
	q.push(1, packet{T: "key", A: 66})
	if first[0].p.A != 65 { t.Fatal("active batch overwritten") }
	q.recycle(first)
	second := q.drain()
	q.push(1, packet{T: "key", A: 67})
	if second[0].p.A != 66 { t.Fatal("second batch overwritten") }
	q.recycle(second)
	third := q.drain()
	if len(third) != 1 || third[0].p.A != 67 { t.Fatal("recycled buffer corrupted input") }
	q.recycle(third)
}
