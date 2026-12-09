package main

import "testing"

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
	var g returnGuard
	if g.update(0, 2, -3, 0, 1920, true) {
		t.Fatal("entry bounce")
	}
	if g.update(0, 0, -6, 0, 1920, true) {
		t.Fatal("small motion")
	}
	if !g.update(0, 0, -9, 0, 1920, true) {
		t.Fatal("intentional return")
	}
	if g.update(1, 1919, 100, 0, 1920, false) {
		t.Fatal("protected")
	}
	if !g.update(1, 1919, 16, 0, 1920, true) {
		t.Fatal("right edge return")
	}
	if g.update(0, 0, -10, 0, 1920, true) || g.update(0, 0, 3, 0, 1920, true) || g.update(0, 0, -10, 0, 1920, true) {
		t.Fatal("inward resets")
	}
}

func TestStaleReturn(t *testing.T) {
	if matchingReturn(12, 11) || !matchingReturn(12, 12) {
		t.Fatal("wrong ownership token")
	}
}
