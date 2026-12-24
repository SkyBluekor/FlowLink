//go:build windows && amd64

package main

import (
	"testing"
	"time"
)

func TestControllerReturnTarget(t *testing.T) {
	r := rect{-1920, -100, 1920, 980}
	if got := controllerReturnTarget(r, 0, 320, nil); got != (point{1907, 320}) {
		t.Fatalf("local return target = %+v", got)
	}
	y := int32(10000)
	if got := controllerReturnTarget(r, 1, 320, &y); got != (point{-1908, 979}) {
		t.Fatalf("peer return target = %+v", got)
	}
}

func TestCursorReturnRequiresSameDesktopAndParkedPosition(t *testing.T) {
	now := time.Now()
	p := cursorReturn{parked: point{400, 300}, desktop: 3, until: now.Add(150 * time.Millisecond)}
	if !p.valid(now, 3, p.parked) {
		t.Fatal("a fresh return on the same desktop was rejected")
	}
	if p.valid(now, 3, point{401, 300}) || p.valid(now, 4, p.parked) || p.valid(p.until, 3, p.parked) {
		t.Fatal("cursor movement, a desktop change or expiry must cancel the return")
	}
}
