//go:build windows && amd64

package main

import (
	"sync/atomic"
	"syscall"
	"time"
)

var desktopReady atomic.Bool
var peerDesktopPaused atomic.Bool
var desktopGeneration atomic.Uint64
var lastDesktopProbe time.Time // input worker only
var desktopObserved bool // input worker only
var uiDesktopGeneration uint64 // UI thread only

// Read-only detection. Never attach to another desktop, request write rights,
// change UAC policy, or install a privileged service from this process.
func inputDesktopReady() bool {
	h, _, _ := proc(u,"OpenInputDesktop").Call(0,0,0x0001)
	if h==0 {return false}
	defer proc(u,"CloseDesktop").Call(h)
	var name [256]uint16
	var needed uint32
	ok,_,_:=proc(u,"GetUserObjectInformationW").Call(h,2,ptr(&name[0]),uintptr(len(name)*2),ptr(&needed))
	return ordinaryDesktop(syscall.UTF16ToString(name[:]),ok!=0)
}

// Runs only on the input worker. Keep the transport alive but terminate
// the current handoff on a desktop change. Never replay queued downs.
func refreshInputDesktop(force bool) {
	now:=time.Now()
	if !force && now.Sub(lastDesktopProbe)<25*time.Millisecond {return}
	lastDesktopProbe=now
	ready:=inputDesktopReady()
	if desktopObserved && ready==desktopReady.Load() {return}
	desktopObserved=true
	desktopReady.Store(ready)
	desktopGeneration.Add(1)
	if !ready {
		diagnostic("input desktop unavailable: remote input paused")
		if remoteOn.Load() {
			token:=remoteToken
			releaseRemote()
			queue(packet{T:"return",N:token,Y:5000})
		}
	} else {
		// Release only previously injected held inputs on the ordinary
		// desktop. Do not carry any previous handoff into this desktop.
		releaseRemote()
		diagnostic("ordinary input desktop restored: fresh handoff required")
	}
	// Old entry offers must be returned, not silently discarded, to avoid
	// stranding the sender. All other queued inputs are stale.
	for _,item:=range inputInboxRemote.drain() {
		if item.epoch==linkEpoch.Load() && connected.Load() && item.p.T=="enter" {
			queue(packet{T:"return",N:item.p.N,Y:5000})
		}
	}
}

// UI and hook state are owned by the original UI thread.
func syncDesktopUI() {
	generation:=desktopGeneration.Load()
	ready:=desktopReady.Load()
	if generation!=uiDesktopGeneration {
		uiDesktopGeneration=generation
		// Even if a complete desktop transition happened between UI ticks,
		// terminate the old sender handoff and invalidate deferred paste.
		localReturn(true)
		resolveRemotePaste(expectedTicket)
		expectedTicket,readyTicket=0,0
		pasteWindow=0
		pasteReady=false
		suppressLocalV=false
		if !ready {
			edgeNote="보안 화면 · 로컬 입력 사용"
		} else {
			clear(keys)
			clear(buttons)
			clear(suppressed)
			clear(suppressedMouse)
			cooldown=time.Now().Add(250*time.Millisecond)
			if mouseCallback!=0 && keyCallback!=0 {
				if !installHooks() {diagnostic("ordinary desktop hook restore failed")}
			}
			edgeNote="일반 화면 복귀 · 경계 이동 가능"
		}
	}
	if active.Load() && !desktopHandoffAllowed(ready,peerDesktopPaused.Load()) {
		localReturn(true)
		edgeNote="보안 화면 · 로컬 입력 사용"
	}
}

func updatePeerDesktop(bits uint32) {
	peerDesktopPaused.Store(peerDesktopUnavailable(bits))
}
