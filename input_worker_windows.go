//go:build windows && amd64

package main

import (
	"runtime"
	"sync/atomic"
	"time"
)

var inputInboxRemote = newInputInbox()
var linkEpoch atomic.Uint64
var inputWorkerStop = make(chan struct{})
var inputWorkerDone = make(chan struct{})
var remoteReturnGuard returnGuard
var remoteInjectionWarning atomic.Bool
var remotePastePending atomic.Uint64
var remotePasteSerial atomic.Uint64
var peerClipboardFeatures atomic.Uint32

// Only the receiver worker owns remote held keys/buttons and logical cursor.
func inputWorker() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(inputWorkerDone)
	defer releaseRemote()
	var epoch uint64
	cursorWatchdog:=time.NewTicker(50*time.Millisecond)
	refreshInputDesktop(true)
	defer cursorWatchdog.Stop()
	for {
		select {
		case <-inputWorkerStop:
			return
		case <-inputInboxRemote.wake:
		case <-foregroundRouteWake:
			refreshInputDesktop(false)
			refreshForegroundRoute()
			continue
		case <-cursorWatchdog.C:
			refreshInputDesktop(true)
			refreshForegroundRoute()
			if peerDesktopPaused.Load() && remoteOn.Load() {releaseRemote()}
			// A cursor move can fail while the sender has stopped emitting
			// movement packets. Recover on time, not only on the next packet.
			if remoteOn.Load() {
				retryFailedReleases()
				checkPendingCursor()
			}
			continue
		}
		for {
			refreshInputDesktop(false)
			current := linkEpoch.Load()
			if epoch != current || !connected.Load() || role.Load() != 2 {
				releaseRemote()
				epoch = current
			}
			batchDesktop:=desktopGeneration.Load()
			items := inputInboxRemote.drain()
			if len(items) == 0 {
				break
			}
			for _, item := range items {
				if item.epoch != linkEpoch.Load() || !connected.Load() || role.Load() != 2 {
					continue
				}
				if epoch != item.epoch {
					releaseRemote()
					epoch = item.epoch
				}
				refreshInputDesktop(false)
				if !desktopHandoffAllowed(localInputAvailable(),peerDesktopPaused.Load()) || batchDesktop!=desktopGeneration.Load() {
					if item.p.T == "enter" {
						queue(packet{T: "return", N: item.p.N, Y: 5000, S: "desktop_unavailable"})
					}
					continue
				}
				refreshForegroundRoute()
				if skipUnconfirmedForegroundInput(item) {continue}
				func(){
					defer diagMark(&diagWorker)()
					handleRemote(item.p)
					if item.p.T == "move" || item.p.T == "mouse" || item.p.T == "key" { diagProcessed.Add(1) }
				}()
			}
		}
	}
}

func requestRemotePaste(ticket uint64) {
	h, _, _ := foreground.Call()
	if h != 0 {
		post.Call(hwnd, wmApp+4, h, uintptr(ticket))
	}
}

// A transient foreground/permission failure must not implicitly switch PCs.
// Keep cursor control; never bypass Windows UIPI or force foreground changes.
func noteInjectionFailure(kind string) {
	diagInjection.Add(1)
	if !remoteInjectionWarning.Swap(true) {
		diagnostic("receiver injection rejected: " + kind)
	}
}
func clearInjectionWarning() { remoteInjectionWarning.Store(false) }

// The network goroutine can see a clipboard announcement before the UI has
// installed the file list. Tag it so a remote paste never uses stale files.
func markRemoteClipboard(p *packet) {
	if p.T == "clipfiles" || p.T == "clipimage" {
		p.ticket = remotePasteSerial.Add(1)
		remotePastePending.Store(p.ticket)
	} else {
		remotePastePending.Store(0)
	}
}
func resolveRemotePaste(ticket uint64) {
	if ticket != 0 {
		remotePastePending.CompareAndSwap(ticket, 0)
	}
}

// Limit UI watchdog false positives during a normal foreground change. This
// is not a change to the transport timeout.
const inputSilenceLimit = 1500 * time.Millisecond
