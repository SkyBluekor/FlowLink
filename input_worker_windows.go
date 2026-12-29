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
var remoteWorkerLease atomic.Pointer[controlLease]
var receiverRecoveryRequested atomic.Bool
var receiverUnhealthySince time.Time // worker only

func receiverLeaseToken(epoch uint64) int64 {
	l:=remoteWorkerLease.Load()
	if l==nil || receiverRecoveryRequested.Load() || !remoteOn.Load() || !connected.Load() || role.Load()!=2 || !l.matches(epoch,l.token,time.Now(),receiverLeaseFreshness) {return 0}
	return l.token
}

func requestReceiverRecovery() {
	receiverRecoveryRequested.Store(true)
	remoteWorkerLease.Store(nil)
	inputInboxRemote.signal()
}

func receiverSafetyReturn(reason string) {
	if !remoteOn.Load(){return}
	token:=remoteToken
	diagnostic("receiver safety return: "+reason)
	releaseRemote()
	queue(packet{T:"return",N:token,Y:5000,S:reason})
}

// Only the actual receiver input worker may renew the lease. Withheld on
// unconfirmed movement or input/permission failures, not by the socket loop.
func refreshReceiverLease(epoch uint64) {
	now:=time.Now()
	if !remoteOn.Load() || !connected.Load() || role.Load()!=2 || epoch!=linkEpoch.Load() {
		remoteWorkerLease.Store(nil);receiverUnhealthySince=time.Time{};return
	}
	if mode.Load()==2 {receiverSafetyReturn("receiver_fixed");return}
	if now.UnixNano()-lastPeer.Load()>int64(inputSilenceLimit) {receiverSafetyReturn("input_unavailable");return}
	if !localInputAvailable() || peerDesktopPaused.Load() || !remoteMoveFailureSince.IsZero() || remoteInjectionWarning.Load() || foregroundRouteBlocked() {
		remoteWorkerLease.Store(nil)
		if receiverUnhealthySince.IsZero(){receiverUnhealthySince=now}
		if controlLeaseExpired(receiverUnhealthySince,now){receiverSafetyReturn("input_unavailable")}
		return
	}
	receiverUnhealthySince=time.Time{}
	if l:=remoteWorkerLease.Load();l==nil || !l.matches(epoch,remoteToken,now,50*time.Millisecond) {
		remoteWorkerLease.Store(&controlLease{epoch:epoch,token:remoteToken,at:now})
	}
}

func handleReceiverRecovery() {
	if !receiverRecoveryRequested.Swap(false){return}
	receiverSafetyReturn("receiver_recovery")
	items := inputInboxRemote.drain()
	for _,item:=range items{
		if item.p.T=="enter"&&item.epoch==linkEpoch.Load(){queue(packet{T:"return",N:item.p.N,Y:5000,S:"receiver_recovery"})}
	}
	inputInboxRemote.recycle(items)
}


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
			handleReceiverRecovery()
			refreshReceiverLease(epoch)
			continue
		case <-cursorWatchdog.C:
			refreshInputDesktop(true)
			refreshForegroundRoute()
			handleReceiverRecovery()
			if peerDesktopPaused.Load() && remoteOn.Load() {receiverSafetyReturn("input_unavailable")}
			// A cursor move can fail while the sender has stopped emitting
			// movement packets. Recover on time, not only on the next packet.
			if remoteOn.Load() {
				retryFailedReleases()
				checkPendingCursor()
			}
			refreshReceiverLease(epoch)
			continue
		}
		for {
			handleReceiverRecovery()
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
				if receiverRecoveryRequested.Load(){handleReceiverRecovery();break}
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
				if staleRemoteInput(item.p,item.received,time.Now()){
					if item.p.T=="enter"{queue(packet{T:"return",N:item.p.N,Y:5000,S:"input_stale"})}else{receiverSafetyReturn("input_stale")}
					continue
				}
				refreshForegroundRoute()
				if skipUnconfirmedForegroundInput(item) {
					if foregroundRouteBlocked(){noteInjectionFailure("foreground_unconfirmed")}
					refreshReceiverLease(epoch)
					continue
				}
				func(){
					defer diagMark(&diagWorker)()
					handleRemote(item.p)
					if item.p.T == "move" || item.p.T == "mouse" || item.p.T == "key" { diagProcessed.Add(1) }
				}()
				refreshReceiverLease(epoch)
			}
			inputInboxRemote.recycle(items)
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
