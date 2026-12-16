//go:build windows && amd64

package main

import (
	"fmt"
	"sync/atomic"
	"time"
	"flowlink/internal/secureinput"
	"flowlink/internal/wininput"
)

var remoteMoveFailureSince time.Time // receiver worker only
var diagCursorLastError atomic.Int64
var diagCursorLastLog atomic.Int64
var diagCursorRecoveries atomic.Uint64

func recordCursorFailure(api string, err error) {
	diagCursorFailures.Add(1)
	now:=time.Now().UnixNano()
	old:=diagCursorLastLog.Load()
	if now-old>int64(time.Second)&&diagCursorLastLog.CompareAndSwap(old,now) {
		diagnostic(fmt.Sprintf("cursor operation failed api=%s error=%v",api,err))
	}
}

// Use ordinary Windows input events for the receiver, including drag events.
// Never switch desktops, remove another application's cursor restriction,
// or try a different API to bypass a rejected SendInput call.
func logCursorPositionMismatch(target, observed point, readOK bool, sendCount uintptr, elapsed time.Duration, r rect) {
	diagCursorFailures.Add(1)
	var clip rect
	clipOK,_,_:=clipRect.Call(ptr(&clip))
	app,protected:=activeApp()
	diagnostic(fmt.Sprintf("cursor position mismatch target=(%d,%d) observed=(%d,%d) read_ok=%t delta=(%d,%d) send_count=%d elapsed_ms=%.2f screen=(%d,%d,%d,%d) clip_ok=%t clip=(%d,%d,%d,%d) foreground=%q protected=%t",
		target.X,target.Y,observed.X,observed.Y,readOK,observed.X-target.X,observed.Y-target.Y,sendCount,float64(elapsed)/float64(time.Millisecond),
		r.L,r.T,r.R,r.B,clipOK!=0,clip.L,clip.T,clip.R,clip.B,app,protected))
}

func remoteMoveTo(target point,r rect, confirmTimeout time.Duration) bool {
	remotePendingConfirmation=false
	routeBlocked:=foregroundRouteBlocked()
	if routeBlocked && !desktopReady.Load(){remoteMoveFailed("foreground permission unconfirmed");return false}
	start:=time.Now()
	axisX:=absoluteMouseAxis(target.X,r.L,r.width())
	axisY:=absoluteMouseAxis(target.Y,r.T,r.height())
	var v uintptr
	var e error
	useBroker:=!routeBlocked && (privilegedDesktopReady.Load()||foregroundIsElevated.Load())
	if useBroker {
		if c:=currentSecureClient();c!=nil{
			res,err:=c.Inject(secureinput.Request{Kind:secureinput.KindMove,X:axisX,Y:axisY})
			e=err
			if err!=nil{dropSecureClient(c)}
			if err==nil&&res.Status==secureinput.StatusAccepted{
				v=1;rememberSecureCursor(res)
			}else if !desktopReady.Load()||foregroundNeedsBroker{recordCursorFailure("secure input move",err);remoteMoveFailed("privileged input rejected");return false}
		}else if !desktopReady.Load()||foregroundNeedsBroker{remoteMoveFailed("privileged input service unavailable");return false}
	}
	if v==0 {
		if !desktopReady.Load(){return false}
		// A foreground query failure does not change the input desktop.
		// On Default only, allow ordinary, OS-checked cursor movement; never
		// use the privileged broker or replay a click on an unconfirmed window.
		useBroker=false
		secureCursorValid.Store(false)
		v,e=wininput.AbsoluteMove(axisX,axisY)
	}
	if v!=1 {
		recordCursorFailure("SendInput(move)",e)
		remoteMoveFailed("SendInput rejected")
		return false
	}
	// SendInput queues an event; GetCursorPos may still expose the previous
	// position briefly. Poll for a bounded interval instead of failing after
	// a single 1ms sample. Two pixels of tolerance absorb Windows' absolute
	// coordinate normalization. Receiver entry gets a longer settling window.
	if confirmTimeout<=0 {confirmTimeout=cursorMoveConfirmTimeout}
	deadline:=time.Now().Add(confirmTimeout)
	var pos point
	var ok bool
	for {
		pos,ok=readCursorPosition()
		if ok&&cursorPositionMatches(pos.X,pos.Y,target.X,target.Y,cursorConfirmTolerance) {break}
		// An accepted injection already returns the physical cursor position.
		// Poll the broker only if that position is not yet confirmed.
		if useBroker {if c:=currentSecureClient();c!=nil{res,err:=c.Probe();if err==nil&&res.Status==secureinput.StatusAccepted{rememberSecureCursor(res)}else if err!=nil{dropSecureClient(c)}}}
		pos,ok=readCursorPosition()
		if ok&&cursorPositionMatches(pos.X,pos.Y,target.X,target.Y,cursorConfirmTolerance) {break}
		if !time.Now().Before(deadline) {break}
		time.Sleep(time.Millisecond)
	}
	if !ok||!cursorPositionMatches(pos.X,pos.Y,target.X,target.Y,cursorConfirmTolerance) {
		if remoteMoveFailureSince.IsZero() {
			logCursorPositionMismatch(target,pos,ok,v,time.Since(start),r)
		}
		remotePendingConfirmation=true
		remotePendingTarget=target
		remoteMoveFailed("position not confirmed")
		return false
	}
	remoteLast=pos
	clearRemoteMoveFailure()
	return true
}

func clearRemoteMoveFailure() {
	if !remoteMoveFailureSince.IsZero() {
		diagCursorRecoveries.Add(1)
		diagnostic("receiver cursor recovered")
		remoteMoveFailureSince=time.Time{}
	}
	remotePendingConfirmation=false
}

// Only confirm an accepted movement late; never inject from the watchdog.
var remotePendingConfirmation bool
var remotePendingTarget point

func checkPendingCursor() {
	if remoteMoveFailureSince.IsZero() || !remoteOn.Load() {return}
	if remotePendingConfirmation {
		if pos,ok:=readCursorPosition(); ok && cursorPositionMatches(pos.X,pos.Y,remotePendingTarget.X,remotePendingTarget.Y,cursorConfirmTolerance) {
			remoteLast=pos
			clearRemoteMoveFailure()
			return
		}
	}
	remoteMoveFailed("confirmation timeout")
}

func remoteMoveFailed(reason string) {
	remoteReturnGuard=returnGuard{}
	if remoteMoveFailureSince.IsZero() {
		remoteMoveFailureSince=time.Now()
		diagnostic("receiver cursor not confirmed: "+reason)
		return
	}
	// A persistent failure must not strand the physical mouse on the sender.
	// Return safely with the existing protocol; no permission escalation.
	if !cursorFailureExpired(remoteMoveFailureSince,time.Now()) {return}
	r:=screen()
	y:=int32(5000)
	if pos,ok:=readCursorPosition();ok&&r.height()>1 {
		y=clamp((pos.Y-r.T)*10000/(r.height()-1),0,10000)
	}
	token:=remoteToken
	diagnostic(fmt.Sprintf("receiver safety return: cursor unavailable reason=%s token=%d link_connected=%t",reason,token,connected.Load()))
	releaseRemote()
	queue(packet{T:"return",N:token,Y:y})
}
