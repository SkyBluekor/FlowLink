//go:build windows && amd64

package main

import (
	"fmt"
	"sync/atomic"
	"syscall"
	"time"
	"flowlink/internal/secureinput"
	"flowlink/internal/wininput"
)

var remoteMoveFailureSince time.Time // receiver worker only
var diagCursorLastError atomic.Int64
var diagCursorLastLog atomic.Int64
var diagCursorRecoveries atomic.Uint64
var cursorWindowRoot = proc(u, "GetAncestor")
var cursorWindowClass = proc(u, "GetClassNameW")

type cursorReturn struct {
	parked, target point
	desktop        uint64
	until, retryAt time.Time
}

var pendingCursorReturn cursorReturn // UI thread only
var handoffEntryY int32             // UI thread only

func controllerReturnTarget(r rect, side, entryY int32, peerY *int32) point {
	inset := min(int32(12), (r.width()-1)/2)
	x := r.R - 1 - inset
	if side == 1 {
		x = r.L + inset
	}
	y := clamp(entryY, r.T, r.B-1)
	if peerY != nil {
		y = r.T + int32(int64(clamp(*peerY, 0, 10000))*int64(r.height()-1)/10000)
	}
	return point{x, y}
}

func scheduleCursorReturn(peerY *int32) {
	r := screen()
	if r.width() <= 0 || r.height() <= 0 {
		return
	}
	pendingCursorReturn = cursorReturn{
		parked:  anchor,
		target:  controllerReturnTarget(r, side.Load(), handoffEntryY, peerY),
		desktop: desktopGeneration.Load(),
		until:   time.Now().Add(150 * time.Millisecond),
	}
	post.Call(hwnd, wmCursorReturn, 0, 0)
}

func (p cursorReturn) valid(now time.Time, desktop uint64, pos point) bool {
	return now.Before(p.until) && p.desktop == desktop && p.parked == pos
}

func processCursorReturn() {
	p := pendingCursorReturn
	now := time.Now()
	if p.until.IsZero() || now.Before(p.retryAt) {
		return
	}
	pendingCursorReturn = cursorReturn{}
	if active.Load() || !desktopReady.Load() || !inputDesktopReady() {
		return
	}
	pos, ok := readCursorPosition()
	if !ok || !p.valid(now, desktopGeneration.Load(), pos) {
		return
	}
	if !cursorTargetAllowed(p.target) {
		diagnostic("controller cursor return skipped reason=cursor_clipped")
		return
	}
	if setControllerCursor(p.target, "return") {
		lastMouse = cursor()
		if !p.retryAt.IsZero() {
			diagCursorRecoveries.Add(1)
			diagnostic("controller cursor return recovered")
		}
	} else if p.retryAt.IsZero() {
		p.retryAt = now.Add(20 * time.Millisecond)
		pendingCursorReturn = p
	}
}

func cursorTargetAllowed(target point) bool {
	var clip rect
	ok, _, _ := clipRect.Call(ptr(&clip))
	return ok == 0 || (target.X >= clip.L && target.X < clip.R && target.Y >= clip.T && target.Y < clip.B)
}

func cursorOverTaskbar() bool {
	if !desktopReady.Load() {
		return false
	}
	h := secureinput.CurrentMouseTarget().Window
	if h == 0 {
		return false
	}
	const rootAncestor = 2
	if root, _, _ := cursorWindowRoot.Call(h, rootAncestor); root != 0 {
		h = root
	}
	var class [64]uint16
	count, _, _ := cursorWindowClass.Call(h, ptr(&class[0]), uintptr(len(class)))
	switch syscall.UTF16ToString(class[:count]) {
	case "Shell_TrayWnd", "Shell_SecondaryTrayWnd", "NotifyIconOverflowWindow", "TopLevelWindowForOverflowXamlIsland":
		return true
	default:
		return false
	}
}

func setControllerCursor(target point, action string) bool {
	ok, _, err := setCursor.Call(uintptr(target.X), uintptr(target.Y))
	if ok == 0 {
		recordCursorFailure("SetCursorPos("+action+")", err)
		return false
	}
	return true
}

func recordCursorFailure(api string, err error) {
	diagCursorFailures.Add(1)
	now:=time.Now().UnixNano()
	old:=diagCursorLastLog.Load()
	if now-old>int64(time.Second)&&diagCursorLastLog.CompareAndSwap(old,now) {
		if err == syscall.Errno(0) {
			diagnostic(fmt.Sprintf("cursor operation failed api=%s error=no_win32_error", api))
			return
		}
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

func confirmPendingCursor() bool {
	if !remotePendingConfirmation {
		return false
	}
	pos, ok := readCursorPosition()
	if !ok || !cursorPositionMatches(pos.X, pos.Y, remotePendingTarget.X, remotePendingTarget.Y, cursorConfirmTolerance) {
		return false
	}
	remoteLast = pos
	clearRemoteMoveFailure()
	return true
}

func checkPendingCursor() {
	if remoteMoveFailureSince.IsZero() || !remoteOn.Load() || confirmPendingCursor() {
		return
	}
	remoteMoveFailed("confirmation timeout")
}

func remoteMoveFailed(reason string) {
	remoteReturnGuard.outward = 0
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
	queue(packet{T: "return", N: token, Y: y, S: "cursor_unconfirmed"})
}
