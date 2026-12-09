//go:build windows && amd64

package main

import (
	"fmt"
	"sync/atomic"
	"time"
	"unsafe"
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
func remoteMoveTo(target point,r rect) bool {
	var i input
	*(*mouseInput)(unsafe.Pointer(&i.Data[0]))=mouseInput{
		X:absoluteMouseAxis(target.X,r.L,r.width()),
		Y:absoluteMouseAxis(target.Y,r.T,r.height()),
		Flags:0x0001|0x4000|0x8000, // MOVE | VIRTUALDESK | ABSOLUTE
	}
	v,_,e:=sendInput.Call(1,ptr(&i),unsafe.Sizeof(i))
	if v!=1 {
		recordCursorFailure("SendInput(move)",e)
		remoteMoveFailed("SendInput rejected")
		return false
	}
	// SendInput queues input. Give Windows a brief opportunity to apply it,
	// then use only the observed cursor position (never an invented position).
	pos,ok:=readCursorPosition()
	if !ok||pos!=target {
		time.Sleep(time.Millisecond)
		pos,ok=readCursorPosition()
	}
	if !ok||pos!=target {
		remoteMoveFailed("position not confirmed")
		return false
	}
	remoteLast=pos
	if !remoteMoveFailureSince.IsZero() {
		diagCursorRecoveries.Add(1)
		diagnostic("receiver cursor recovered")
		remoteMoveFailureSince=time.Time{}
	}
	return true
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
	if time.Since(remoteMoveFailureSince)<900*time.Millisecond {return}
	r:=screen()
	y:=int32(5000)
	if pos,ok:=readCursorPosition();ok&&r.height()>1 {
		y=clamp((pos.Y-r.T)*10000/(r.height()-1),0,10000)
	}
	token:=remoteToken
	diagnostic("receiver safety return: cursor unavailable")
	releaseRemote()
	queue(packet{T:"return",N:token,Y:y})
}
