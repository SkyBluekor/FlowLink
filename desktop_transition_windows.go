//go:build windows && amd64

package main

import (
	"sync/atomic"
 "fmt"
	"flowlink/internal/secureinput"
	"syscall"
	"time"
)

var desktopReady atomic.Bool
var peerDesktopPaused atomic.Bool
var desktopGeneration atomic.Uint64
var lastDesktopProbe time.Time // input worker only
var lastDesktopDiagnostic string
var desktopObserved bool // input worker only
var uiDesktopGeneration uint64 // UI thread only

// Read-only detection. Never attach to another desktop, request write rights,
// change UAC policy, or install a privileged service from this process.
func inputDesktopName() string {
	h,_,_:=proc(u,"OpenInputDesktop").Call(0,0,0x0001)
	if h==0{return ""}
	defer proc(u,"CloseDesktop").Call(h)
	var name [256]uint16
	var needed uint32
	ok,_,_:=proc(u,"GetUserObjectInformationW").Call(h,2,ptr(&name[0]),uintptr(len(name)*2),ptr(&needed))
	if ok==0{return ""}
	return syscall.UTF16ToString(name[:])
}
func inputDesktopReady() bool {name:=inputDesktopName();return ordinaryDesktop(name,name!="")}
func localInputAvailable()bool{return desktopReady.Load()||privilegedDesktopReady.Load()}

// Runs only on the input worker. Keep the transport alive but terminate
// the current handoff on a desktop change. Never replay queued downs.
func refreshInputDesktop(force bool) {
	now:=time.Now()
	if !force && now.Sub(lastDesktopProbe)<25*time.Millisecond {return}
	lastDesktopProbe=now
		name:=inputDesktopName()
	ready:=ordinaryDesktop(name,name!="")
	privileged:=false
 probeState:="not_needed"
	if !ready {
 probeState="broker_missing"
		if c:=currentSecureClient();c!=nil{
			if res,e:=c.Probe();e==nil&&secureDesktopProbeAccepted(res){privileged=true;probeState=fmt.Sprintf("accepted_surface_%d",res.Surface);rememberSecureCursor(res)}else if e!=nil{probeState="transport_error";dropSecureClient(c)}else{probeState=fmt.Sprintf("status_%d_surface_%d",res.Status,res.Surface)}
		}
	}
	desktopKind:="other"
 if ready {desktopKind="default"} else if name=="" {desktopKind="unreadable"} else if name=="Winlogon" {desktopKind="winlogon"}
 state:=desktopKind+"/"+probeState
 if state!=lastDesktopDiagnostic { diagnostic("desktop probe="+state); lastDesktopDiagnostic=state }
 if desktopObserved&&ready==desktopReady.Load()&&privileged==privilegedDesktopReady.Load(){return}
	desktopObserved=true
	desktopReady.Store(ready)
	privilegedDesktopReady.Store(privileged)
	desktopGeneration.Add(1)
	if !ready&&!privileged {
		diagnostic("input desktop unavailable: remote input paused")
		if remoteOn.Load() {
			token := remoteToken
			releaseRemote()
			queue(packet{T: "return", N: token, Y: 5000, S: "desktop_unavailable"})
		}
	} else {
		if ready{secureCursorValid.Store(false);diagnostic("ordinary input desktop active")}
		if privileged{diagnostic("authorized secure desktop input active")}
	}
	// Old entry offers must be returned, not silently discarded, to avoid
	// stranding the sender. All other queued inputs are stale.
	items:=inputInboxRemote.drain()
	for _,item:=range items {
		if item.epoch!=linkEpoch.Load()||!connected.Load(){continue}
		if ready || privileged {
			inputInboxRemote.pushItem(item)
		} else if item.p.T == "enter" {
			queue(packet{T: "return", N: item.p.N, Y: 5000, S: "desktop_unavailable"})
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
		privileged:=privilegedDesktopReady.Load()
		if !ready&&!privileged {localReturn("local_desktop_unavailable", true)}
		resolveRemotePaste(expectedTicket)
		expectedTicket,readyTicket=0,0
		pasteWindow=0
		pasteReady=false
		suppressLocalV=false
		if !ready&&!privileged {
			edgeNote="보안 화면 · 로컬 입력 사용"
		} else if privileged {
			edgeNote="보안 화면 · 승인된 원격 입력"
		} else {
			clear(keys)
			clear(buttons)
			clear(suppressed)
			clear(suppressedMouse)
			cooldown=time.Now().Add(250*time.Millisecond)
			if mouseCallback!=0 && keyCallback!=0 {
				if !installHooks() {diagnostic("ordinary desktop hook restore failed")} else {diagnostic("ordinary desktop hook restore succeeded")}
			}
			edgeNote="일반 화면 복귀 · 경계 이동 가능"
		}
	}
	if active.Load() && !desktopHandoffAllowed(localInputAvailable(),peerDesktopPaused.Load()) {
		localReturn("peer_desktop_unavailable", true)
		edgeNote="보안 화면 · 로컬 입력 사용"
	}
}

func updatePeerDesktop(bits uint32) {
	paused:=peerDesktopUnavailable(bits)
 if peerDesktopPaused.Swap(paused)!=paused {diagnostic(fmt.Sprintf("peer desktop paused=%t",paused))}
}
