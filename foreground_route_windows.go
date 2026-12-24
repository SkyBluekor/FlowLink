//go:build windows && amd64

package main

import (
	"syscall"
	"time"

	"flowlink/internal/secureinput"
)

// Receiver worker owns this cache. A connection or foreground identity
// change invalidates it. The service still checks consent on every input.
type foregroundRouteKey struct {
	window secureinput.ForegroundIdentity
	client *secureinput.Client
	epoch uint64
}
var foregroundRoute foregroundRouteKey
var foregroundRouteValid bool
var foregroundNeedsBroker bool
var foregroundInputBlocked bool
var foregroundConfirmedAfter time.Time
var foregroundRouteCheckedAt time.Time
var foregroundRouteWake = make(chan struct{}, 1)
var foregroundMouseDiscardLogged bool

var foregroundEventCallback = syscall.NewCallback(func(_ uintptr, _ uint32, _ uintptr, _ int32, _ int32, _ uint32, _ uint32) uintptr {
	switch role.Load() {
	case 1:
		requestControllerForegroundRefresh()
	case 2:
		if !connected.Load() {
			break
		}
		select {
		case foregroundRouteWake <- struct{}{}:
		default:
		}
	}
	return 0
})

func watchForegroundChanges() uintptr {
	const eventSystemForeground = 0x0003
	const winEventOutOfContext = 0
	hook, _, _ := proc(u, "SetWinEventHook").Call(
		eventSystemForeground, eventSystemForeground, 0, foregroundEventCallback,
		0, 0, winEventOutOfContext,
	)
	return hook
}

func refreshForegroundRoute() {
	if !desktopReady.Load() || !connected.Load() || role.Load()!=2 {
		foregroundRouteValid=false
		foregroundNeedsBroker=false
		foregroundInputBlocked=false
		foregroundIsElevated.Store(false)
		return
	}
	k:=foregroundRouteKey{secureinput.CurrentForeground(),currentSecureClient(),linkEpoch.Load()}
	if foregroundRouteValid && foregroundRoute==k && !retryBlockedForeground(foregroundInputBlocked,foregroundRouteCheckedAt,time.Now()) {return}
	foregroundRouteCheckedAt=time.Now()
	changed:=!foregroundRouteValid || foregroundRoute!=k
	wasBlocked:=foregroundInputBlocked
	foregroundRoute=k
	foregroundRouteValid=true
	foregroundNeedsBroker=false
	foregroundInputBlocked=false
	if changed {foregroundMouseDiscardLogged=false}
	foregroundIsElevated.Store(false)
	secureCursorValid.Store(false)
	switch secureinput.QueryForegroundPermission(k.window) {
	case secureinput.PermissionOrdinary:
		if wasBlocked {
			foregroundConfirmedAfter=time.Now()
			diagnostic("foreground permission recovered: ordinary route")
		}
		return
	case secureinput.PermissionElevated:
		if wasBlocked {foregroundConfirmedAfter=time.Now()}
		foregroundIsElevated.Store(true)
		return
	}
	foregroundNeedsBroker=true
	foregroundInputBlocked=true
	if k.client==nil {
		if changed {diagnostic("foreground permission unknown: broker unavailable")}
		return
	}
	res,err:=k.client.Probe()
	foregroundConfirmedAfter=time.Now()
	if err!=nil {dropSecureClient(k.client);return}
	sameWindow:=secureinput.CurrentForeground()==k.window && inputDesktopReady()
	sameConnection:=currentSecureClient()==k.client && linkEpoch.Load()==k.epoch && connected.Load() && role.Load()==2
	if !sameWindow || !sameConnection {foregroundRouteValid=false;return}
	if foregroundProbeAccepted(res.Status==secureinput.StatusAccepted,res.Surface,sameWindow,sameConnection) {
		foregroundInputBlocked=false
		foregroundIsElevated.Store(true)
		rememberSecureCursor(res)
		diagnostic("foreground token query unavailable: approved broker route")
	} else if changed {
		diagnostic("foreground token query unavailable: broker did not approve input")
	}
}

// If focus changes during an input batch, wait for the next event's fresh
// classification rather than using the previous unknown window's result.
func foregroundRouteBlocked() bool {
	if !desktopReady.Load() {return false}
	return foregroundNeedsBroker && (foregroundInputBlocked || !foregroundRouteValid ||
		secureinput.CurrentForeground()!=foregroundRoute.window ||
		currentSecureClient()!=foregroundRoute.client || linkEpoch.Load()!=foregroundRoute.epoch)
}
func skipUnconfirmedForegroundInput(item incomingInput) bool {
	p:=item.p
	heldRelease:=false
	switch p.T {
	case "mouse":
		b,_,up:=mouseButton(p.A,p.B)
		_,held:=remoteHeldButtons[b]
		heldRelease=up&&held
	case "key":
		_,held:=remoteHeldKeys[p.A]
		heldRelease=p.X&2!=0&&held
	}
	discrete:=p.T=="mouse"||p.T=="key"
	discard := discardUnconfirmedInput(item.received,foregroundConfirmedAfter,discrete,heldRelease) ||
		(discrete && foregroundRouteBlocked() && !heldRelease)
	if discard && p.T == "mouse" && !foregroundMouseDiscardLogged {
		diagnostic("receiver mouse input discarded: foreground confirmation pending or changed")
		foregroundMouseDiscardLogged = true
	}
	return discard
}
