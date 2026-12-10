//go:build windows && amd64

package main

import (
	"flowlink/internal/secureinput"
	"time"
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

func refreshForegroundRoute() {
	if !desktopReady.Load() || !connected.Load() || role.Load()!=2 {
		foregroundRouteValid=false
		foregroundNeedsBroker=false
		foregroundInputBlocked=false
		foregroundIsElevated.Store(false)
		return
	}
	k:=foregroundRouteKey{secureinput.CurrentForeground(),currentSecureClient(),linkEpoch.Load()}
	if foregroundRouteValid && foregroundRoute==k {return}
	foregroundRoute=k
	foregroundRouteValid=true
	foregroundNeedsBroker=false
	foregroundInputBlocked=false
	foregroundIsElevated.Store(false)
	secureCursorValid.Store(false)
	switch secureinput.QueryForegroundPermission(k.window) {
	case secureinput.PermissionOrdinary:
		return
	case secureinput.PermissionElevated:
		foregroundIsElevated.Store(true)
		return
	}
	foregroundNeedsBroker=true
	foregroundInputBlocked=true
	if k.client==nil {return}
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
	} else {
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
	return discardUnconfirmedInput(item.received,foregroundConfirmedAfter,discrete,heldRelease) ||
		(discrete && foregroundRouteBlocked() && !heldRelease)
}
