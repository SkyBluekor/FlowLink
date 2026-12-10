//go:build windows && amd64

package secureinput

import (
	"time"
	"syscall"
	"unsafe"
)

type ConsentFlags struct {Installed bool; ElevatedWindows bool; UAC bool; LockScreen bool}
func ReadConsentFlags()ConsentFlags{
	c,e:=consentFromRegistry()
	if e!=nil{return ConsentFlags{}}
	return ConsentFlags{Installed:c.LocalAdminApproved,ElevatedWindows:c.Scopes&1!=0,UAC:c.Scopes&2!=0,LockScreen:c.Scopes&4!=0}
}

type AgentRuntimeStatus struct {
	DefaultReady bool
	WinlogonReady bool
	Fresh bool
	StartError string
}
func ReadAgentRuntimeStatus() AgentRuntimeStatus {
	const hklm uintptr=0x80000002
	const keyRead=0x20019
	var key uintptr
	ok,_,_:=regOpen.Call(hklm,uintptr(unsafe.Pointer(utf16(`SOFTWARE\FlowLink\SecureInput`))),0,keyRead,uintptr(unsafe.Pointer(&key)))
	if ok!=0{return AgentRuntimeStatus{}}
	defer regClose.Call(key)
	read:=func(name string)uint32{
		var typ uint32;var size uint32=4;var value uint32
		rc,_,_:=regQuery.Call(key,uintptr(unsafe.Pointer(utf16(name))),0,uintptr(unsafe.Pointer(&typ)),uintptr(unsafe.Pointer(&value)),uintptr(unsafe.Pointer(&size)))
		if rc!=0||typ!=4||size!=4{return 0}
		return value
	}
	updated:=read("AgentStatusUpdated")
	now:=uint32(time.Now().Unix())
	fresh:=updated!=0&&now>=updated&&now-updated<=5
	var message [512]uint16
	var typ uint32
	size:=uint32(len(message)*2)
	rc,_,_:=regQuery.Call(key,uintptr(unsafe.Pointer(utf16("AgentStartError"))),0,uintptr(unsafe.Pointer(&typ)),uintptr(unsafe.Pointer(&message[0])),uintptr(unsafe.Pointer(&size)))
	detail:=""
	if rc==0&&typ==1&&size<=uint32(len(message)*2){detail=syscall.UTF16ToString(message[:])}
	return AgentRuntimeStatus{DefaultReady:read("AgentDefaultReady")==1,WinlogonReady:read("AgentWinlogonReady")==1,Fresh:fresh,StartError:detail}
}
