//go:build windows && amd64

package servicestatus

import (
	"syscall"
	"unsafe"
)

var adv = syscall.NewLazyDLL("advapi32.dll")
var openManager = adv.NewProc("OpenSCManagerW")
var openService = adv.NewProc("OpenServiceW")
var closeService = adv.NewProc("CloseServiceHandle")
var queryStatus = adv.NewProc("QueryServiceStatusEx")

type processStatus struct {
	Type, Current, Controls, Win32Exit, ServiceExit, CheckPoint, WaitHint, PID, Flags uint32
}

// Query only asks SCM for the status of the fixed service name. It does not
// open a service token, impersonate, elevate, start or change a service.
func Query() (Snapshot,error) {
	manager,_,e:=openManager.Call(0,0,1) // SC_MANAGER_CONNECT
	if manager==0{return Snapshot{},e}
	defer closeService.Call(manager)
	name,_:=syscall.UTF16PtrFromString(ServiceName)
	h,_,e:=openService.Call(manager,uintptr(unsafe.Pointer(name)),4) // SERVICE_QUERY_STATUS
	if h==0 {
		if e==syscall.Errno(1060) {return Snapshot{},nil}
		return Snapshot{},e
	}
	defer closeService.Call(h)
	var s processStatus
	var needed uint32
	ok,_,e:=queryStatus.Call(h,0,uintptr(unsafe.Pointer(&s)),unsafe.Sizeof(s),uintptr(unsafe.Pointer(&needed)))
	if ok==0 {return Snapshot{},e}
	if s.Current<1||s.Current>7 {return Snapshot{},nil}
	return Snapshot{State:State(s.Current),ProcessID:s.PID},nil
}
