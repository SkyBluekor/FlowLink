//go:build windows && amd64

// FlowLinkService is a development-only local service host. It deliberately
// has no input injection, network listener, process launching, or desktop
// attachment. Installing a production service is not supported yet.
package main

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
	"flowlink/internal/servicestate"
	"flowlink/internal/servicestatus"
)

const (
	serviceName=servicestatus.ServiceName
	ownProcess=0x10
	stopped=1
	startPending=2
	stopPending=3
	running=4
	controlStop=1
	controlInterrogate=4
	controlShutdown=5
	controlSessionChange=14
	acceptStop=1
	acceptShutdown=4
	acceptSessionChange=0x80
)
type status struct {
	Type, State, Controls, Win32Exit, ServiceExit, CheckPoint, WaitHint uint32
}
type entry struct {
	Name *uint16
	Main uintptr
}
var adv=syscall.NewLazyDLL("advapi32.dll")
var register=adv.NewProc("RegisterServiceCtrlHandlerExW")
var report=adv.NewProc("SetServiceStatus")
var dispatcher=adv.NewProc("StartServiceCtrlDispatcherW")
var host servicestate.Runtime
var stop=make(chan struct{})
var stopOnce sync.Once
var statusMu sync.Mutex
var handle uintptr
var current status
var resultCode uint32
var serviceMainCallback=syscall.NewCallback(serviceMain)
var handlerCallback=syscall.NewCallback(handler)

func publishLocked(s status) bool {
	current=s
	ok,_,_:=report.Call(handle,uintptr(unsafe.Pointer(&current)))
	return ok!=0
}
func handler(control,event uint32,data,context uintptr) uintptr {
	switch control {
	case controlStop,controlShutdown:
		// Invalidate synchronously; never wait for external work in a handler.
		host.Stop()
		stopOnce.Do(func(){
			statusMu.Lock()
			publishLocked(status{Type:ownProcess,State:stopPending,CheckPoint:1,WaitHint:1000})
			statusMu.Unlock()
			close(stop)
		})
	case controlSessionChange:
		// Conservative: revoke on any session transition, including lock,
		// logoff and session switching. No automatic grant renewal.
		host.Invalidate()
	case controlInterrogate:
		statusMu.Lock()
		publishLocked(current)
		statusMu.Unlock()
	default:
		return 120 // ERROR_CALL_NOT_IMPLEMENTED
	}
	return 0
}
func serviceMain(argc uint32,argv uintptr) uintptr {
	name,_:=syscall.UTF16PtrFromString(serviceName)
	h,_,_:=register.Call(uintptr(unsafe.Pointer(name)),handlerCallback,0)
	if h==0 {resultCode=1;return 0}
	statusMu.Lock()
	handle=h
	if !publishLocked(status{Type:ownProcess,State:startPending,CheckPoint:1,WaitHint:1000}) {
		resultCode=2
		statusMu.Unlock()
		return 0
	}
	if !host.Start() || !publishLocked(status{Type:ownProcess,State:running,Controls:acceptStop|acceptShutdown|acceptSessionChange}) {
		host.Stop()
		resultCode=3
		publishLocked(status{Type:ownProcess,State:stopped,Win32Exit:1066,ServiceExit:3})
		statusMu.Unlock()
		return 0
	}
	statusMu.Unlock()
	<-stop
	host.Stop()
	statusMu.Lock()
	publishLocked(status{Type:ownProcess,State:stopped})
	statusMu.Unlock()
	return 0
}
func main() {
	runtime.LockOSThread()
	name,_:=syscall.UTF16PtrFromString(serviceName)
	table:=[2]entry{{Name:name,Main:serviceMainCallback},{}}
	ok,_,err:=dispatcher.Call(uintptr(unsafe.Pointer(&table[0])))
	runtime.KeepAlive(table)
	if ok==0 || resultCode!=0 {
		fmt.Fprintln(os.Stderr,"FlowLink service preview requires SCM:",err,resultCode)
		os.Exit(1)
	}
}
