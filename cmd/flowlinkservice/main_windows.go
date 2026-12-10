//go:build windows && amd64

// FlowLinkService is the protected local input broker. It accepts a local
// authenticated-user pipe and launches narrowly scoped agents on approved
// interactive desktops; it does not expose a remote network listener. Installing a production service is not supported yet.
package main

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
	"flowlink/internal/servicestate"
	"flowlink/internal/servicestatus"
	"flowlink/internal/secureinput"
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
var agentManager *secureinput.Manager
var restartAgents=make(chan struct{},1)
var restartPipe=make(chan struct{},1)
var getActiveSession=syscall.NewLazyDLL("kernel32.dll").NewProc("WTSGetActiveConsoleSessionId")
var stop=make(chan struct{})
var stopOnce sync.Once
var statusMu sync.Mutex
var handle uintptr
var current status
var resultCode uint32
var serviceMainCallback=syscall.NewCallback(serviceMain)
var handlerCallback=syscall.NewCallback(handler)

func consentMessage(s string,flags uintptr){syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0,uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr(s))),uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr("FlowLink"))),flags)}
func agentManagerReady()(bool,int){if agentManager==nil{return false,0};return agentManager.Ready()}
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
		select{case restartAgents<-struct{}{}:default:}
		select{case restartPipe<-struct{}{}:default:}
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
	exe,_:=os.Executable()
	session,_,_:=getActiveSession.Call()
	agentManager=secureinput.NewManager(exe,uint32(session))
	startErr:=agentManager.Start()
	if startErr!=nil{fmt.Fprintln(os.Stderr,"FlowLink desktop agents unavailable:",startErr)}
	secureinput.WriteAgentRuntimeStatus(agentManager,startErr)
	go secureinput.ServeInput(agentManager,&host,exe,stop,restartPipe)
	go func(){
		t:=time.NewTicker(time.Second);defer t.Stop()
		for{
			select{
			case <-stop:
				agentManager.Close();secureinput.WriteAgentRuntimeStatus(nil,nil);return
			case <-restartAgents:
				session,_,_:=getActiveSession.Call()
				err:=agentManager.Restart(uint32(session))
				if err!=nil{fmt.Fprintln(os.Stderr,"FlowLink desktop agent restart failed:",err)}
				secureinput.WriteAgentRuntimeStatus(agentManager,err)
			case <-t.C:
				session,_,_:=getActiveSession.Call()
				err:=agentManager.Sync(uint32(session))
				if err!=nil{fmt.Fprintln(os.Stderr,"FlowLink desktop agent sync failed:",err)}
				secureinput.WriteAgentRuntimeStatus(agentManager,err)
			}
		}
	}()
	<-stop
	host.Stop()
	statusMu.Lock()
	publishLocked(status{Type:ownProcess,State:stopped})
	statusMu.Unlock()
	return 0
}
func main() {
	if len(os.Args)==4&&os.Args[1]=="--consent"{
		if !secureinput.ConfirmConsent(os.Args[2],os.Args[3]){return}
		if err:=secureinput.SetConsent(os.Args[2],os.Args[3]);err!=nil{
			consentMessage("권한 설정을 저장하지 못했습니다.\\n"+err.Error(),0x10)
			os.Exit(1)
		}
		consentMessage("FlowLink 고급 입력 권한이 변경되었습니다.",0x40)
		return
	}
	if len(os.Args)==4&&os.Args[1]=="--desktop-agent"{
		runtime.LockOSThread()
		if err:=secureinput.RunAgent(os.Args[3],os.Args[2]);err!=nil{fmt.Fprintln(os.Stderr,"FlowLink desktop agent:",err);os.Exit(1)}
		return
	}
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
