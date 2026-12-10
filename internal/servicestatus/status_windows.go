//go:build windows && amd64

package servicestatus

import (
	"fmt"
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

// QueryRegisteredIdentity requests only SERVICE_QUERY_STATUS and
// SERVICE_QUERY_CONFIG for the fixed local service. No process/token access
// or changes to SCM permissions are required.
func QueryRegisteredIdentity() (RegisteredIdentity,error) {
	var out RegisteredIdentity
	manager,_,e:=openManager.Call(0,0,1)
	if manager==0{return out,fmt.Errorf("OpenSCManagerW: %w",e)}
	defer closeService.Call(manager)
	name,_:=syscall.UTF16PtrFromString(ServiceName)
	h,_,e:=openService.Call(manager,uintptr(unsafe.Pointer(name)),5)
	if h==0{return out,fmt.Errorf("OpenServiceW (query only): %w",e)}
	defer closeService.Call(h)
	var s processStatus
	var needed uint32
	ok,_,e:=queryStatus.Call(h,0,uintptr(unsafe.Pointer(&s)),unsafe.Sizeof(s),uintptr(unsafe.Pointer(&needed)))
	if ok==0{return out,fmt.Errorf("QueryServiceStatusEx: %w",e)}
	out.Snapshot=Snapshot{State:State(s.Current),ProcessID:s.PID}
	out.ServiceType=s.Type
	if !out.HostRunning(){return out,fmt.Errorf("registered service is not running")}
	// QUERY_SERVICE_CONFIGW on Windows x64, with an aligned, bounded buffer.
	type nativeConfig struct {
		ServiceType,StartType,ErrorControl uint32
		BinaryPath,LoadOrder *uint16
		Tag uint32
		Dependencies,Account,DisplayName *uint16
	}
	var buf [1024]uint64
	queryConfig:=adv.NewProc("QueryServiceConfigW")
	ok,_,e=queryConfig.Call(h,uintptr(unsafe.Pointer(&buf[0])),unsafe.Sizeof(buf),uintptr(unsafe.Pointer(&needed)))
	if ok==0{return out,fmt.Errorf("QueryServiceConfigW: %w",e)}
	cfg:=(*nativeConfig)(unsafe.Pointer(&buf[0]))
	readString:=func(p *uint16)(string,error){
		start:=uintptr(unsafe.Pointer(&buf[0]))
		end:=start+unsafe.Sizeof(buf)
		addr:=uintptr(unsafe.Pointer(p))
		if addr<start||addr>=end||addr%2!=0{return "",fmt.Errorf("invalid service config string")}
		v:=unsafe.Slice(p,int((end-addr)/2))
		for i,x:=range v{if x==0{return syscall.UTF16ToString(v[:i]),nil}}
		return "",fmt.Errorf("unterminated service config string")
	}
	out.ConfigType=cfg.ServiceType
	out.BinaryPath,e=readString(cfg.BinaryPath);if e!=nil{return out,e}
	out.Account,e=readString(cfg.Account);if e!=nil{return out,e}
	var after processStatus
	ok,_,e=queryStatus.Call(h,0,uintptr(unsafe.Pointer(&after)),unsafe.Sizeof(after),uintptr(unsafe.Pointer(&needed)))
	if ok==0{return out,fmt.Errorf("QueryServiceStatusEx recheck: %w",e)}
	if after.Current!=s.Current||after.PID!=s.PID||after.Type!=s.Type{return RegisteredIdentity{},fmt.Errorf("service changed while checking identity")}
	return out,nil
}
