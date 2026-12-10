//go:build windows && amd64

package secureinput

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"flowlink/internal/servicepolicy"
	"flowlink/internal/servicestate"
)

const inputPipeName = `\\.\pipe\FlowLink.Input.v1`
const (
	pipeDuplex=0x00000003
	pipeFirstInstance=0x00080000
	pipeByte=0
	pipeWaitMode=0
	inputPipeRejectRemote=0x00000008
	fileAttributeReparse=0x00000400
	tokenUserClass=1
	tokenStatisticsClass=10
	tokenQueryAccess=0x0008
	processQueryLimitedInfo=0x1000
	errorPipeConnectedServer syscall.Errno=535
)

var serverK=syscall.NewLazyDLL("kernel32.dll")
var serverA=syscall.NewLazyDLL("advapi32.dll")
var serverWTS=syscall.NewLazyDLL("wtsapi32.dll")
var getActiveSession=serverK.NewProc("WTSGetActiveConsoleSessionId")
var createPipe=serverK.NewProc("CreateNamedPipeW")
var connectPipe=serverK.NewProc("ConnectNamedPipe")
var getClientPID=serverK.NewProc("GetNamedPipeClientProcessId")
var convertSDDL=serverA.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
var freeLocal=serverK.NewProc("LocalFree")
var queryUserToken=serverWTS.NewProc("WTSQueryUserToken")
var procSession=serverK.NewProc("ProcessIdToSessionId")
var openProc=serverK.NewProc("OpenProcess")
var openProcToken=serverA.NewProc("OpenProcessToken")
var tokenInfo=serverA.NewProc("GetTokenInformation")
var sidToString=serverA.NewProc("ConvertSidToStringSidW")
var regOpen=serverA.NewProc("RegOpenKeyExW")
var regQuery=serverA.NewProc("RegQueryValueExW")
var regClose=serverA.NewProc("RegCloseKey")
var queryImagePath=serverK.NewProc("QueryFullProcessImageNameW")
var getAttrs=serverK.NewProc("GetFileAttributesW")
var cancelPipeIO=serverK.NewProc("CancelIoEx")

type pipeSecurityAttributes struct{Length uint32;Pad uint32;Descriptor uintptr;Inherit int32;Pad2 uint32}
type sidAttributes struct{SID uintptr;Attributes uint32;Pad uint32}
type tokenLUID struct{Low uint32;High int32}
type tokenStats struct{
	TokenID,AuthenticationID tokenLUID
	Expiration int64
	TokenType,ImpersonationLevel,DynamicCharged,DynamicAvailable,GroupCount,PrivilegeCount uint32
	ModifiedID tokenLUID
}
type clientIdentity struct{PID,Session uint32;Path,SID string;Logon uint64}

func utf16(s string)*uint16{p,_:=syscall.UTF16PtrFromString(s);return p}
func fileAttrs(path string)(uint32,bool){v,_,_:=getAttrs.Call(uintptr(unsafe.Pointer(utf16(path))));return uint32(v),v!=^uintptr(0)}
func noReparse(path string)bool{a,ok:=fileAttrs(path);return ok&&a&fileAttributeReparse==0}
func protectedInstall(exe string)bool{
	pf:=os.Getenv("ProgramFiles");if pf==""{return false}
	dir:=filepath.Dir(exe)
	if !strings.EqualFold(filepath.Clean(dir),filepath.Clean(filepath.Join(pf,"FlowLink"))){return false}
	return noReparse(dir)&&noReparse(exe)
}
func tokenSID(token uintptr)(string,error){
	buf:=make([]byte,1024);var needed uint32
	ok,_,e:=tokenInfo.Call(token,tokenUserClass,uintptr(unsafe.Pointer(&buf[0])),uintptr(len(buf)),uintptr(unsafe.Pointer(&needed)))
	if ok==0{return "",e}
	sid:=(*sidAttributes)(unsafe.Pointer(&buf[0])).SID
	var out uintptr
	ok,_,e= sidToString.Call(sid,uintptr(unsafe.Pointer(&out)))
	if ok==0{return "",e}
	defer freeLocal.Call(out)
	return syscall.UTF16ToString((*[32768]uint16)(unsafe.Pointer(out))[:]),nil
}
func tokenLogonID(token uintptr)(uint64,error){
	buf:=make([]byte,256);var needed uint32
	ok,_,e:=tokenInfo.Call(token,tokenStatisticsClass,uintptr(unsafe.Pointer(&buf[0])),uintptr(len(buf)),uintptr(unsafe.Pointer(&needed)))
	if ok==0{return 0,e}
	s:=(*tokenStats)(unsafe.Pointer(&buf[0]))
	return uint64(uint32(s.AuthenticationID.Low))|(uint64(uint32(s.AuthenticationID.High))<<32),nil
}
func sessionUser(session uint32)(string,uint64,error){
	var token uintptr
	ok,_,e:=queryUserToken.Call(uintptr(session),uintptr(unsafe.Pointer(&token)))
	if ok==0{return "",0,e}
	defer syscall.CloseHandle(syscall.Handle(token))
	sid,e:=tokenSID(token);if e!=nil{return "",0,e}
	logon,e:=tokenLogonID(token);return sid,logon,e
}
func processIdentity(pid uint32)(clientIdentity,error){
	var out clientIdentity;out.PID=pid
	h,_,e:=openProc.Call(processQueryLimitedInfo,0,uintptr(pid))
	if h==0{return out,e};defer syscall.CloseHandle(syscall.Handle(h))
	var n uint32=1024;buf:=make([]uint16,n)
	ok,_,e:=queryImagePath.Call(h,0,uintptr(unsafe.Pointer(&buf[0])),uintptr(unsafe.Pointer(&n)))
	if ok==0{return out,e};out.Path=syscall.UTF16ToString(buf[:n])
	var session uint32
	ok,_,e=procSession.Call(uintptr(pid),uintptr(unsafe.Pointer(&session)))
	if ok==0{return out,e};out.Session=session
	var token uintptr
	ok,_,e=openProcToken.Call(h,tokenQueryAccess,uintptr(unsafe.Pointer(&token)))
	if ok==0{return out,e};defer syscall.CloseHandle(syscall.Handle(token))
	out.SID,e=tokenSID(token);if e!=nil{return out,e}
	out.Logon,e=tokenLogonID(token);return out,e
}
func verifyClient(pipe uintptr,exe string,session uint32,userSID string,logon uint64) (clientIdentity,error){
	var pid uint32
	ok,_,e:=getClientPID.Call(pipe,uintptr(unsafe.Pointer(&pid)))
	if ok==0||pid==0{return clientIdentity{},e}
	id,e:=processIdentity(pid);if e!=nil{return id,e}
	expected:=filepath.Join(filepath.Dir(exe),"FlowLink.exe")
	if !strings.EqualFold(filepath.Clean(id.Path),filepath.Clean(expected))||!strings.EqualFold(id.SID,userSID)||id.Session!=session||id.Logon!=logon {
		return id,errors.New("untrusted FlowLink pipe client")
	}
	if !noReparse(id.Path){return id,errors.New("client image is a reparse point")}
	return id,nil
}
func pipeForUser(userSID string)(uintptr,uintptr,error){
	sddl:="D:P(A;;GA;;;SY)(A;;GRGW;;;"+userSID+")"
	var sd uintptr
	ok,_,e:=convertSDDL.Call(uintptr(unsafe.Pointer(utf16(sddl))),1,uintptr(unsafe.Pointer(&sd)),0)
	if ok==0{return 0,0,e}
	sa:=pipeSecurityAttributes{Length:uint32(unsafe.Sizeof(pipeSecurityAttributes{})),Descriptor:sd}
	name:=utf16(inputPipeName)
	h,_,e:=createPipe.Call(uintptr(unsafe.Pointer(name)),pipeDuplex|pipeFirstInstance,pipeByte|pipeWaitMode|inputPipeRejectRemote,1,4096,4096,0,uintptr(unsafe.Pointer(&sa)))
	freeLocal.Call(sd)
	if h==0||h==^uintptr(0){return 0,0,e}
	return h,sd,nil
}
func consentFromRegistry()(servicepolicy.Consent,error){
	var c servicepolicy.Consent
	const hklm uintptr=0x80000002
	const keyRead=0x20019
	var key uintptr
	ok,_,_:=regOpen.Call(hklm,uintptr(unsafe.Pointer(utf16(`SOFTWARE\FlowLink\SecureInput`))),0,keyRead,uintptr(unsafe.Pointer(&key)))
	if ok!=0{return c,fmt.Errorf("secure input consent unavailable: %d",ok)}
	defer regClose.Call(key)
	read:=func(name string)uint32{
		var typ uint32;var size uint32=4;var value uint32
		rc,_,_:=regQuery.Call(key,uintptr(unsafe.Pointer(utf16(name))),0,uintptr(unsafe.Pointer(&typ)),uintptr(unsafe.Pointer(&value)),uintptr(unsafe.Pointer(&size)))
		if rc!=0||typ!=4||size!=4{return 0};return value
	}
	enabled:=read("Enabled")
	if enabled!=1{return c,nil}
	var scopes servicepolicy.Scope
	if read("ElevatedWindows")==1{scopes|=servicepolicy.ElevatedWindow}
	if read("UAC")==1{scopes|=servicepolicy.ElevationPrompt}
	if read("LockScreen")==1{scopes|=servicepolicy.LockScreen}
	rev:=read("Revision");if rev==0{return c,errors.New("secure input consent revision missing")}
	c=servicepolicy.Consent{LocalAdminApproved:true,Scopes:scopes,Revision:uint64(rev)}
	return c,nil
}
type pipeHandle struct{h syscall.Handle}
func (p pipeHandle) Read(b []byte)(int,error){var n uint32;e:=syscall.ReadFile(p.h,b,&n,nil);return int(n),e}
func (p pipeHandle) Write(b []byte)(int,error){var n uint32;e:=syscall.WriteFile(p.h,b,&n,nil);return int(n),e}
func writeFull(w io.Writer,b []byte)error{
	for len(b)>0{n,e:=w.Write(b);if e!=nil{return e};if n==0{return io.ErrShortWrite};b=b[n:]}
	return nil
}
func readFull(r io.Reader,n int)([]byte,error){b:=make([]byte,n);_,e:=io.ReadFull(r,b);return b,e}

// ServeInput is a local-only broker. It accepts one protected installed app,
// binds the pipe to one live authenticated link, and checks local consent on
// every event. Remote peers never receive this pipe or service credentials.
func ServeInput(manager *Manager,host *servicestate.Runtime,exe string,stop <-chan struct{},sessionChanged <-chan struct{}){
	if manager==nil||host==nil||!protectedInstall(exe){return}
	for{
		select{case <-stop:return;default:}
		session,_,_:=getActiveSession.Call()
		if session==0xffffffff{time.Sleep(time.Second);continue}
		userSID,logon,e:=sessionUser(uint32(session));if e!=nil{time.Sleep(time.Second);continue}
		h,_,e:=pipeForUser(userSID);if e!=nil{time.Sleep(time.Second);continue}
		connected:=make(chan error,1)
		go func(){ok,_,err:=connectPipe.Call(h,0);if ok!=0||err==errorPipeConnectedServer{connected<-nil}else{connected<-err}}()
		select{
		case <-stop:cancelPipeIO.Call(h,0);syscall.CloseHandle(syscall.Handle(h));return
		case <-sessionChanged:cancelPipeIO.Call(h,0);syscall.CloseHandle(syscall.Handle(h));continue
		case <-time.After(30*time.Second):cancelPipeIO.Call(h,0);syscall.CloseHandle(syscall.Handle(h));continue
		case e=<-connected:if e!=nil{syscall.CloseHandle(syscall.Handle(h));continue}
		}
		id,e:=verifyClient(h,exe,uint32(session),userSID,logon)
		if e==nil{
			done:=make(chan struct{})
			go func(){serveClient(h,id,manager,host);close(done)}()
			select{
			case <-stop:
				syscall.CloseHandle(syscall.Handle(h));<-done;return
			case <-sessionChanged:
				syscall.CloseHandle(syscall.Handle(h));<-done
			case <-done:
				syscall.CloseHandle(syscall.Handle(h))
			}
		}else{syscall.CloseHandle(syscall.Handle(h))}
	}
}
func serveClient(h uintptr,id clientIdentity,manager *Manager,host *servicestate.Runtime){
	f:=pipeHandle{syscall.Handle(h)}
	b,e:=readFull(f,HelloSize);if e!=nil{return}
	hello,e:=DecodeHello(b);if e!=nil{return}
	binding:=servicepolicy.Binding{UserSID:id.SID,SessionID:id.Session,LogonID:id.Logon,PeerIdentity:hello.Peer,LinkEpoch:hello.Epoch}
	if !bindingValid(binding){return}
	if writeFull(f,(Response{Status:StatusAccepted,Sequence:1}).Encode())!=nil{return}
	for{
		b,e=readFull(f,RequestSize);if e!=nil{return}
		req,e:=DecodeRequest(b);if e!=nil{return}
		// Liveness is deliberately separate from permission checks and input.
		// It neither creates a grant nor contacts an input agent.
		if req.Kind==KindHealth {
			if writeFull(f,(Response{Status:StatusAccepted,Sequence:req.Sequence}).Encode())!=nil{return}
			continue
		}
		now:=time.Now()
		consent,e:=consentFromRegistry()
		if e!=nil||!consent.LocalAdminApproved||consent.Scopes==0{
			_ = writeFull(f,(Response{Status:StatusDenied,Sequence:req.Sequence}).Encode());continue
		}
		evidence:=servicepolicy.Evidence{ComponentVerified:true,ProtectedConfiguration:true,LocalCallerVerified:true,PeerAuthenticated:true,SessionCurrent:true,LinkLive:true}
		_,generation:=host.Snapshot()
		if !host.SetGrant(generation,evidence,consent,binding,now,time.Second){
			_ = writeFull(f,(Response{Status:StatusDenied,Sequence:req.Sequence}).Encode());continue
		}
		var allowed uint32
		for _,surface:=range []servicepolicy.Surface{servicepolicy.OrdinaryElevatedWindow,servicepolicy.UACPrompt,servicepolicy.LockedDesktop}{
			if host.Allows(evidence,consent,binding,surface,now){allowed|=1<<(uint32(surface)-1)}
		}
		if allowed==0{
			_ = writeFull(f,(Response{Status:StatusDenied,Sequence:req.Sequence}).Encode());continue
		}
		res,e:=manager.Inject(req,allowed)
		if e!=nil{res=Response{Status:StatusUnavailable,Sequence:req.Sequence}}
		_ = writeFull(f,res.Encode())
	}
}
func bindingValid(b servicepolicy.Binding)bool{return b.UserSID!=""&&b.LogonID!=0&&b.PeerIdentity!=[32]byte{}&&b.LinkEpoch!=0}
