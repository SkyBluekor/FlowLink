//go:build windows && amd64

package secureinput

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

var agentAdv=syscall.NewLazyDLL("advapi32.dll")
var createNamedPipe= syscall.NewLazyDLL("kernel32.dll").NewProc("CreateNamedPipeW")
var connectNamedPipe=syscall.NewLazyDLL("kernel32.dll").NewProc("ConnectNamedPipe")
var cancelIO=syscall.NewLazyDLL("kernel32.dll").NewProc("CancelIoEx")
var toolhelp=syscall.NewLazyDLL("kernel32.dll")
var snapshotProc=toolhelp.NewProc("CreateToolhelp32Snapshot")
var processFirst=toolhelp.NewProc("Process32FirstW")
var processNext=toolhelp.NewProc("Process32NextW")
var processSession=toolhelp.NewProc("ProcessIdToSessionId")
var processOpen=toolhelp.NewProc("OpenProcess")
var tokenOpen=agentAdv.NewProc("OpenProcessToken")
var tokenDuplicate=agentAdv.NewProc("DuplicateTokenEx")
var processCreate=agentAdv.NewProc("CreateProcessAsUserW")
var waitObject=syscall.NewLazyDLL("kernel32.dll").NewProc("WaitForSingleObject")
var terminateProcess=syscall.NewLazyDLL("kernel32.dll").NewProc("TerminateProcess")

const (
	pipeAccessDuplex=0x00000003
	pipeTypeByte=0
	pipeWait=0
	pipeRejectRemote=0x00000008
	tokenQuery=0x0008
	tokenDuplicateAccess=0x0002
	tokenAssignPrimary=0x0001
	tokenAdjustSession=0x0100
	tokenAdjustDefault=0x0080
	maximumAllowed=0x02000000
	securityIdentification=1
	tokenPrimary=1
	createNoWindow=0x08000000
	processQueryLimited=0x1000
	errorPipeConnected syscall.Errno=535
)

type processEntry32 struct {
	Size,Usage,PID uint32
	Heap uintptr
	Module,Threads,Parent uint32
	BasePriority int32
	Flags uint32
	Exe [260]uint16
}
type startupInfo struct {
	CB uint32
	Reserved,Desktop,Title *uint16
	X,Y,XSize,YSize,XCount,YCount,Fill,Flags uint32
	Show,Reserved2 uint16
	ReservedPtr,StdIn,StdOut,StdErr uintptr
}
type processInfo struct {Process,Thread uintptr; PID,TID uint32}

type Agent struct {
	desktop string
	file *os.File
	process uintptr
	mu sync.Mutex
	closed bool
}
type Manager struct {
	mu sync.RWMutex
	agents map[string]*Agent
	exe string
	session uint32
}

func newPipeName(prefix string)(string,error){
	var b [16]byte
	if _,e:=rand.Read(b[:]);e!=nil{return "",e}
	return `\\.\pipe\FlowLink.Agent.`+prefix+hex.EncodeToString(b[:]),nil
}
func findWinlogon(session uint32)(uintptr,error){
	snap,_,e:=snapshotProc.Call(0x00000002,0)
	if snap==^uintptr(0){return 0,e}
	defer syscall.CloseHandle(syscall.Handle(snap))
	var pe processEntry32;pe.Size=uint32(unsafe.Sizeof(pe))
	ok,_,_:=processFirst.Call(snap,uintptr(unsafe.Pointer(&pe)))
	for ok!=0 {
		if strings.EqualFold(syscall.UTF16ToString(pe.Exe[:]),"winlogon.exe") {
			var sid uint32
			v,_,_:=processSession.Call(uintptr(pe.PID),uintptr(unsafe.Pointer(&sid)))
			if v!=0&&sid==session {
				p,_,err:=processOpen.Call(processQueryLimited,0,uintptr(pe.PID))
				if p!=0{return p,nil}
				return 0,err
			}
		}
		ok,_,_ = processNext.Call(snap,uintptr(unsafe.Pointer(&pe)))
	}
	return 0,errors.New("active session winlogon process not found")
}
// Windows command-line arguments use Windows quoting, not Go string literals.
func agentCommandLine(exe,desktop,pipe string) string {
	args:=[]string{exe,"--desktop-agent",desktop,pipe}
	for i:=range args {args[i]=syscall.EscapeArg(args[i])}
	return strings.Join(args," ")
}
func launchAgent(exe,desktop,pipe string,session uint32)(uintptr,error){
	winlogon,e:=findWinlogon(session);if e!=nil{return 0,fmt.Errorf("locate session process: %w",e)};defer syscall.CloseHandle(syscall.Handle(winlogon))
	var token uintptr
	access:=uintptr(tokenQuery|tokenDuplicateAccess|tokenAssignPrimary|tokenAdjustSession|tokenAdjustDefault)
	ok,_,e:=tokenOpen.Call(winlogon,access,uintptr(unsafe.Pointer(&token)))
	if ok==0{return 0,fmt.Errorf("open process token: %w",e)};defer syscall.CloseHandle(syscall.Handle(token))
	var primary uintptr
	ok,_,e=tokenDuplicate.Call(token,maximumAllowed,0,securityIdentification,tokenPrimary,uintptr(unsafe.Pointer(&primary)))
	if ok==0{return 0,fmt.Errorf("duplicate token: %w",e)};defer syscall.CloseHandle(syscall.Handle(primary))
	var si startupInfo
	si.CB=uint32(unsafe.Sizeof(si))
	si.Desktop, _=syscall.UTF16PtrFromString("winsta0\\"+desktop)
	cmd,e:=syscall.UTF16PtrFromString(agentCommandLine(exe,desktop,pipe))
	if e!=nil{return 0,fmt.Errorf("encode agent arguments: %w",e)}
	app,_:=syscall.UTF16PtrFromString(exe)
	cwd,_:=syscall.UTF16PtrFromString(filepath.Dir(exe))
	var pi processInfo
	ok,_,e=processCreate.Call(primary,uintptr(unsafe.Pointer(app)),uintptr(unsafe.Pointer(cmd)),0,0,0,createNoWindow,0,uintptr(unsafe.Pointer(cwd)),uintptr(unsafe.Pointer(&si)),uintptr(unsafe.Pointer(&pi)))
	if ok==0{return 0,fmt.Errorf("create agent process: %w",e)}
	if pi.Thread!=0{syscall.CloseHandle(syscall.Handle(pi.Thread))}
	return pi.Process,nil
}
func startAgent(exe,desktop string,session uint32)(*Agent,error){
	name,e:=newPipeName(strings.ToLower(desktop));if e!=nil{return nil,e}
	name16,_:=syscall.UTF16PtrFromString(name)
	// The default DACL of the LocalSystem service pipe grants SYSTEM and
	// Administrators. Only the SYSTEM agent is expected to connect.
	h,_,e:=createNamedPipe.Call(uintptr(unsafe.Pointer(name16)),pipeAccessDuplex,pipeTypeByte|pipeWait|pipeRejectRemote,1,4096,4096,0,0)
	if h==^uintptr(0)||h==0{return nil,fmt.Errorf("create local pipe: %w",e)}
	ph:=syscall.Handle(h)
	pid,e:=launchAgent(exe,desktop,name,session)
	if e!=nil{syscall.CloseHandle(ph);return nil,e}
	connected:=make(chan error,1)
	go func(){
		ok,_,err:=connectNamedPipe.Call(h,0)
		if ok!=0||err==errorPipeConnected{connected<-nil}else{connected<-err}
	}()
	select{
	case e=<-connected:
	case <-time.After(8*time.Second):
		cancelIO.Call(h,0);syscall.CloseHandle(ph);terminateProcess.Call(pid,1);return nil,errors.New("desktop agent connection timeout")
	}
	if e!=nil{syscall.CloseHandle(ph);terminateProcess.Call(pid,1);return nil,e}
	return &Agent{desktop:desktop,file:os.NewFile(uintptr(ph),name),process:pid},nil
}
func (a *Agent) Inject(r Request)(Response,error){
	a.mu.Lock();defer a.mu.Unlock()
	if a.closed||a.file==nil{return Response{},errors.New("agent unavailable")}
	b,e:=r.Encode();if e!=nil{return Response{},e}
	var timedOut atomic.Bool
	file,process:=a.file,a.process
	expired:=make(chan struct{})
	timer:=time.AfterFunc(750*time.Millisecond,func(){
		timedOut.Store(true)
		_ = file.Close()
		if process!=0{terminateProcess.Call(process,1)}
		close(expired)
	})
	if e=writeFull(file,b);e!=nil{if !timer.Stop(){<-expired};a.closed=true;a.file=nil;terminateProcess.Call(process,1);return Response{},e}
	out:=make([]byte,ResponseSize)
	if _,e=io.ReadFull(file,out);e!=nil{if !timer.Stop(){<-expired};a.closed=true;a.file=nil;terminateProcess.Call(process,1);return Response{},e}
	stopped:=timer.Stop()
	if !stopped{<-expired}
	if timedOut.Load(){a.closed=true;a.file=nil;return Response{},errors.New("desktop agent input timeout")}
	return DecodeResponse(out)
}
func (a *Agent) Alive() bool {
	a.mu.Lock();defer a.mu.Unlock()
	if a.closed||a.process==0{return false}
	v,_,_:=waitObject.Call(a.process,0)
	return v==0x102
}
func (a *Agent) Close(){
	a.mu.Lock();defer a.mu.Unlock()
	if a.closed{if a.process!=0{syscall.CloseHandle(syscall.Handle(a.process));a.process=0};return};a.closed=true
	if a.file!=nil{_ = a.file.Close();a.file=nil}
	if a.process!=0{
		wait,_,_:=waitObject.Call(a.process,3000)
		if wait==0x102{terminateProcess.Call(a.process,1);waitObject.Call(a.process,1000)}
		syscall.CloseHandle(syscall.Handle(a.process));a.process=0
	}
}
func NewManager(exe string,session uint32)*Manager{return &Manager{agents:map[string]*Agent{},exe:exe,session:session}}
func desiredDesktops(scopes uint32) []string {
	var out []string
	if scopes&uint32(1<<0)!=0 {out=append(out,"Default")}
	if scopes&(uint32(1<<1)|uint32(1<<2))!=0 {out=append(out,"Winlogon")}
	return out
}
func (m *Manager) Start()error{
	m.mu.Lock();defer m.mu.Unlock()
	if !protectedInstall(m.exe){return errors.New("service executable must be in protected Program Files\\FlowLink")}
	consent,e:=consentFromRegistry();if e!=nil{return e}
	for _,d:=range desiredDesktops(uint32(consent.Scopes)){
		if _,ok:=m.agents[d];ok{continue}
		a,e:=startAgent(m.exe,d,m.session)
		if e!=nil{
			for _,old:=range m.agents{old.Close()}
			m.agents=map[string]*Agent{}
			return fmt.Errorf("start %s desktop agent: %w",d,e)
		}
		m.agents[d]=a
	}
	return nil
}
func (m *Manager) Inject(r Request,allowedScopes uint32)(Response,error){
	m.mu.RLock();defer m.mu.RUnlock()
	r.AllowedScopes=allowedScopes
	// The Default agent is checked first; it reports inactive on Winlogon.
	for _,d:=range []string{"Default","Winlogon"}{
		a:=m.agents[d];if a==nil{continue}
		res,e:=a.Inject(r);if e!=nil{continue}
		if res.Status!=StatusInactive{return res,nil}
	}
	return Response{Status:StatusInactive,Sequence:r.Sequence},nil
}
func (m *Manager) Close(){
	m.mu.Lock();defer m.mu.Unlock()
	for _,a:=range m.agents{a.Close()}
	m.agents=map[string]*Agent{}
}

func (m *Manager) Probe(sequence uint64,allowedScopes uint32)(Response,error){
	return m.Inject(Request{Kind:KindProbe,Sequence:sequence},allowedScopes)
}

func (m *Manager) Restart(session uint32)error{
	m.Close()
	m.mu.Lock();m.session=session;m.mu.Unlock()
	return m.Start()
}

func (m *Manager) Sync(session uint32) error {
	consent,e:=consentFromRegistry();if e!=nil{return e}
	want:=desiredDesktops(uint32(consent.Scopes))
	m.mu.RLock()
	match:=len(want)==len(m.agents)
	if match {for _,d:=range want{a:=m.agents[d];if a==nil||!a.Alive(){match=false;break}}}
	current:=m.session
	m.mu.RUnlock()
	if match&&current==session{return nil}
	return m.Restart(session)
}
func (m *Manager) Ready()(bool,int){
	m.mu.RLock();defer m.mu.RUnlock()
	n:=0
	for _,a:=range m.agents{if a!=nil{n++}}
	return n>0,n
}

// AgentStatus reports the live helper processes, not merely the SCM service.
// The Winlogon helper serves both UAC and lock/logon scopes.
func (m *Manager) AgentStatus() (defaultReady, winlogonReady bool) {
	if m==nil{return false,false}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if a:=m.agents["Default"];a!=nil{defaultReady=a.Alive()}
	if a:=m.agents["Winlogon"];a!=nil{winlogonReady=a.Alive()}
	return
}
