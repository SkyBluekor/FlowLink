//go:build windows && amd64

package secureinput

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"syscall"
	"unsafe"

	"flowlink/internal/servicestatus"
)

var clientK=syscall.NewLazyDLL("kernel32.dll")
var clientCreateFile=clientK.NewProc("CreateFileW")
var clientWaitPipe=clientK.NewProc("WaitNamedPipeW")
var clientServerPID=clientK.NewProc("GetNamedPipeServerProcessId")

type Client struct{
	mu sync.Mutex
	file *os.File
	seq uint64
	last Response
	closed atomic.Bool
	lastHealth atomic.Int64
}

func brokerError(stage string,e error)error{
	var code syscall.Errno
	if errors.As(e,&code){return fmt.Errorf("%s (win32=%d): %w",stage,uint32(code),e)}
	return fmt.Errorf("%s: %w",stage,e)
}

func verifyRegisteredServer(h uintptr,expected string)error{
	var pid uint32
	ok,_,e:=clientServerPID.Call(h,uintptr(unsafe.Pointer(&pid)))
	if ok==0{return brokerError("GetNamedPipeServerProcessId",e)}
	identity,err:=servicestatus.QueryRegisteredIdentity()
	if err!=nil{return brokerError("SCM identity query",err)}
	if !identity.MatchesServer(pid,expected)||!protectedInstall(expected){
		return errors.New("SCM identity mismatch: service PID, own-process type, account or protected path")
	}
	return nil
}

// IsServiceModeApp identifies the machine installation for startup/UI only.
// It does not grant access to the broker or replace either endpoint's checks.
func IsServiceModeApp(exe string) bool {
	if !strings.EqualFold(filepath.Base(exe), "FlowLink.exe") {
		return false
	}
	return protectedInstall(exe) && protectedInstall(filepath.Join(filepath.Dir(exe), "FlowLinkService.exe"))
}

func Open(peer [32]byte,epoch uint64)(*Client,error){
	if peer==[32]byte{}||epoch==0{return nil,errors.New("missing authenticated link identity")}
	exe,e:=os.Executable();if e!=nil{return nil,brokerError("app executable path",e)}
	serviceExe:=filepath.Join(filepath.Dir(exe),"FlowLinkService.exe")
	if !protectedInstall(serviceExe)||!protectedInstall(exe){return nil,errors.New("FlowLink must be installed in protected Program Files for service mode")}
	name:=utf16(inputPipeName)
	ok,_,e:=clientWaitPipe.Call(uintptr(unsafe.Pointer(name)),1500)
	if ok==0{return nil,brokerError("WaitNamedPipeW",e)}
	// Identification-only SQOS: a pipe server must not impersonate this app.
	const identificationSQOS=0x00110000
	h,_,e:=clientCreateFile.Call(uintptr(unsafe.Pointer(name)),0xC0000000,0,0,3,identificationSQOS,0)
	if h==0||h==^uintptr(0){return nil,brokerError("CreateFileW pipe",e)}
	if err:=verifyRegisteredServer(h,serviceExe);err!=nil{syscall.CloseHandle(syscall.Handle(h));return nil,err}
	f:=os.NewFile(h,inputPipeName)
	c:=&Client{file:f,seq:1}
	b,err:=c.exchange((Hello{Epoch:epoch,Peer:peer}).Encode(),"hello")
	if err!=nil{c.Close();return nil,err}
	resp,err:=DecodeResponse(b)
	if err!=nil||resp.Status!=StatusAccepted||resp.Sequence!=1{c.Close();return nil,errors.New("hello rejected by service")}
	if err=c.Health();err!=nil{c.Close();return nil,err}
	// Recheck the same pipe endpoint after the non-input handshake.
	if err=verifyRegisteredServer(h,serviceExe);err!=nil{c.Close();return nil,err}
	return c,nil
}

// All exchanges are serialized by the caller. Closing a Windows pipe
// interrupts pending I/O; the liveness flag is cleared before close.
func (c *Client) exchange(b []byte,stage string)([]byte,error){
	if c.closed.Load(){return nil,errors.New("secure input service disconnected")}
	timer:=time.AfterFunc(750*time.Millisecond,func(){c.Close()})
	defer timer.Stop()
	if e:=writeFull(c.file,b);e!=nil{c.Close();return nil,brokerError(stage+" write",e)}
	out,e:=readFull(c.file,ResponseSize)
	if e!=nil{c.Close();return nil,brokerError(stage+" read",e)}
	if !timer.Stop()||c.closed.Load(){c.Close();return nil,fmt.Errorf("%s: service response timeout or disconnect",stage)}
	return out,nil
}

func (c *Client) send(r Request)(Response,error){
	c.mu.Lock();defer c.mu.Unlock()
	if c.closed.Load(){return Response{},errors.New("secure input service disconnected")}
	c.seq++
	if c.seq==0{c.Close();return Response{},errors.New("secure input sequence exhausted")}
	r.Sequence=c.seq
	b,e:=r.Encode();if e!=nil{return Response{},e}
	out,e:=c.exchange(b,fmt.Sprintf("request kind=%d",r.Kind));if e!=nil{return Response{},e}
	resp,e:=DecodeResponse(out);if e!=nil{c.Close();return Response{},brokerError("decode service response",e)}
	if resp.Sequence!=r.Sequence{c.Close();return Response{},errors.New("secure input sequence mismatch")}
	if r.Kind!=KindHealth{c.last=resp}
	return resp,nil
}

// Health checks communication, not whether UAC or elevated input is allowed.
// It cannot grant scopes or generate keyboard/mouse events.
func(c *Client) Health()error{
	res,e:=c.send(Request{Kind:KindHealth})
	if e!=nil{c.Close();return e}
	if res.Status!=StatusAccepted||res.Surface!=0||res.X!=0||res.Y!=0{
		c.Close();return errors.New("invalid broker health response")
	}
	if c.closed.Load(){return errors.New("secure input service disconnected")}
	c.lastHealth.Store(time.Now().UnixNano())
	return nil
}
func(c *Client) Healthy()bool{
	if c==nil||c.closed.Load(){return false}
	age:=time.Now().UnixNano()-c.lastHealth.Load()
	return age>=0&&age<int64(5*time.Second)
}
func (c *Client) Probe()(Response,error){return c.send(Request{Kind:KindProbe})}
func (c *Client) Inject(r Request)(Response,error){return c.send(r)}
func (c *Client) LastPosition()(int32,int32,bool){
	c.mu.Lock();defer c.mu.Unlock()
	return c.last.X,c.last.Y,!c.closed.Load()&&c.last.Status==StatusAccepted
}
func (c *Client) Close(){
	if c==nil{return}
	c.lastHealth.Store(0)
	if c.closed.CompareAndSwap(false,true)&&c.file!=nil{_ = c.file.Close()}
}
// WindowIdentity is a read-only snapshot; the desktop agent authorizes input.
type WindowIdentity struct { Window uintptr; PID uint32 }
func CurrentForeground() WindowIdentity {
	h,_,_:=getForeground.Call()
	return windowIdentity(h)
}

func windowIdentity(h uintptr) WindowIdentity {
	var pid uint32
	if h!=0 { getWindowPID.Call(h,uintptr(unsafe.Pointer(&pid))) }
	return WindowIdentity{h,pid}
}

// ForegroundPermission distinguishes a successful ordinary-token query from
// access denied (or another indeterminate query failure).
type ForegroundPermission uint8
const (
	PermissionUnknown ForegroundPermission = iota
	PermissionOrdinary
	PermissionElevated
)
func QueryWindowPermission(id WindowIdentity) ForegroundPermission {
	if id.Window==0 {return PermissionOrdinary}
	if id.PID==0 {return PermissionUnknown}
	p,_,_:=openProcess.Call(0x1000,0,uintptr(id.PID))
	if p==0{return PermissionUnknown}
	defer closeHandle.Call(p)
	var token uintptr
	ok,_,_:=openToken.Call(p,0x0008,uintptr(unsafe.Pointer(&token)))
	if ok==0{return PermissionUnknown}
	defer closeHandle.Call(token)
	var elevation tokenElevation
	var needed uint32
	ok,_,_=getTokenInfo.Call(token,20,uintptr(unsafe.Pointer(&elevation)),unsafe.Sizeof(elevation),uintptr(unsafe.Pointer(&needed)))
	if ok==0{return PermissionUnknown}
	if elevation.Elevated!=0{return PermissionElevated}
	return PermissionOrdinary
}
