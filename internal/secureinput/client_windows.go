//go:build windows && amd64

package secureinput

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"syscall"
	"unsafe"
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
	closed bool
}
func Open(peer [32]byte,epoch uint64)(*Client,error){
	if peer==[32]byte{}||epoch==0{return nil,errors.New("missing authenticated link identity")}
	exe,e:=os.Executable();if e!=nil{return nil,e}
	serviceExe:=filepath.Join(filepath.Dir(exe),"FlowLinkService.exe")
	if !protectedInstall(serviceExe){return nil,errors.New("FlowLink must be installed in protected Program Files for service mode")}
	name:=utf16(inputPipeName)
	clientWaitPipe.Call(uintptr(unsafe.Pointer(name)),1500)
	h,_,e:=clientCreateFile.Call(uintptr(unsafe.Pointer(name)),0xC0000000,0,0,3,0,0)
	if h==0||h==^uintptr(0){return nil,e}
	var pid uint32
	ok,_,e:=clientServerPID.Call(h,uintptr(unsafe.Pointer(&pid)))
	if ok==0||pid==0{syscall.CloseHandle(syscall.Handle(h));return nil,e}
	id,e:=processIdentity(pid)
	if e!=nil{syscall.CloseHandle(syscall.Handle(h));return nil,e}
	if !strings.EqualFold(filepath.Clean(id.Path),filepath.Clean(serviceExe))||!strings.EqualFold(id.SID,"S-1-5-18")||!noReparse(id.Path){
		syscall.CloseHandle(syscall.Handle(h));return nil,errors.New("untrusted secure input service")
	}
	f:=os.NewFile(h,inputPipeName)
	c:=&Client{file:f,seq:1}
	if e=writeFull(f,(Hello{Epoch:epoch,Peer:peer}).Encode());e!=nil{f.Close();return nil,e}
	b,e:=readFull(f,ResponseSize)
	if e!=nil{f.Close();return nil,e}
	resp,e:=DecodeResponse(b)
	if e!=nil||resp.Status!=StatusAccepted||resp.Sequence!=1{f.Close();return nil,errors.New("service rejected input session")}
	return c,nil
}
func (c *Client) send(r Request)(Response,error){
	c.mu.Lock();defer c.mu.Unlock()
	if c.closed||c.file==nil{return Response{},errors.New("secure input service disconnected")}
	c.seq++
	if c.seq==0{c.seq=2}
	r.Sequence=c.seq
	b,e:=r.Encode();if e!=nil{return Response{},e}
	file:=c.file
	expired:=make(chan struct{})
	timer:=time.AfterFunc(750*time.Millisecond,func(){_ = file.Close();close(expired)})
	if e=writeFull(file,b);e!=nil{if !timer.Stop(){<-expired};c.closeLocked();return Response{},e}
	out,e:=readFull(file,ResponseSize);if e!=nil{if !timer.Stop(){<-expired};c.closeLocked();return Response{},e}
	stopped:=timer.Stop()
	if !stopped{<-expired;c.closeLocked();return Response{},errors.New("secure input service timeout")}
	resp,e:=DecodeResponse(out);if e!=nil{c.closeLocked();return Response{},e}
	if resp.Sequence!=r.Sequence{c.closeLocked();return Response{},errors.New("secure input sequence mismatch")}
	c.last=resp
	return resp,nil
}
func (c *Client) Probe()(Response,error){return c.send(Request{Kind:KindProbe})}
func (c *Client) Inject(r Request)(Response,error){return c.send(r)}
func (c *Client) LastPosition()(int32,int32,bool){
	c.mu.Lock();defer c.mu.Unlock()
	return c.last.X,c.last.Y,!c.closed&&c.last.Status==StatusAccepted
}
func (c *Client) closeLocked(){if c.closed{return};c.closed=true;if c.file!=nil{_ = c.file.Close();c.file=nil}}
func (c *Client) Close(){if c==nil{return};c.mu.Lock();defer c.mu.Unlock();c.closeLocked()}
func ForegroundElevated()bool{return foregroundSurface("Default")==1}

