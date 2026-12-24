//go:build windows && amd64

package secureinput

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"flowlink/internal/wininput"
)

var agentU=syscall.NewLazyDLL("user32.dll")
var agentK=syscall.NewLazyDLL("kernel32.dll")
var openInputDesktop=agentU.NewProc("OpenInputDesktop")
var closeDesktop=agentU.NewProc("CloseDesktop")
var getObjectInfo=agentU.NewProc("GetUserObjectInformationW")
var getForeground=agentU.NewProc("GetForegroundWindow")
var getWindowPID=agentU.NewProc("GetWindowThreadProcessId")
var getPhysicalCursor=agentU.NewProc("GetPhysicalCursorPos")
var windowFromPhysicalPoint = agentU.NewProc("WindowFromPhysicalPoint")
var getGUIThreadInfo = agentU.NewProc("GetGUIThreadInfo")
var openProcess=agentK.NewProc("OpenProcess")
var closeHandle=agentK.NewProc("CloseHandle")
var queryImage=agentK.NewProc("QueryFullProcessImageNameW")
var openToken=syscall.NewLazyDLL("advapi32.dll").NewProc("OpenProcessToken")
var getTokenInfo=syscall.NewLazyDLL("advapi32.dll").NewProc("GetTokenInformation")

type nativePoint struct{X,Y int32}
type tokenElevation struct{Elevated uint32}

type guiThreadInfo struct {
	size, flags                                       uint32
	active, focus, capture, menuOwner, moveSize, caret uintptr
	caretRect                                         [4]int32
}

// CurrentMouseTarget checks the active input queue's mouse capture first.
// With no capture, the window at the local physical cursor receives the button.
func CurrentMouseTarget() WindowIdentity {
	var info guiThreadInfo
	info.size = uint32(unsafe.Sizeof(info))
	ok, _, _ := getGUIThreadInfo.Call(0, uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		return WindowIdentity{}
	}
	if info.capture != 0 {
		return windowIdentity(info.capture)
	}
	var pos nativePoint
	ok, _, _ = getPhysicalCursor.Call(uintptr(unsafe.Pointer(&pos)))
	if ok == 0 {
		return WindowIdentity{}
	}
	// Windows amd64 passes the eight-byte POINT by value in one register.
	arg := uint64(uint32(pos.X)) | uint64(uint32(pos.Y))<<32
	h, _, _ := windowFromPhysicalPoint.Call(uintptr(arg))
	return windowIdentity(h)
}

func setAgentDPIAwareness() {
	setThreadContext := agentU.NewProc("SetThreadDpiAwarenessContext")
	if setThreadContext.Find() == nil {
		const perMonitorV2 = ^uintptr(3)
		const perMonitorV1 = ^uintptr(2)
		if previous, _, _ := setThreadContext.Call(perMonitorV2); previous != 0 {
			return
		}
		if previous, _, _ := setThreadContext.Call(perMonitorV1); previous != 0 {
			return
		}
	}
	agentU.NewProc("SetProcessDPIAware").Call()
}

func currentInputDesktop() string {
	h,_,_:=openInputDesktop.Call(0,0,0x0001)
	if h==0{return ""}
	defer closeDesktop.Call(h)
	var name [256]uint16
	var needed uint32
	ok,_,_:=getObjectInfo.Call(h,2,uintptr(unsafe.Pointer(&name[0])),uintptr(len(name)*2),uintptr(unsafe.Pointer(&needed)))
	if ok==0{return ""}
	return syscall.UTF16ToString(name[:])
}
func processName(pid uint32) string {
	h,_,_:=openProcess.Call(0x1000,0,uintptr(pid))
	if h==0{return ""}
	defer closeHandle.Call(h)
	var buf [1024]uint16
	n:=uint32(len(buf))
	ok,_,_:=queryImage.Call(h,0,uintptr(unsafe.Pointer(&buf[0])),uintptr(unsafe.Pointer(&n)))
	if ok==0{return ""}
	return strings.ToLower(filepath.Base(syscall.UTF16ToString(buf[:n])))
}
func foregroundSurface(desktop string) uint32 {
	target := CurrentForeground()
	if target.PID == 0 {
		return 0
	}
	if strings.EqualFold(desktop,"Winlogon") {
		switch processName(target.PID) {
		case "consent.exe": return 2 // UAC secure desktop
		case "logonui.exe": return 3 // Windows lock/logon screen
		default: return 0
		}
	}
	if strings.EqualFold(desktop, "Default") && QueryWindowPermission(target) == PermissionElevated {
		return 1
	}
	return 0
}

func authorizedSurface(desktop string, r Request) uint32 {
	if r.Kind != KindMouseTarget {
		return foregroundSurface(desktop)
	}
	if desktop != "Default" || r.AllowedScopes&1 == 0 {
		return 0
	}
	// Only the agent's own hit test can authorize this mouse request.
	target := CurrentMouseTarget()
	if QueryWindowPermission(target) == PermissionElevated &&
		CurrentMouseTarget() == target && currentInputDesktop() == desktop {
		return 1
	}
	return 0
}
func writeFrame(w io.Writer,b []byte)error{n,e:=w.Write(b);if e!=nil{return e};if n!=len(b){return io.ErrShortWrite};return nil}
func readFrame(r io.Reader,n int)([]byte,error){b:=make([]byte,n);_,e:=io.ReadFull(r,b);return b,e}

// RunAgent is entered only by the fixed service executable launched by SCM.
// It accepts a private SYSTEM-only pipe name and one of two fixed desktops.
func RunAgent(pipeName,desktop string) error {
	if desktop!="Default"&&desktop!="Winlogon"{return errors.New("unsupported desktop")}
	if !strings.HasPrefix(pipeName,`\\.\pipe\FlowLink.Agent.`){return errors.New("invalid agent pipe")}
	// The launcher locks this OS thread. Match the app's physical-pixel cursor coordinates.
	setAgentDPIAwareness()
	p,_,e:=syscall.NewLazyDLL("kernel32.dll").NewProc("CreateFileW").Call(uintptr(unsafe.Pointer(mustUTF16(pipeName))),0xC0000000,0,0,3,0,0)
	if p==^uintptr(0)||p==0{return e}
	f:=os.NewFile(p,pipeName);defer f.Close()
	for {
		b,e:=readFrame(f,RequestSize);if e!=nil{return e}
		r,e:=DecodeRequest(b);if e!=nil{return e}
		result:=Response{Status:StatusInactive,Sequence:r.Sequence}
		if strings.EqualFold(currentInputDesktop(),desktop) {
			result.Surface=authorizedSurface(desktop,r)
			if result.Surface!=0 && r.AllowedScopes&(1<<(result.Surface-1))!=0 {
				ok:=false
				switch r.Kind {
				case KindMove:
					n,err:=wininput.AbsoluteMove(r.X,r.Y);ok=n==1&&err==nil
				case KindMouse, KindMouseTarget:
					ok=wininput.Mouse(r.Flags,r.Data)
				case KindKey:
					ok=wininput.Key(uint32(r.VK),uint32(r.Scan),int32(r.WireFlags),r.ForceUp)
				case KindProbe:
					ok=true
				}
				if ok{result.Status=StatusAccepted}else{result.Status=StatusUnavailable}
				var pos nativePoint
				v,_,_:=getPhysicalCursor.Call(uintptr(unsafe.Pointer(&pos)))
				if v!=0{result.X,result.Y=pos.X,pos.Y}
			} else {result.Status=StatusDenied}
		}
		if e=writeFrame(f,result.Encode());e!=nil{return e}
	}
}
func mustUTF16(s string)*uint16{p,_:=syscall.UTF16PtrFromString(s);return p}

