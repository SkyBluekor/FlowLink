//go:build windows && amd64

package secureinput

import (
	"syscall"
	"testing"
	"unsafe"
)

func TestAgentCommandLineRoundTrip(t *testing.T) {
	exe:=`C:\Program Files\FlowLink\FlowLinkService.exe`
	pipe:=`\\.\pipe\Example.Agent.abcdef`
	want:=[]string{exe,"--desktop-agent","Default",pipe}
	line,err:=syscall.UTF16PtrFromString(agentCommandLine(exe,"Default",pipe))
	if err!=nil{t.Fatal(err)}
	var argc int32
	argv,_,e:=syscall.NewLazyDLL("shell32.dll").NewProc("CommandLineToArgvW").Call(uintptr(unsafe.Pointer(line)),uintptr(unsafe.Pointer(&argc)))
	if argv==0{t.Fatal(e)}
	defer syscall.NewLazyDLL("kernel32.dll").NewProc("LocalFree").Call(argv)
	if int(argc)!=len(want){t.Fatalf("argument count %d",argc)}
	for i,p:=range unsafe.Slice((**uint16)(unsafe.Pointer(argv)),int(argc)){
		var n int
		for *(*uint16)(unsafe.Add(unsafe.Pointer(p),n*2))!=0{n++}
		got:=syscall.UTF16ToString(unsafe.Slice(p,n+1))
		if got!=want[i]{t.Errorf("argument %d: got %q want %q",i,got,want[i])}
	}
}
