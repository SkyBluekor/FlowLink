//go:build windows && amd64

package wininput

import (
	"syscall"
	"unsafe"
)

var sendInput=syscall.NewLazyDLL("user32.dll").NewProc("SendInput")

func send(i *nativeInput) (uintptr,error) {
	v,_,e:=sendInput.Call(1,uintptr(unsafe.Pointer(i)),unsafe.Sizeof(*i))
	if v!=1 {return v,e}
	return v,nil
}
func Mouse(flags,data uint32) bool {
	var i nativeInput
	*(*mouseInput)(unsafe.Pointer(&i.Data[0]))=mouseInput{Flags:flags,Data:data}
	v,_:=send(&i)
	return v==1
}
func Key(vk,scan uint32,wireFlags int32,forceUp bool) bool {
	var i nativeInput
	i.Kind=1
	*(*keyInput)(unsafe.Pointer(&i.Data[0]))=keyboard(vk,scan,wireFlags,forceUp)
	v,_:=send(&i)
	return v==1
}
func AbsoluteMove(x,y int32) (uintptr,error) {
	var i nativeInput
	*(*mouseInput)(unsafe.Pointer(&i.Data[0]))=mouseInput{X:x,Y:y,Flags:0x0001|0x4000|0x8000}
	return send(&i)
}
