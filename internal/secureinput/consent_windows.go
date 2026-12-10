//go:build windows && amd64

package secureinput

import (
	"errors"
	"syscall"
	"time"
	"unsafe"
)

var consentAdv=syscall.NewLazyDLL("advapi32.dll")
var consentK=syscall.NewLazyDLL("kernel32.dll")
var consentOpenToken=consentAdv.NewProc("OpenProcessToken")
var consentTokenInfo=consentAdv.NewProc("GetTokenInformation")
var consentRegCreate=consentAdv.NewProc("RegCreateKeyExW")
var consentRegSet=consentAdv.NewProc("RegSetValueExW")
var consentRegQuery=consentAdv.NewProc("RegQueryValueExW")
var consentRegClose=consentAdv.NewProc("RegCloseKey")
var consentUser32=syscall.NewLazyDLL("user32.dll")
var consentMessage=consentUser32.NewProc("MessageBoxW")

func requireElevatedAdmin()error{
	var token uintptr
	p,_,_:=consentK.NewProc("GetCurrentProcess").Call()
	ok,_,e:=consentOpenToken.Call(p,0x0008,uintptr(unsafe.Pointer(&token)))
	if ok==0{return e}
	defer syscall.CloseHandle(syscall.Handle(token))
	var elevation struct{Value uint32}
	var needed uint32
	ok,_,e=consentTokenInfo.Call(token,20,uintptr(unsafe.Pointer(&elevation)),unsafe.Sizeof(elevation),uintptr(unsafe.Pointer(&needed)))
	if ok==0{return e}
	if elevation.Value==0{return errors.New("administrator approval required")}
	return nil
}
func registryDWORD(key uintptr,name string)uint32{
	var typ uint32;var size uint32=4;var value uint32
	r,_,_:=consentRegQuery.Call(key,uintptr(unsafe.Pointer(utf16(name))),0,uintptr(unsafe.Pointer(&typ)),uintptr(unsafe.Pointer(&value)),uintptr(unsafe.Pointer(&size)))
	if r!=0||typ!=4||size!=4{return 0};return value
}
func setRegistryDWORD(key uintptr,name string,value uint32)error{
	r,_,_:=consentRegSet.Call(key,uintptr(unsafe.Pointer(utf16(name))),0,4,uintptr(unsafe.Pointer(&value)),4)
	if r!=0{return syscall.Errno(r)}
	return nil
}

// SetConsent is only exposed through the protected elevated helper mode.
// Scope names are fixed; arbitrary registry paths/values are never accepted.
func SetConsent(scope,value string)error{
	if e:=requireElevatedAdmin();e!=nil{return e}
	if value!="on"&&value!="off"{return errors.New("invalid consent value")}
	if scope!="elevated"&&scope!="uac"&&scope!="lockscreen"&&scope!="master"{return errors.New("invalid consent scope")}
	const hklm uintptr=0x80000002
	const access=0x0002|0x0001
	var key uintptr;var disposition uint32
	r,_,_:=consentRegCreate.Call(hklm,uintptr(unsafe.Pointer(utf16(`SOFTWARE\FlowLink\SecureInput`))),0,0,0,access,0,uintptr(unsafe.Pointer(&key)),uintptr(unsafe.Pointer(&disposition)))
	if r!=0{return syscall.Errno(r)}
	defer consentRegClose.Call(key)
	on:=uint32(0);if value=="on"{on=1}
	if scope=="master"{
		if e:=setRegistryDWORD(key,"Enabled",on);e!=nil{return e}
		if on==0{
			for _,name:=range []string{"ElevatedWindows","UAC","LockScreen"}{if e:=setRegistryDWORD(key,name,0);e!=nil{return e}}
		}
	}else{
		name:=map[string]string{"elevated":"ElevatedWindows","uac":"UAC","lockscreen":"LockScreen"}[scope]
		if e:=setRegistryDWORD(key,name,on);e!=nil{return e}
		any:=registryDWORD(key,"ElevatedWindows")|registryDWORD(key,"UAC")|registryDWORD(key,"LockScreen")
		master:=uint32(0);if any!=0{master=1}
		if e:=setRegistryDWORD(key,"Enabled",master);e!=nil{return e}
	}
	revision:=registryDWORD(key,"Revision")+1;if revision==0{revision=1}
	return setRegistryDWORD(key,"Revision",revision)
}
func ConfirmConsent(scope,value string)bool{
	if value!="on"{return true}
	title:="FlowLink · 고급 입력 권한"
	message:="이 기능을 켜면 연결된 PC에서 다음 화면에 마우스와 키보드 입력을 보낼 수 있습니다.\n\n"
	switch scope{
	case "elevated":message+="관리자 권한으로 실행된 프로그램"
	case "uac":message+="Windows 사용자 계정 컨트롤(UAC) 보안 데스크톱"
	case "lockscreen":message+="Windows 잠금 및 로그인 화면"
	}
	message+="\n\n신뢰하는 PC와 연결된 경우에만 허용하세요. 계속할까요?"
	result,_,_:=consentMessage.Call(0,uintptr(unsafe.Pointer(utf16(message))),uintptr(unsafe.Pointer(utf16(title))),0x34)
	return result==6
}

func WriteAgentRuntimeStatus(manager *Manager, startErr error) {
	var d,w uint32
	if manager!=nil {
		dr,wr:=manager.AgentStatus()
		if dr {d=1};if wr {w=1}
	}
	const hklm uintptr=0x80000002
	const keySetValue=0x0002
	var key uintptr;var disposition uint32
	r,_,_:=consentRegCreate.Call(hklm,uintptr(unsafe.Pointer(utf16(`SOFTWARE\FlowLink\SecureInput`))),0,0,0,keySetValue,0,uintptr(unsafe.Pointer(&key)),uintptr(unsafe.Pointer(&disposition)))
	if r!=0{return}
	defer consentRegClose.Call(key)
	_ = setRegistryDWORD(key,"AgentDefaultReady",d)
	_ = setRegistryDWORD(key,"AgentWinlogonReady",w)
	message:=""
	if startErr!=nil{r:=[]rune(startErr.Error());if len(r)>200{r=r[:200]};message=string(r)}
	if value,e:=syscall.UTF16FromString(message);e==nil{
		consentRegSet.Call(key,uintptr(unsafe.Pointer(utf16("AgentStartError"))),0,1,uintptr(unsafe.Pointer(&value[0])),uintptr(len(value)*2))
	}
	_ = setRegistryDWORD(key,"AgentStatusUpdated",uint32(time.Now().Unix()))
}
