//go:build windows && amd64

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"flowlink/internal/secureinput"
	"flowlink/internal/servicestatus"
)

const (
	advElevated=501
	advUAC=502
	advLock=503
	advInstall=504
	advClose=505
)
var advancedHwnd uintptr
var lastAgentStartError string
var advancedStatus,advancedElevatedBox,advancedUACBox,advancedLockBox,advancedInstallButton uintptr
var advancedCallback=syscall.NewCallback(advancedWndProc)
var shell32=syscall.NewLazyDLL("shell32.dll")
var shellExecuteEx=shell32.NewProc("ShellExecuteExW")
var shellExecute=shell32.NewProc("ShellExecuteW")
var waitProcess=syscall.NewLazyDLL("kernel32.dll").NewProc("WaitForSingleObject")
var exitCode=syscall.NewLazyDLL("kernel32.dll").NewProc("GetExitCodeProcess")

type shellExecuteInfo struct{
	Size,Mask uint32
	Hwnd uintptr
	Verb,File,Params,Dir *uint16
	Show int32
	Inst uintptr
	IDList uintptr
	Class *uint16
	ClassKey uintptr
	HotKey uint32
	Icon,Process uintptr
}
func advControl(class,text string,style uint32,x,y,width,height,id int)uintptr{
	h,_,_:=create.Call(0,w(class),w(text),uintptr(style|0x50000000),uintptr(scaled(x)),uintptr(scaled(y)),uintptr(scaled(width)),uintptr(scaled(height)),advancedHwnd,uintptr(id),0,0)
	if font!=0{send.Call(h,0x30,font,1)}
	return h
}
func advancedStatusText(s string){if advancedStatus!=0{txt(advancedStatus,s)}}
func refreshAdvancedSettings(){
	if advancedHwnd==0{return}
	s,e:=servicestatus.Query()
	running:=e==nil&&s.HostRunning()
	flags:=secureinput.ReadConsentFlags()
	if e!=nil||s.State==servicestatus.Unavailable||s.State==servicestatus.Stopped{
		advancedStatusText("서비스가 설치되어 있지 않거나 실행 중이 아닙니다.")
	}else if running{
		agents:=secureinput.ReadAgentRuntimeStatus()
		if agents.Fresh && agents.StartError!=lastAgentStartError {
			lastAgentStartError=agents.StartError
			if agents.StartError!=""{diagnostic("desktop agent startup failed: "+agents.StartError)}
		}
		needsDefault:=flags.ElevatedWindows
		needsWinlogon:=flags.UAC||flags.LockScreen
		if !serviceModeApp {
			advancedStatusText("서비스가 있지만 일반 설치 앱입니다. 서비스 모드 앱으로 실행하세요.")
		}else if startupElevationKnown && startupElevated && !brokerHealthy(){
			advancedStatusText("관리자 실행 상태 · 완전 종료 후 시작 메뉴에서 일반 실행하세요.")
		}else if !needsDefault&&!needsWinlogon {
			advancedStatusText("서비스 실행 중 · 입력 권한이 모두 꺼져 있습니다.")
		}else if !agents.Fresh {
			advancedStatusText("서비스 실행 중 · 입력 에이전트 상태 확인 중…")
		}else if needsDefault&&!agents.DefaultReady {
			advancedStatusText("관리자 앱 입력 에이전트 시작 실패 · 진단 필요")
		}else if needsWinlogon&&!agents.WinlogonReady {
			advancedStatusText("UAC/잠금 화면 에이전트 시작 실패 · 진단 필요")
		}else if !brokerHealthy(){
			advancedStatusText("입력 에이전트 실행 중 · 브로커 연결 대기")
		}else if !flags.UAC {
			advancedStatusText("브로커 연결됨 · UAC 보안 화면 권한은 꺼져 있습니다.")
		}else{
			advancedStatusText("브로커 연결 및 입력 에이전트 준비됨")
		}
	}else{
		advancedStatusText("서비스 상태: "+s.String())
	}
	for _,h:=range []uintptr{advancedElevatedBox,advancedUACBox,advancedLockBox}{
		proc(u,"EnableWindow").Call(h,boolWord(running && serviceModeApp))
	}
	send.Call(advancedElevatedBox,0xF1,boolWord(flags.ElevatedWindows),0)
	send.Call(advancedUACBox,0xF1,boolWord(flags.UAC),0)
	send.Call(advancedLockBox,0xF1,boolWord(flags.LockScreen),0)
	if advancedInstallButton!=0{
		if running{txt(advancedInstallButton,"서비스 관리 안내")}else{txt(advancedInstallButton,"서비스 설치 안내")}
	}
}
func boolWord(v bool)uintptr{if v{return 1};return 0}
func showAdvancedSettings(){
	if advancedHwnd!=0{proc(u,"ShowWindow").Call(advancedHwnd,9);proc(u,"SetForegroundWindow").Call(advancedHwnd);refreshAdvancedSettings();return}
	hinst,_,_:=proc(k,"GetModuleHandleW").Call(0)
	cls:=w("FlowLinkAdvancedSettings")
	wc:=wndClass{WndProc:advancedCallback,Instance:hinst,Cursor:0,Background:bgBrush,ClassName:cls}
	wc.Size=uint32(unsafe.Sizeof(wc))
	if v,_,_:=proc(u,"RegisterClassExW").Call(ptr(&wc));v==0{
		// ERROR_CLASS_ALREADY_EXISTS is harmless.
	}
	advancedHwnd,_,_=create.Call(0,cls,w("고급 입력 제어"),0x00CA0000,0x80000000,0x80000000,uintptr(scaled(440)),uintptr(scaled(370)),0,0,hinst,0)
	if advancedHwnd==0{return}
	title:=advControl("STATIC","보안 화면 입력 공유",0,24,20,360,30,0)
	send.Call(title,0x30,titleFont,1)
	labelColors[title]=rgb(15,31,49)
	description:=advControl("STATIC","기능별로 따로 승인합니다. 승인하지 않은 화면에는 입력을 보내지 않습니다.",0,24,57,390,38,0)
	send.Call(description,0x30,smallFont,1)
	labelColors[description]=rgb(83,102,123)
	advancedStatus=advControl("STATIC","서비스 확인 중…",0,24,105,390,34,0)
	advancedElevatedBox=advControl("BUTTON","관리자 권한으로 실행된 프로그램",0x00010003,28,151,380,27,advElevated)
	advancedUACBox=advControl("BUTTON","UAC 보안 데스크톱",0x00010003,28,190,380,27,advUAC)
	advancedLockBox=advControl("BUTTON","Windows 잠금 및 로그인 화면",0x00010003,28,229,380,27,advLock)
	advancedInstallButton=advControl("BUTTON","서비스 설치 안내",0x00010000,24,286,220,34,advInstall)
	advControl("BUTTON","닫기",0x00010000,302,286,112,34,advClose)
	proc(u,"ShowWindow").Call(advancedHwnd,5)
	proc(u,"UpdateWindow").Call(advancedHwnd)
	proc(u,"SetTimer").Call(advancedHwnd,1,1000,0)
	refreshAdvancedSettings()
}
func applyAdvancedConsent(scope string,control uintptr){
	checked,_,_:=send.Call(control,0xF0,0,0)
	value:="off";if checked==1{value="on"}
	advancedStatusText("Windows 관리자 승인 대기 중…")
	for _,h:=range []uintptr{advancedElevatedBox,advancedUACBox,advancedLockBox,advancedInstallButton}{proc(u,"EnableWindow").Call(h,0)}
	exe,e:=os.Executable()
	if e!=nil{advancedStatusText("실행 파일 경로를 확인하지 못했습니다.");refreshAdvancedSettings();return}
	helper:=filepath.Join(filepath.Dir(exe),"FlowLinkService.exe")
	if _,e=os.Stat(helper);e!=nil{advancedStatusText("서비스 파일이 없습니다. 설치 안내를 확인하세요.");refreshAdvancedSettings();return}
	params,_:=syscall.UTF16PtrFromString("--consent "+scope+" "+value)
	info:=shellExecuteInfo{Size:uint32(unsafe.Sizeof(shellExecuteInfo{})),Mask:0x40,Hwnd:advancedHwnd,Verb:syscall.StringToUTF16Ptr("runas"),File:syscall.StringToUTF16Ptr(helper),Params:params,Dir:syscall.StringToUTF16Ptr(filepath.Dir(helper)),Show:1}
	ok,_,err:=shellExecuteEx.Call(uintptr(unsafe.Pointer(&info)))
	if ok==0{
		if err==syscall.Errno(1223){advancedStatusText("권한 승인이 취소되었습니다.")}else{advancedStatusText("권한 도우미 실행 실패: "+err.Error())}
		refreshAdvancedSettings();return
	}
	if info.Process!=0{
		waitProcess.Call(info.Process,0xffffffff)
		var code uint32
		exitCode.Call(info.Process,uintptr(unsafe.Pointer(&code)))
		closeHandle.Call(info.Process)
		if code==0{advancedStatusText("권한 설정이 저장되었습니다.")}else{advancedStatusText("권한 설정을 변경하지 못했습니다.")}
	}
	refreshAdvancedSettings()
}
func openServiceInstallGuide(){
	_,_,_ = shellExecute.Call(0,uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr("open"))),uintptr(unsafe.Pointer(syscall.StringToUTF16Ptr("https://github.com/SkyBluekor/FlowLink/releases/latest"))),0,0,1)
}
func advancedEraseBackground(dc,h uintptr){
	var r rect
	proc(u,"GetClientRect").Call(h,ptr(&r))
	proc(u,"FillRect").Call(dc,ptr(&r),bgBrush)
	card:=rect{int32(scaled(14)),int32(scaled(92)),int32(scaled(426)),int32(scaled(272))}
	proc(u,"FillRect").Call(dc,ptr(&card),cardBrush)
}
func advancedControlColor(dc,h uintptr)uintptr{
	c:=labelColors[h];if c==0{c=rgb(42,59,77)}
	proc(g,"SetTextColor").Call(dc,c);proc(g,"SetBkMode").Call(dc,1)
	return cardBrush
}
func advancedWndProc(h uintptr,m uint32,wp,lp uintptr)uintptr{
	switch m{
	case 0x14:
		advancedEraseBackground(wp,h);return 1
	case 0x138,0x135:
		return advancedControlColor(wp,lp)
	case wmCommand:
		switch int(wp&0xffff){
		case advElevated:applyAdvancedConsent("elevated",advancedElevatedBox);return 0
		case advUAC:applyAdvancedConsent("uac",advancedUACBox);return 0
		case advLock:applyAdvancedConsent("lockscreen",advancedLockBox);return 0
		case advInstall:openServiceInstallGuide();return 0
		case advClose:proc(u,"DestroyWindow").Call(h);return 0
		}
	case wmClose:
		proc(u,"DestroyWindow").Call(h);return 0
	case 0x0113:
		refreshAdvancedSettings()
		return 0
	case wmDestroy:
		proc(u,"KillTimer").Call(h,1)
		advancedHwnd=0
		return 0
	}
	r,_,_:=def.Call(h,uintptr(m),wp,lp);return r
}
