//go:build windows && amd64

package main

import (
	"fmt"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// Toolhelp reports executable names even when opening a process for a full
// path fails. No process memory access, privilege change, or injection.
type processEntryW struct {
	Size, Usage, ProcessID uint32
	DefaultHeapID uintptr
	ModuleID, Threads, ParentProcessID uint32
	PriorityBase int32
	Flags uint32
	ExeFile [260]uint16
}

func processExeNames() map[uint32]string {
	names:=make(map[uint32]string)
	snapshot,_,_:=proc(k,"CreateToolhelp32Snapshot").Call(2,0)
	if snapshot==0||snapshot==^uintptr(0){return names}
	defer closeHandle.Call(snapshot)
	e:=processEntryW{Size:uint32(unsafe.Sizeof(processEntryW{}))}
	ok,_,_:=proc(k,"Process32FirstW").Call(snapshot,ptr(&e))
	for ok!=0{
		if name:=normalizeExeName(syscall.UTF16ToString(e.ExeFile[:]));name!=""{names[e.ProcessID]=name}
		ok,_,_=proc(k,"Process32NextW").Call(snapshot,ptr(&e))
	}
	return names
}

func windowExeName(h uintptr) string {
	var pid uint32
	windowPID.Call(h,ptr(&pid))
	if pid==0{return ""}
	p,_,_:=openProcess.Call(0x1000,0,uintptr(pid))
	if p!=0{
		var b [1024]uint16
		n:=uint32(len(b))
		ok,_,_:=queryImage.Call(p,0,ptr(&b[0]),ptr(&n))
		closeHandle.Call(p)
		if ok!=0{
			if name:=normalizeExeName(syscall.UTF16ToString(b[:]));name!=""{return name}
		}
	}
	return processExeNames()[pid]
}

func currentSwitchRules() switchRules {
	r,_:=policyRules.Load().(switchRules)
	return r
}

func refreshPolicySummary(){
	if policySummaryBox==0{return}
	var games,blocks,allows int
	for _,e:=range currentSwitchRules().entries(){
		switch e.Reason{case "game":games++;case "custom":blocks++;case "allow_override":allows++}
	}
	txt(policySummaryBox,fmt.Sprintf("기본 차단 %d · 직접 차단 %d · 직접 허용 %d",games,blocks,allows))
}

const (
	idAppPolicy=120
	policyRefresh=601
	policyRunning=602
	policyEntries=603
	policyBrowse=604
	policyAllow=605
	policyBlock=606
	policyReset=607
	policyClose=608
)
var policyHwnd,policyRunningBox,policyEntriesBox,policyNameBox,policyStatusBox,policySummaryBox uintptr
var policyWindowCallback=syscall.NewCallback(appPolicyWndProc)

type runningApp struct{ name,title string }
var appRows []runningApp // UI thread
var policyRows []appPolicyEntry
var appEnumNames map[uint32]string
var appEnumRows map[string]runningApp
var appEnumCallback=syscall.NewCallback(func(h,lp uintptr)uintptr{
	if visible,_,_:=proc(u,"IsWindowVisible").Call(h);visible==0{return 1}
	title:=strings.TrimSpace(readText(h))
	if title==""{return 1}
	var pid uint32
	windowPID.Call(h,ptr(&pid))
	name:=appEnumNames[pid]
	if name==""{name=windowExeName(h)}
	if name==""{return 1}
	if _,exists:=appEnumRows[name];!exists{appEnumRows[name]=runningApp{name:name,title:title}}
	return 1
})

func runningApps() []runningApp {
	appEnumNames=processExeNames()
	appEnumRows=make(map[string]runningApp)
	proc(u,"EnumWindows").Call(appEnumCallback,0)
	rows:=make([]runningApp,0,len(appEnumRows))
	for _,row:=range appEnumRows{rows=append(rows,row)}
	appEnumNames=nil;appEnumRows=nil
	sort.Slice(rows,func(i,j int)bool{return strings.ToLower(rows[i].title)<strings.ToLower(rows[j].title)})
	return rows
}

func policyControl(class,label string,style uint32,x,y,width,height,id int)uintptr{
	h,_,_:=create.Call(0,w(class),w(label),uintptr(style|0x50000000),uintptr(scaled(x)),uintptr(scaled(y)),uintptr(scaled(width)),uintptr(scaled(height)),policyHwnd,uintptr(id),0,0)
	if font!=0{send.Call(h,0x30,font,1)}
	return h
}

func policyStatus(s string){if policyStatusBox!=0{txt(policyStatusBox,s)}}
func policyRowReason(reason string)string{
	switch reason{case "game":return "차단 · 기본 게임";case "custom":return "차단 · 사용자";case "allow_override":return "허용 · 사용자"}
	return "허용 · 기본"
}
func refreshRunningApps(){
	appRows=runningApps()
	send.Call(policyRunningBox,0x184,0,0)
	for _,a:=range appRows{
		title:=strings.ReplaceAll(strings.ReplaceAll(a.title,"\r"," "),"\n"," ")
		send.Call(policyRunningBox,0x180,0,w(title+"  ["+a.name+"]"))
	}
	policyStatus(fmt.Sprintf("실행 중인 창 %d개 · 앱을 선택하고 정책 버튼을 누르세요.",len(appRows)))
}
func refreshPolicyEntries(){
	policyRows=currentSwitchRules().entries()
	send.Call(policyEntriesBox,0x184,0,0)
	for _,e:=range policyRows{send.Call(policyEntriesBox,0x180,0,w(policyRowReason(e.Reason)+"  |  "+e.Name))}
	refreshPolicySummary()
}

func selectPolicyName(name string,other uintptr){
	txt(policyNameBox,name)
	if other!=0{send.Call(other,0x186,^uintptr(0),0)}
	policyStatus(name+" · "+policyRowReason(currentSwitchRules().smartReason(name)))
}

func setSelectedAppRule(rule string){
	name:=normalizeExeName(readText(policyNameBox))
	r,ok:=currentSwitchRules().withRule(name,rule)
	if !ok{policyStatus("앱을 선택하거나 정확한 .exe 파일명을 입력하세요.");return}
	saved:=saveAppRules(r)
	refreshPolicyEntries()
	deferredEdge=edgeIntent{}
	refreshSmartProtection(true)
	msg:=name+" · "+policyRowReason(r.smartReason(name))
	if saved{msg+=" · 적용 및 저장 완료"}else{msg+=" · 적용됨 (저장 실패)"}
	policyStatus(msg)
}

// Standard Windows file picker; only the selected executable name is saved.
type policyOpenFileName struct{
	Size uint32
	Owner,Instance uintptr
	Filter,CustomFilter *uint16
	MaxCustomFilter,FilterIndex uint32
	File *uint16
	MaxFile uint32
	FileTitle *uint16
	MaxFileTitle uint32
	InitialDir,Title *uint16
	Flags uint32
	FileOffset,FileExtension uint16
	DefaultExt *uint16
	CustomData,Hook uintptr
	TemplateName *uint16
	Reserved uintptr
	ReservedInt,FlagsEx uint32
}

func browsePolicyExe(){
	filter:=utf16.Encode([]rune("프로그램 (*.exe)\x00*.exe\x00\x00"))
	var file [32768]uint16
	ofn:=policyOpenFileName{
		Size:uint32(unsafe.Sizeof(policyOpenFileName{})),Owner:policyHwnd,Filter:&filter[0],FilterIndex:1,
		File:&file[0],MaxFile:uint32(len(file)),Title:syscall.StringToUTF16Ptr("실행 파일 선택"),
		Flags:0x00080000|0x00001000|0x00000800|0x00000008,
	}
	dll:=syscall.NewLazyDLL("comdlg32.dll")
	ok,_,_:=proc(dll,"GetOpenFileNameW").Call(ptr(&ofn))
	runtime.KeepAlive(ofn)
	runtime.KeepAlive(filter)
	if ok!=0{
		name:=normalizeExeName(syscall.UTF16ToString(file[:]))
		if name!=""{send.Call(policyRunningBox,0x186,^uintptr(0),0);selectPolicyName(name,policyEntriesBox)}
	}else if code,_,_:=proc(dll,"CommDlgExtendedError").Call();code!=0{
		policyStatus("파일 선택 창을 열지 못했습니다. 파일명을 직접 입력하세요.")
	}
}

func showAppPolicy(){
	if policyHwnd!=0{
		proc(u,"ShowWindow").Call(policyHwnd,9)
		proc(u,"SetForegroundWindow").Call(policyHwnd)
		refreshRunningApps();refreshPolicyEntries()
		return
	}
	hinst,_,_:=proc(k,"GetModuleHandleW").Call(0)
	cur,_,_:=proc(u,"LoadCursorW").Call(0,32512)
	cls:=w("FlowLinkAppPolicy")
	wc:=wndClass{WndProc:policyWindowCallback,Instance:hinst,Cursor:cur,Background:bgBrush,ClassName:cls,Icon:appIcon,SmallIcon:appSmallIcon}
	wc.Size=uint32(unsafe.Sizeof(wc))
	proc(u,"RegisterClassExW").Call(ptr(&wc))
	policyHwnd,_,_=create.Call(0,cls,w("앱별 전환 정책"),0x00CA0000,0x80000000,0x80000000,uintptr(scaled(740)),uintptr(scaled(490)),0,0,hinst,0)
	if policyHwnd==0{return}
	policyControl("STATIC","스마트 모드 · 앱별 전환 규칙",0,18,15,540,26,0)
	policyControl("STATIC","실행 중인 앱 (현재 PC)",0,18,51,220,26,0)
	policyControl("BUTTON","새로고침",0x00010000,250,47,102,28,policyRefresh)
	policyControl("STATIC","기본 보호 및 사용자 지정 목록",0,370,51,340,26,0)
	policyRunningBox=policyControl("LISTBOX","",0x00A10101,18,81,334,228,policyRunning)
	policyEntriesBox=policyControl("LISTBOX","",0x00A10101,370,81,334,228,policyEntries)
	policyControl("STATIC","선택한 실행 파일",0,18,320,156,23,0)
	policyNameBox=policyControl("EDIT","",0x00810080,178,316,348,28,0)
	policyControl("BUTTON","파일 선택",0x00010000,536,316,168,28,policyBrowse)
	policyControl("BUTTON","전환 허용",0x00010000,18,354,165,34,policyAllow)
	policyControl("BUTTON","전환 차단",0x00010000,193,354,165,34,policyBlock)
	policyControl("BUTTON","기본값 / 삭제",0x00010000,368,354,165,34,policyReset)
	policyControl("BUTTON","닫기",0x00010000,543,354,161,34,policyClose)
	policyStatusBox=policyControl("STATIC","",0,18,399,686,22,0)
	policyControl("STATIC","기본 게임 보호 해제는 '전환 허용' · 일반 앱의 규칙 삭제는 '기본값 / 삭제'",0,18,425,686,22,0)
	refreshRunningApps();refreshPolicyEntries()
	proc(u,"ShowWindow").Call(policyHwnd,5)
	proc(u,"UpdateWindow").Call(policyHwnd)
}
func appPolicyWndProc(h uintptr,m uint32,wp,lp uintptr)uintptr{
	switch m{
	case wmCommand:
		switch int(wp&0xffff){
		case policyRunning:
			if wp>>16==1||wp>>16==2{
				v,_,_:=send.Call(policyRunningBox,0x188,0,0);i:=int(int32(v))
				if i>=0&&i<len(appRows){selectPolicyName(appRows[i].name,policyEntriesBox)}
			}
			return 0
		case policyEntries:
			if wp>>16==1||wp>>16==2{
				v,_,_:=send.Call(policyEntriesBox,0x188,0,0);i:=int(int32(v))
				if i>=0&&i<len(policyRows){selectPolicyName(policyRows[i].Name,policyRunningBox)}
			}
			return 0
		case policyRefresh:refreshRunningApps();return 0
		case policyBrowse:browsePolicyExe();return 0
		case policyAllow:setSelectedAppRule("allow");return 0
		case policyBlock:setSelectedAppRule("block");return 0
		case policyReset:setSelectedAppRule("default");return 0
		case policyClose:proc(u,"DestroyWindow").Call(h);return 0
		}
	case wmClose:proc(u,"DestroyWindow").Call(h);return 0
	case wmDestroy:
		policyHwnd=0;policyRunningBox=0;policyEntriesBox=0;policyNameBox=0;policyStatusBox=0
		appRows=nil;policyRows=nil
		return 0
	}
	r,_,_:=def.Call(h,uintptr(m),wp,lp)
	return r
}
