//go:build windows && amd64

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const idUpdate = 118
const updateReadyMessage = wmApp + 6
const releaseEndpoint = "https://api.github.com/repos/SkyBluekor/FlowLink/releases/latest"
const maxUpdateBytes = 32 << 20

var updateBusy atomic.Bool
var updateButton uintptr
var availableVersion atomic.Value
var peerVersion atomic.Value
var lastUpdateLabel string
type updateResult struct { p *preparedUpdate; err error }
var updateSlot = make(chan updateResult, 1)

type releaseAsset struct {
	Name string
	BrowserURL string `json:"browser_download_url"`
	Digest string
	Size int64
}
type releaseInfo struct {
	Tag string `json:"tag_name"`
	Draft bool
	Prerelease bool
	Assets []releaseAsset
}
type preparedUpdate struct {
	version, dir, target, payload, digest string
	machine bool
}
var updateClient = &http.Client{
	Timeout: 90*time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		host := req.URL.Hostname()
		if len(via) >= 5 || req.URL.Scheme != "https" || (host != "github.com" && host != "api.github.com" && !strings.HasSuffix(host, ".githubusercontent.com")) {
			return errors.New("untrusted update redirect")
		}
		return nil
	},
}

func fetchUpdate(url string) (*http.Response,error) {
	req,e:=http.NewRequest("GET",url,nil)
	if e!=nil{return nil,e}
	req.Header.Set("User-Agent","FlowLink/"+appVersion)
	if url==releaseEndpoint {req.Header.Set("Cache-Control","no-cache");req.Header.Set("Pragma","no-cache")}
	resp,e:=updateClient.Do(req)
	if e!=nil{return nil,e}
	if resp.StatusCode!=http.StatusOK{resp.Body.Close();return nil,fmt.Errorf("GitHub HTTP %d",resp.StatusCode)}
	return resp,nil
}
func latestRelease() (releaseInfo,error) {
	var info releaseInfo
	resp,e:=fetchUpdate(releaseEndpoint)
	if e!=nil{return info,e}
	defer resp.Body.Close()
	e=json.NewDecoder(io.LimitReader(resp.Body,1<<20)).Decode(&info)
	return info,e
}
func recordAvailableVersion(info releaseInfo) {
	v:=strings.TrimPrefix(info.Tag,"v")
	if newer,e:=isNewerVersion(v,appVersion);e==nil&&newer&&!info.Draft&&!info.Prerelease {availableVersion.Store(v)} else {availableVersion.Store("")}
}
func backgroundVersionCheck() {
	t:=time.NewTimer(3*time.Second)
	defer t.Stop()
	for {
		<-t.C
		if !updateBusy.Load(){if info,e:=latestRelease();e==nil{recordAvailableVersion(info)}}
		t.Reset(6*time.Hour)
	}
}
func updateButtonState() {
	label:="업데이트 확인"
	if updateBusy.Load(){label="확인·다운로드 중"} else if v,_:=availableVersion.Load().(string);v!=""{label="v"+v+" 업데이트"}
	if label!=lastUpdateLabel {
		lastUpdateLabel=label
		buttonNames[idUpdate]=label
		proc(u,"InvalidateRect").Call(updateButton,0,1)
	}
}
func notePeerVersion(v string) {
	if len(v)>32 {return}
	if _,e:=parseVersion(v);e==nil{peerVersion.Store(v)}
}
func downloadUpdate() (*preparedUpdate,error) {
	target,e:=os.Executable()
	if e!=nil{return nil,e}
	machineInstalled:=filepath.Join(os.Getenv("ProgramFiles"),"FlowLink","FlowLink.exe")
	if strings.EqualFold(filepath.Clean(target),filepath.Clean(machineInstalled)) {
		info,e:=latestRelease()
		if e!=nil{return nil,e}
		recordAvailableVersion(info)
		version:=strings.TrimPrefix(info.Tag,"v")
		newer,e:=isNewerVersion(version,appVersion)
		if e!=nil{return nil,e}
		if info.Draft||info.Prerelease||!newer{return nil,nil}
		return &preparedUpdate{version:version,target:target,machine:true},nil
	}
	installed:=filepath.Join(os.Getenv("LOCALAPPDATA"),"FlowLink","FlowLink.exe")
	if !strings.EqualFold(filepath.Clean(target),filepath.Clean(installed)){return nil,errors.New("installed FlowLink must be running")}
	info,e:=latestRelease()
	if e!=nil{return nil,e}
	recordAvailableVersion(info)
	version:=strings.TrimPrefix(info.Tag,"v")
	newer,e:=isNewerVersion(version,appVersion)
	if e!=nil{return nil,e}
	if info.Draft||info.Prerelease||!newer{return nil,nil}
	for _,a:=range info.Assets {
		if a.Name!="FlowLink.exe"{continue}
		expectedURL:="https://github.com/SkyBluekor/FlowLink/releases/download/"+info.Tag+"/FlowLink.exe"
		if a.BrowserURL!=expectedURL||a.Size<=0||a.Size>maxUpdateBytes{return nil,errors.New("invalid release asset")}
		digest:=strings.TrimPrefix(a.Digest,"sha256:")
		if _,e:=hex.DecodeString(digest);e!=nil||len(digest)!=64||!strings.HasPrefix(a.Digest,"sha256:"){return nil,errors.New("GitHub asset SHA256 missing")}
		dir,e:=os.MkdirTemp(filepath.Dir(target),"update-")
		if e!=nil{return nil,e}
		ok:=false
		defer func(){if !ok{os.RemoveAll(dir)}}()
		payload:=filepath.Join(dir,"FlowLink.exe")
		r,e:=fetchUpdate(a.BrowserURL)
		if e!=nil{return nil,e}
		defer r.Body.Close()
		f,e:=os.OpenFile(payload,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
		if e!=nil{return nil,e}
		h:=sha256.New()
		n,e:=io.Copy(io.MultiWriter(f,h),io.LimitReader(r.Body,maxUpdateBytes+1))
		closeErr:=f.Close()
		if e!=nil{return nil,e}
		if closeErr!=nil{return nil,closeErr}
		if n!=a.Size||hex.EncodeToString(h.Sum(nil))!=strings.ToLower(digest){return nil,errors.New("update size or SHA256 mismatch")}
		ok=true
		return &preparedUpdate{version,dir,target,payload,strings.ToLower(digest),false},nil
	}
	return nil,errors.New("FlowLink.exe release asset not found")
}
func startUpdateCheck() {
	if !updateBusy.CompareAndSwap(false,true){return}
	describe("GitHub 업데이트 확인 중…")
	go func(){
		p,e:=downloadUpdate()
		updateSlot<-updateResult{p,e}
		if v,_,_:=post.Call(hwnd,updateReadyMessage,0,0);v==0{<-updateSlot;if p!=nil{os.RemoveAll(p.dir)};updateBusy.Store(false)}
	}()
}
func updateNotice(s string) { proc(u,"MessageBoxW").Call(hwnd,w(s),w("FlowLink 업데이트"),0x40) }
func offerPreparedUpdate() {
	var result updateResult
	select {case result=<-updateSlot: default:return}
	p:=result.p
	if result.err!=nil{updateBusy.Store(false);updateNotice("업데이트 확인 실패: "+result.err.Error());return}
	if p==nil{updateBusy.Store(false);updateNotice("현재 최신 버전입니다 · "+appVersion);return}
	if activeFileTransfers.Load()>0||len(fileJobs)>0||expectedCopy!=""{
		os.RemoveAll(p.dir);updateBusy.Store(false);updateNotice("파일 전송을 끝낸 뒤 다시 업데이트하세요.");return
	}
	v,_,_:=proc(u,"MessageBoxW").Call(hwnd,w("FlowLink "+p.version+" 설치 준비 완료. 연결 및 설정을 유지하며 FlowLink만 재시작합니다. 계속할까요?"),w("FlowLink 업데이트"),0x24)
	if v!=6{os.RemoveAll(p.dir);updateBusy.Store(false);return}
	if activeFileTransfers.Load()>0||len(fileJobs)>0||expectedCopy!=""{os.RemoveAll(p.dir);updateBusy.Store(false);updateNotice("파일 전송 중에는 업데이트할 수 없습니다.");return}
	if p.machine {
		script:=filepath.Join(filepath.Dir(p.target),"FlowLinkUpdate.ps1")
		if _,e:=os.Stat(script);e!=nil{updateBusy.Store(false);updateNotice("서비스 업데이트 구성 요소가 없습니다. 서비스 모드 ZIP으로 복구 설치하세요.");return}
		powershell:=filepath.Join(os.Getenv("SystemRoot"),"System32","WindowsPowerShell","v1.0","powershell.exe")
		params,_:=syscall.UTF16PtrFromString(fmt.Sprintf("-NoProfile -ExecutionPolicy Bypass -File %q -ParentPid %d -ExpectedVersion %q",script,os.Getpid(),p.version))
		info:=shellExecuteInfo{Size:uint32(unsafe.Sizeof(shellExecuteInfo{})),Mask:0x40,Hwnd:hwnd,Verb:syscall.StringToUTF16Ptr("runas"),File:syscall.StringToUTF16Ptr(powershell),Params:params,Dir:syscall.StringToUTF16Ptr(filepath.Dir(script)),Show:1}
		ok,_,err:=shellExecuteEx.Call(uintptr(unsafe.Pointer(&info)))
		if ok==0{
			updateBusy.Store(false)
			if err==syscall.Errno(1223){updateNotice("관리자 권한 승인이 취소되었습니다.")}else{updateNotice("서비스 업데이트 실행 실패: "+err.Error())}
			return
		}
		if info.Process!=0{closeHandle.Call(info.Process)}
		rememberUI()
		proc(u,"DestroyWindow").Call(hwnd)
		return
	}
	script:=filepath.Join(p.dir,"apply.ps1")
	ready:=filepath.Join(p.dir,"ready")
	if e:=os.WriteFile(script,[]byte(updateApplyScript),0600);e!=nil{os.RemoveAll(p.dir);updateBusy.Store(false);updateNotice("업데이트 준비 실패");return}
	powershell:=filepath.Join(os.Getenv("SystemRoot"),"System32","WindowsPowerShell","v1.0","powershell.exe")
	cmd:=exec.Command(powershell,"-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",script,"-Target",p.target,"-Payload",p.payload,"-Digest",p.digest,"-ParentPid",fmt.Sprint(os.Getpid()),"-Ready",ready)
	cmd.SysProcAttr=&syscall.SysProcAttr{HideWindow:true,CreationFlags:0x08000000}
	if e:=cmd.Start();e!=nil{os.RemoveAll(p.dir);updateBusy.Store(false);updateNotice("업데이트 실행 실패: "+e.Error());return}
	_ = cmd.Process.Release()
	rememberUI()
	proc(u,"DestroyWindow").Call(hwnd)
}
var updateHealthSent bool
func signalUpdateHealth() {
	if updateHealthSent { return }
	updateHealthSent = true
	if len(os.Args)==3 && os.Args[1]=="--update-health" {
		path:=os.Args[2]
		dir:=filepath.Dir(path)
		exe,e:=os.Executable()
		if e==nil && filepath.Base(path)=="ready" && strings.HasPrefix(filepath.Base(dir),"update-") && strings.EqualFold(filepath.Dir(dir),filepath.Dir(exe)){
			_ = os.WriteFile(path,[]byte(appVersion),0600)
		}
	}
}
const updateApplyScript = `param([string]$Target,[string]$Payload,[string]$Digest,[int]$ParentPid,[string]$Ready)
$ErrorActionPreference='Stop'
$backup=$Target+'.previous'
$staged=$Target+'.incoming'
$log=Join-Path (Split-Path -Parent $Target) 'update.log'
function Note($s) { try { Add-Content -LiteralPath $log -Value ((Get-Date -Format o)+' '+$s) } catch {} }
$child=$null
$swapped=$false
try {
  $p=Get-Process -Id $ParentPid -ErrorAction SilentlyContinue
  if($p -and -not $p.WaitForExit(15000)){throw 'FlowLink did not exit'}
  if((Get-FileHash -LiteralPath $Payload -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Digest){throw 'SHA256 mismatch'}
  Copy-Item -LiteralPath $Payload -Destination $staged -Force
  if((Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Digest){throw 'Staging hash mismatch'}
  if(Test-Path -LiteralPath $backup){Remove-Item -LiteralPath $backup -Force}
  Move-Item -LiteralPath $Target -Destination $backup
  $swapped=$true
  Move-Item -LiteralPath $staged -Destination $Target
  $child=Start-Process -FilePath $Target -ArgumentList @('--update-health', ('"'+$Ready+'"')) -PassThru
  $deadline=(Get-Date).AddSeconds(25)
  while((Get-Date) -lt $deadline){
    if($child.HasExited){throw 'New version exited during startup'}
    if(Test-Path -LiteralPath $Ready){Start-Sleep -Seconds 2; $child.Refresh(); if($child.HasExited){throw 'New version exited after startup'}; Note 'Update startup verified'; exit 0}
    Start-Sleep -Milliseconds 250
    $child.Refresh()
  }
  throw 'New version startup not confirmed'
} catch {
  Note ('Update failed: '+$_.Exception.Message)
  if($swapped){
    if($child -and -not $child.HasExited){Stop-Process -Id $child.Id -Force; $child.WaitForExit(5000) | Out-Null}
    if(Test-Path -LiteralPath $Target){Remove-Item -LiteralPath $Target -Force}
    Move-Item -LiteralPath $backup -Destination $Target
    Start-Process -FilePath $Target
    Note 'Previous version restored'
  } elseif(-not (Get-Process -Id $ParentPid -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $Target)){
    Start-Process -FilePath $Target
  }
  exit 1
} finally {
  Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
  Remove-Item -LiteralPath (Split-Path -Parent $Payload) -Recurse -Force -ErrorAction SilentlyContinue
}
`
