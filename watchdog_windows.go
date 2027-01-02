//go:build windows && amd64

package main

import (
	"fmt"
 "strings"
	"flowlink/internal/servicestatus"
 "flowlink/internal/secureinput"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

var diagUI, diagClipboard, diagWrite, diagWorker atomic.Int64
var diagHook, diagQueued, diagSent, diagReceived, diagProcessed, diagDropped, diagInjection atomic.Uint64
var diagLastMove, diagLastUI atomic.Int64
var diagCursorFailures atomic.Uint64

func diagnosticDir() string {
	base,e:=os.UserCacheDir()
	if e!=nil{return ""}
	return filepath.Join(base,"FlowLink")
}
func diagAge(v int64) int64 {
	if v==0{return -1}
	return (time.Now().UnixNano()-v)/int64(time.Millisecond)
}
func diagMark(v *atomic.Int64) func() {
	v.Store(time.Now().UnixNano())
	return func(){v.Store(0)}
}
func queueDepths()(int,int) {
	out,in:=-1,-1
	if q.mu.TryLock(){out=len(q.items);q.mu.Unlock()}
	if inputInboxRemote.mu.TryLock(){in=len(inputInboxRemote.items);inputInboxRemote.mu.Unlock()}
	return out,in
}
type loadSample struct{idle,kernel,user uint64}
type memoryStatus struct {
	Length,Load uint32
	TotalPhys,AvailPhys,TotalPageFile,AvailPageFile,TotalVirtual,AvailVirtual,AvailExtendedVirtual uint64
}
func systemLoad(prev *loadSample)(int,uint64) {
	var now loadSample
	cpu:=-1
	if ok,_,_:=proc(k,"GetSystemTimes").Call(ptr(&now.idle),ptr(&now.kernel),ptr(&now.user));ok!=0{
		if prev.kernel!=0 && now.kernel>=prev.kernel && now.user>=prev.user && now.idle>=prev.idle{
			total:=now.kernel-prev.kernel+now.user-prev.user
			idle:=now.idle-prev.idle
			if total>0 && idle<=total{cpu=int((total-idle)*100/total)}
		}
		*prev=now
	}
	m:=memoryStatus{Length:64}
	if ok,_,_:=proc(k,"GlobalMemoryStatusEx").Call(ptr(&m));ok==0{return cpu,0}
	return cpu,m.AvailPhys/(1024*1024)
}
func diagnosticSnapshot(reason string, cpu int, mem uint64) {
	out,in:=queueDepths()
	diagnostic(fmt.Sprintf("snapshot reason=%s role=%d connected=%t active=%t remote=%t epoch=%d blocked=%t mode=%d rtt_ms=%.1f peer_age_ms=%d ui_busy_ms=%d ui_last_tick_ms=%d clipboard_busy_ms=%d send_busy_ms=%d worker_busy_ms=%d hook_age_ms=%d out_queue=%d in_queue=%d hook_moves=%d queued=%d sent=%d received=%d processed=%d injection_failures=%d cursor_failures=%d cursor_recoveries=%d log_dropped=%d files_active=%d cpu_pct=%d available_ram_mib=%d",
		reason,role.Load(),connected.Load(),active.Load(),remoteOn.Load(),linkEpoch.Load(),blocked.Load(),mode.Load(),float64(rtt.Load())/1e6,diagAge(lastPeer.Load()),diagAge(diagUI.Load()),diagAge(diagLastUI.Load()),diagAge(diagClipboard.Load()),diagAge(diagWrite.Load()),diagAge(diagWorker.Load()),diagAge(diagLastMove.Load()),out,in,diagHook.Load(),diagQueued.Load(),diagSent.Load(),diagReceived.Load(),diagProcessed.Load(),diagInjection.Load(),diagCursorFailures.Load(),diagCursorRecoveries.Load(),diagDropped.Load(),activeFileTransfers.Load(),cpu,mem))
}
func diagnosticWatchdog() {
	t:=time.NewTicker(time.Second)
	defer t.Stop()
	var prev loadSample
	var count int
	var wasActive,wasRemote,wasConnected bool
	var lastCursorFailures,lastRecoveries uint64
	lastServiceStatus:=""
	for range t.C {
		count++
		if count==1 || count%10==0 {
			s,e:=servicestatus.Query()
			agents:=secureinput.ReadAgentRuntimeStatus()
 label:=fmt.Sprintf("%s pid=%d fresh=%t default=%t winlogon=%t consent=%v",s.String(),s.ProcessID,agents.Fresh,agents.DefaultReady,agents.WinlogonReady,secureinput.ReadConsentFlags())
			if e!=nil {label="query_failed "+label}
			if agents.StartError!="" {label+=" agent_error="+agents.StartError}
			if label!=lastServiceStatus {
				diagnostic("service status="+label)
				lastServiceStatus=label
			}
		}
		cpu,mem:=systemLoad(&prev)
		a,r,c:=active.Load(),remoteOn.Load(),connected.Load()
		reason:=""
		switch {
		case diagAge(diagClipboard.Load())>500:reason="clipboard_stall"
		case diagAge(diagUI.Load())>500||diagAge(diagLastUI.Load())>1500:reason="ui_stall"
		case diagAge(diagWorker.Load())>500:reason="receiver_worker_stall"
		case diagAge(diagWrite.Load())>500:reason="transport_write_stall"
		case c && diagAge(lastPeer.Load())>1000:reason="peer_silence"
		case diagCursorFailures.Load()!=lastCursorFailures:reason="cursor_api_failure"
		case diagCursorRecoveries.Load()!=lastRecoveries:reason="cursor_recovered"
		case a!=wasActive||r!=wasRemote||c!=wasConnected:reason="control_state_change"
		case count%5==0:reason="periodic"
		}
		wasActive,wasRemote,wasConnected=a,r,c
		lastCursorFailures,lastRecoveries=diagCursorFailures.Load(),diagCursorRecoveries.Load()
		if reason!=""{diagnosticSnapshot(reason,cpu,mem)}
	}
}
func recentLifecycleSummary() string {
 dir:=diagnosticDir()
 if dir=="" {return "실행 기록 없음"}
 b,e:=os.ReadFile(filepath.Join(dir,"lifecycle.log"))
 if e!=nil {return "실행 기록 없음"}
 lines:=strings.Split(strings.TrimSpace(string(b)),"\n")
 if len(lines)>6 {lines=lines[len(lines)-6:]}
 return strings.Join(lines,"\n")
}
func markFreeze() {
	diagnosticSnapshot("user_reported_freeze",-1,0)
	proc(u,"MessageBoxW").Call(hwnd,w("멈춤 시점이 기록되었습니다. 양쪽 PC의 diagnostics.log 및 lifecycle.log를 확인하세요.\n\n최근 실행 기록:\n"+recentLifecycleSummary()),w("FlowLink 진단"),0x40)
}
func openDiagnosticFolder() {
	dir:=diagnosticDir()
	if dir!=""{proc(shell,"ShellExecuteW").Call(hwnd,w("open"),w(dir),0,0,1)}
}
