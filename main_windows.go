//go:build windows && amd64

package main

import (
	"bufio"
	"crypto/tls"
	"crypto/sha256"
	"fmt"
	"flowlink/internal/wininput"
	"flowlink/internal/secureinput"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

var u = syscall.NewLazyDLL("user32.dll")
var k = syscall.NewLazyDLL("kernel32.dll")
var g = syscall.NewLazyDLL("gdi32.dll")

func proc(d *syscall.LazyDLL, n string) *syscall.LazyProc { return d.NewProc(n) }

var create = proc(u, "CreateWindowExW")
var def = proc(u, "DefWindowProcW")
var send = proc(u, "SendMessageW")
var setText = proc(u, "SetWindowTextW")
var getText = proc(u, "GetWindowTextW")
var getLen = proc(u, "GetWindowTextLengthW")
var post = proc(u, "PostMessageW")
var metrics = proc(u, "GetSystemMetrics")
var getCursor = proc(u, "GetCursorPos")
var asyncKey = proc(u, "GetAsyncKeyState")
var setCursor = proc(u, "SetCursorPos")
var setHook = proc(u, "SetWindowsHookExW")
var nextHook = proc(u, "CallNextHookEx")
var unhook = proc(u, "UnhookWindowsHookEx")
var foreground = proc(u, "GetForegroundWindow")
var windowPID = proc(u, "GetWindowThreadProcessId")
var openProcess = proc(k, "OpenProcess")
var closeHandle = proc(k, "CloseHandle")
var queryImage = proc(k, "QueryFullProcessImageNameW")
var getRect = proc(u, "GetWindowRect")
var monitorFrom = proc(u, "MonitorFromWindow")
var monitorInfo = proc(u, "GetMonitorInfoW")
var clipRect = proc(u, "GetClipCursor")
var clipSeq = proc(u, "GetClipboardSequenceNumber")
var openClip = proc(u, "OpenClipboard")
var closeClip = proc(u, "CloseClipboard")
var getClip = proc(u, "GetClipboardData")
var emptyClip = proc(u, "EmptyClipboard")
var setClip = proc(u, "SetClipboardData")
var globalLock = proc(k, "GlobalLock")
var globalUnlock = proc(k, "GlobalUnlock")
var globalSize = proc(k, "GlobalSize")
var globalAlloc = proc(k, "GlobalAlloc")
var globalFree = proc(k, "GlobalFree")

func w(s string) uintptr      { p, _ := syscall.UTF16PtrFromString(s); return uintptr(unsafe.Pointer(p)) }
func ptr[T any](p *T) uintptr { return uintptr(unsafe.Pointer(p)) }
func txt(h uintptr, s string) { setText.Call(h, w(s)) }
func readText(h uintptr) string {
	n, _, _ := getLen.Call(h)
	if n > 65535 {
		n = 65535
	}
	b := make([]uint16, n+1)
	getText.Call(h, ptr(&b[0]), n+1)
	return syscall.UTF16ToString(b)
}

type point struct{ X, Y int32 }
type rect struct{ L, T, R, B int32 }

func (r rect) width() int32  { return r.R - r.L }
func (r rect) height() int32 { return r.B - r.T }
func screen() rect {
	a, _, _ := metrics.Call(76)
	b, _, _ := metrics.Call(77)
	c, _, _ := metrics.Call(78)
	d, _, _ := metrics.Call(79)
	return rect{int32(a), int32(b), int32(a) + int32(c), int32(b) + int32(d)}
}
func currentSecureClient()*secureinput.Client{secureClientMu.RLock();defer secureClientMu.RUnlock();return secureClient}
func installSecureClient(c *secureinput.Client,gen,epoch uint64)bool{
	secureClientMu.Lock()
	if !still(gen)||linkEpoch.Load()!=epoch||!connected.Load()||role.Load()!=2{
		secureClientMu.Unlock();c.Close();return false
	}
	old:=secureClient;secureClient=c;secureClientEpoch=epoch
	secureClientMu.Unlock()
	if old!=nil&&old!=c{old.Close()}
	return true
}
func dropSecureClient(c *secureinput.Client){
	secureClientMu.Lock()
	if secureClient==c{secureClient=nil;secureClientEpoch=0}
	secureClientMu.Unlock()
	if c!=nil{c.Close()}
}
func closeSecureClient(){
	secureClientMu.Lock();old:=secureClient;secureClient=nil;secureClientEpoch=0;secureClientMu.Unlock()
	if old!=nil{old.Close()}
}
func closeSecureClientForEpoch(epoch uint64){
	secureClientMu.Lock()
	var old *secureinput.Client
	if secureClientEpoch==epoch{old=secureClient;secureClient=nil;secureClientEpoch=0}
	secureClientMu.Unlock()
	if old!=nil{old.Close()}
}
func brokerHealthy()bool{
	c:=currentSecureClient()
	return connected.Load()&&role.Load()==2&&c!=nil&&c.Healthy()
}
func monitorSecureBroker(peerHash [32]byte,gen,epoch uint64,done <-chan struct{}){
	t:=time.NewTicker(2*time.Second);defer t.Stop()
	lastFailure:=""
	for{
		select{case <-done:return;default:}
		if !still(gen)||epoch!=linkEpoch.Load()||!connected.Load(){return}
		var err error
		if sc:=currentSecureClient();sc!=nil{
			if err=sc.Health();err!=nil{dropSecureClient(sc)}
		}else{
			var sc *secureinput.Client
			sc,err=secureinput.Open(peerHash,epoch)
			if err==nil{
				select{case <-done:sc.Close();return;default:}
				if !installSecureClient(sc,gen,epoch){return}
				diagnostic("privileged input broker authenticated and health verified")
			}
		}
		if err!=nil{
			msg:=err.Error()
			if msg!=lastFailure{diagnostic("privileged input broker unavailable: "+msg);lastFailure=msg}
		}else{lastFailure=""}
		select{case <-done:return;case <-t.C:}
	}
}
func rememberSecureCursor(r secureinput.Response){
	if r.Status!=secureinput.StatusAccepted{return}
	secureCursorMu.Lock();secureCursor=point{r.X,r.Y};secureCursorMu.Unlock();secureCursorValid.Store(true)
}
func readCursorPosition() (point,bool) {
	if role.Load()==2&&(privilegedDesktopReady.Load()||foregroundIsElevated.Load())&&secureCursorValid.Load(){
		secureCursorMu.RLock();p:=secureCursor;secureCursorMu.RUnlock();return p,true
	}
	var p point
	ok,_,_:=getCursor.Call(ptr(&p))
	return p,ok!=0
}
func cursor() point { p,_:=readCursorPosition();return p }
const (
	wmDestroy   = 2
	wmClose     = 0x10
	wmCommand   = 0x111
	wmTimer     = 0x113
	wmApp       = 0x8000
	wmForegroundRefresh = wmApp + 7
	wmCursorReturn      = wmApp + 8
	wmMouseMove = 0x200
	idReceive   = 101
	idConnect   = 102
	idStop      = 103
	idCopy      = 104
	idSide      = 105
	idMode      = 106
	idClip      = 107
	idMin       = 108
	idCode      = 109
	idAddr      = 110
	idRefresh   = 111
	idFile      = 112
	idAllowFile = 113
	idRecover   = 114
)

var hwnd, codeBox, statusBox, detailBox, sideBox, modeBox, clipBox, addrBox, btnReceive, btnConnect, btnStop uintptr
var font uintptr
var fileBox, allowFileBox uintptr
var allowFiles, fileBusy atomic.Bool
var fileMu sync.Mutex
var fileStatus = "파일 복사: 연결 후 탐색기에서 Ctrl+C / Ctrl+V"
var cachedForeground uintptr
var deferredEdge edgeIntent // UI / low-level hook thread only
var lastEdgeProbe time.Time
var lastEdgeProbeMoves uint64
var scale = 96

func scaled(v int) int      { return v * scale / 96 }
func fileSay(s string)      { fileMu.Lock(); fileStatus = s; fileMu.Unlock() }
func getFileStatus() string { fileMu.Lock(); defer fileMu.Unlock(); return fileStatus }

var mh, kh uintptr
var connected atomic.Bool
var active atomic.Bool
var blocked atomic.Bool
var enabledClip atomic.Bool
var role atomic.Int32
var side atomic.Int32
var mode atomic.Int32
var rtt atomic.Int64
var lastPeer atomic.Int64
var peerLeaseSupported atomic.Bool
var peerControlLease atomic.Pointer[controlLease]
type peerReturnNotice struct{epoch uint64;token int64;reason string}
var peerReturnStatus atomic.Pointer[peerReturnNotice]
var lastControlAck time.Time // controller UI/hook thread only
var q eventQueue
var sessionMu sync.Mutex
var cancelSession chan struct{}
var liveConn net.Conn
var liveListener net.Listener
var generation atomic.Uint64
var statusMu sync.Mutex
var status = "연결되지 않음"
var detail = ""
var generatedCode string
var currentCode string
var pendingClip = make(chan string, 1)
var anchor point
var lastMouse point
var edgeNote string
var lastEdgeDiagnostic string

func noteEdge(s string) {
	edgeNote = s
	entry:=fmt.Sprintf("%s app=%q policy=%s",s,appName,switchPolicyReason(mode.Load(),appName,currentSwitchRules()))
	if lastEdgeDiagnostic != entry {
		lastEdgeDiagnostic = entry
		diagnostic("controller edge: "+entry)
	}
}

var anchorSet bool
var controlSerial, activeToken, remoteToken int64
var failedKeyUps = map[uint32]packet{}
var failedMouseUps = map[uint32]packet{}
var lastReleaseRetry time.Time
var cooldown time.Time
var keys = map[uint32]bool{}
var buttons = map[uint32]bool{}
var suppressed = map[uint32]bool{}
var suppressedMouse = map[uint32]bool{}
var remoteOn atomic.Bool
var foregroundIsElevated atomic.Bool
var privilegedDesktopReady atomic.Bool
var secureClientMu sync.RWMutex
var secureClient *secureinput.Client
var secureClientEpoch uint64 // protected by secureClientMu
var secureCursorMu sync.RWMutex
var secureCursor point
var secureCursorValid atomic.Bool
var remoteSide uint32
var remoteLast point
var remoteHeldKeys = map[uint32]packet{}
var remoteHeldButtons = map[uint32]packet{}
var lastClipSeq uintptr
var ignoreClip string
var policyRules atomic.Value
var clipboardOut = make(chan packet, 1)

func say(s string)      { statusMu.Lock(); status = s; statusMu.Unlock() }
func describe(s string) { statusMu.Lock(); detail = s; statusMu.Unlock() }
func getStatus() (string, string, string) {
	statusMu.Lock()
	defer statusMu.Unlock()
	return status, detail, generatedCode
}
func setCode(s string) { statusMu.Lock(); generatedCode = s; statusMu.Unlock() }
func add(class, label string, style uint32, x, y, width, height int, id int) uintptr {
	h, _, _ := create.Call(0, w(class), w(label), uintptr(style|0x50000000), uintptr(scaled(x)), uintptr(scaled(y)), uintptr(scaled(width)), uintptr(scaled(height)), hwnd, uintptr(id), 0, 0)
	if font != 0 {
		send.Call(h, 0x30, font, 1)
	}
	return h
}
func cbAdd(h uintptr, s string)  { send.Call(h, 0x143, 0, w(s)) }
func cbSelect(h uintptr, i int)  { send.Call(h, 0x14e, uintptr(i), 0) }
func cbGet(h uintptr) int32      { r, _, _ := send.Call(h, 0x147, 0, 0); return int32(r) }
func initUI()                    { initModernUI() }
func int32ToUint(i int32) uint32 { return uint32(i) }
func startSession(r int32) (chan struct{}, uint64) {
	stopSession()
	sessionMu.Lock()
	defer sessionMu.Unlock()
	ch := make(chan struct{})
	cancelSession = ch
	gen := generation.Add(1)
	role.Store(r)
	q.reset()
	return ch, gen
}
func stopSession() {
	clipboardReset()
	generation.Add(1)
	sessionMu.Lock()
	if cancelSession != nil {
		close(cancelSession)
		cancelSession = nil
	}
	if liveConn != nil {
		liveConn.Close()
		liveConn = nil
	}
	if liveListener != nil {
		liveListener.Close()
		liveListener = nil
	}
	sessionMu.Unlock()
	connected.Store(false)
	closeSecureClient()
	privilegedDesktopReady.Store(false)
	secureCursorValid.Store(false)
	linkEpoch.Add(1)
	inputInboxRemote.signal()
	localReturn("session_stop", false)
	role.Store(0)
	q.reset()
	remoteMu.Lock()
	remoteQueue = nil
	remotePosted = false
	remoteMu.Unlock()
	remotePastePending.Store(0)
	clear(keys)
	clear(buttons)
	setCode("")
	say("연결되지 않음")
	describe("")
}
func still(gen uint64) bool { return generation.Load() == gen }
func canceled(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
func assignConn(c net.Conn, gen uint64) bool {
	sessionMu.Lock()
	defer sessionMu.Unlock()
	if !still(gen) {
		c.Close()
		return false
	}
	liveConn = c
	return true
}
func receiver(ip string) {
	if parsed := net.ParseIP(strings.TrimSpace(ip)); parsed == nil || parsed.To4() == nil || parsed.IsUnspecified() || parsed.IsLoopback() {
		ip = localAddress()
	}
	cert, pin, secret, e := receiverIdentity()
	if e != nil {
		say("인증 정보 준비 실패")
		return
	}
	cfg.Role = 2
	cfg.Code = ""
	saveConfig()
	ch, gen := startSession(2)
	go func() {
		var ln net.Listener
		var e error
		for !canceled(ch) {
			ln, e = net.Listen("tcp4", ":"+port)
			if e == nil {
				break
			}
			if still(gen) {
				say("수신 시작 재시도 · " + e.Error())
				diagnostic("receiver listener failed retry_ms=2000 " + connectionFailure("tcp_listen", e))
			}
			select {
			case <-ch:
				return
			case <-time.After(2 * time.Second):
			}
		}
		if ln == nil {
			return
		}
		sessionMu.Lock()
		if !still(gen) {
			sessionMu.Unlock()
			ln.Close()
			return
		}
		liveListener = ln
		sessionMu.Unlock()
		defer ln.Close()
		go discoveryServer(pin, ch)
		setCode((pairing{net.JoinHostPort(ip, port), pin, secret}).String())
		say("연결 대기 중 · 코드 복사 후 데스크톱에 입력")
		var inputBusy atomic.Bool
		var channelBusy [4]atomic.Bool
		slots := make(chan struct{}, 8)
		for !canceled(ch) {
			raw, e := ln.Accept()
			if e != nil {
				if still(gen) && !canceled(ch) {
					diagnostic("receiver listener stopped " + connectionFailure("tcp_accept", e))
				}
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				raw.Close()
				continue
			}
			go func(raw net.Conn) {
				defer func() { <-slots }()
				defer raw.Close()
				if tc, ok := raw.(*net.TCPConn); ok {
					tc.SetNoDelay(true)
				}
				c := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
				stopWatch := watchCancel(c, ch)
				defer stopWatch()
				r, kind, e := authServerKind(c, secret)
				if e != nil || !still(gen) {
					return
				}
				if kind != 0 {
					if kind < 2 || !connected.Load() || !channelBusy[kind].CompareAndSwap(false, true) {
						return
					}
					defer channelBusy[kind].Store(false)
					sessionMu.Lock()
					linkDone := fileLinkDone
					sessionMu.Unlock()
					if linkDone == nil || canceledRO(linkDone) {
						return
					}
					if kind == 2 {
						batchReceiver(c, r, linkDone, gen, cacheBase(), fileResults, fileSay)
					} else {
						batchSender(c, r, linkDone, gen, fileJobs, fileSay)
					}
					return
				}
				if !inputBusy.CompareAndSwap(false, true) {
					diagnostic("receiver connection rejected stage=input_session kind=busy")
					return
				}
				defer inputBusy.Store(false)
				if !assignConn(c, gen) {
					return
				}
				runLink(c, r, ch, gen, 2, pairing{Secret:secret})
				if still(gen) {
					say("연결 끊김 · 자동 재연결 대기 중")
				}
			}(raw)
		}
	}()
}
func controller(s string) {
	p, e := parsePair(s)
	if e != nil {
		say("연결 코드가 올바르지 않습니다.")
		return
	}
	cfg.Role = 1
	cfg.Code = p.String()
	saveConfig()
	ch, gen := startSession(1)
	go func() {
		waitingSince := time.Now()
		attempt := 0
		const retryDelay = 2 * time.Second
		for !canceled(ch) {
			attempt++
			say("노트북 연결 시도 중…")
			started := time.Now()
			c, r, e := dial(p)
			if e != nil && !canceled(ch) {
				diagnostic(fmt.Sprintf("connection attempt failed attempt=%d source=current elapsed_ms=%d %s",
					attempt, time.Since(started).Milliseconds(), connectionFailure("dial", e)))
				started = time.Now()
				addr, discoveryErr := discoverPeer(p.Pin)
				switch {
				case canceled(ch):
					return
				case discoveryErr != nil:
					diagnostic(fmt.Sprintf("connection discovery failed attempt=%d elapsed_ms=%d %s",
						attempt, time.Since(started).Milliseconds(), connectionFailure("discovery", discoveryErr)))
				case addr == p.Addr:
					diagnostic(fmt.Sprintf("connection discovery found current address attempt=%d elapsed_ms=%d",
						attempt, time.Since(started).Milliseconds()))
				default:
					diagnostic(fmt.Sprintf("connection discovery found changed address attempt=%d elapsed_ms=%d",
						attempt, time.Since(started).Milliseconds()))
					p.Addr = addr
					started = time.Now()
					c, r, e = dial(p)
					if e != nil && !canceled(ch) {
						diagnostic(fmt.Sprintf("connection attempt failed attempt=%d source=discovery elapsed_ms=%d %s",
							attempt, time.Since(started).Milliseconds(), connectionFailure("dial", e)))
					}
				}
			}
			if e == nil {
				if !assignConn(c, gen) {
					return
				}
				diagnostic(fmt.Sprintf("connection established attempt=%d wait_ms=%d",
					attempt, time.Since(waitingSince).Milliseconds()))
				runLink(c, r, ch, gen, 1, p)
				waitingSince = time.Now()
				attempt = 0
			} else if still(gen) {
				say("연결 실패 · 2초 후 재시도")
				describe(e.Error())
				diagnostic(fmt.Sprintf("connection retry scheduled attempt=%d wait_ms=%d retry_ms=%d",
					attempt, time.Since(waitingSince).Milliseconds(), retryDelay.Milliseconds()))
			}
			select {
			case <-ch:
				return
			case <-time.After(retryDelay):
			}
		}
	}()
}

func runLink(c net.Conn, r *bufio.Reader, ch chan struct{}, gen uint64, rl int32, peer pairing) {
	defer c.Close()
	if !still(gen) {
		return
	}
	q.reset()
	for {
		select {
		case <-clipboardOut:
			continue
		default:
		}
		break
	}
	lastPeer.Store(time.Now().UnixNano())
	rtt.Store(0)
	say("연결됨 · TLS 암호화")
	describe("")
	done := make(chan struct{})
	sessionMu.Lock()
	if !still(gen) {
		sessionMu.Unlock()
		return
	}
	fileLinkDone = done
	sessionMu.Unlock()
	epoch := linkEpoch.Add(1)
	peerClipboardFeatures.Store(0)
	peerDesktopPaused.Store(false)
	peerVersion.Store("")
	peerLeaseSupported.Store(false)
	peerControlLease.Store(nil)
	peerReturnStatus.Store(nil)
	fileRateLimit.Store(initialFileRate)
	connected.Store(true)
	inputInboxRemote.signal()
	diagnostic(fmt.Sprintf("link connected role=%d epoch=%d", rl, epoch))
	if rl == 1 {
		go fileChannelLoop(peer, 2, done, gen)
		go fileChannelLoop(peer, 3, done, gen)
	}
	var once sync.Once
	end := func() { once.Do(func() { close(done); c.Close() }) }
	defer func() {
		end()
		if rl==2 {closeSecureClientForEpoch(epoch);if epoch==linkEpoch.Load(){privilegedDesktopReady.Store(false);secureCursorValid.Store(false)}}
		if still(gen) {
			connected.Store(false)
			inputInboxRemote.signal()
			diagnostic(fmt.Sprintf("link disconnected role=%d epoch=%d", rl, epoch))
			post.Call(hwnd, wmApp+1, 0, 0)
		}
	}()
	if rl==2 {go monitorSecureBroker(sha256.Sum256([]byte(peer.Secret)),gen,epoch,done)}
	go func() {
		defer end()
		for {
			_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
			p, e := readPacket(r)
			if e != nil || !validInput(p) || !still(gen) {
				if e != nil {
					diagnostic(fmt.Sprintf("input transport read failed kind=%s role=%d epoch=%d idle_ms=%d", transportErrorKind(e), rl, epoch, (time.Now().UnixNano()-lastPeer.Load())/int64(time.Millisecond)))
				} else {
					if !still(gen) {
						diagnostic("input transport session superseded")
					} else {
						diagnostic("input transport invalid packet category="+inputPacketCategory(p.T))
					}
				}
				return
			}
			lastPeer.Store(time.Now().UnixNano())
			if p.T == "move" || p.T == "mouse" || p.T == "key" { diagReceived.Add(1) }
			switch p.T {
			case "ping":
				if epoch==linkEpoch.Load(){peerClipboardFeatures.Store(p.A & featureImageClipboard);updatePeerDesktop(p.A);notePeerVersion(p.S);notePeerControl(epoch,p)}
				if !q.push(packet{T: "pong", N: p.N, A:desktopFeatureBits(desktopReady.Load(),privilegedDesktopReady.Load())|featureControlLease,S:appVersion,Control:receiverLeaseToken(epoch)}) {
					diagnostic("input transport closing: pong queue overflow")
					return
				}
			case "pong":
				latency:=time.Duration(time.Now().UnixNano()-p.N)
				rtt.Store(int64(latency))
				if epoch==linkEpoch.Load(){peerClipboardFeatures.Store(p.A & featureImageClipboard);updatePeerDesktop(p.A);notePeerVersion(p.S);notePeerControl(epoch,p);updateFileRate(latency)}
			case "clip", "clipfiles", "clipimage":
				if enabledClip.Load() {
					p.epoch = epoch
					markRemoteClipboard(&p)
					if !enqueueRemote(p) {
						diagnostic("clipboard UI queue overflow")
						return
					}
				}
			case "return":
				if rl == 1 {
					reason := "unspecified"
					switch p.S {
					case "edge", "cursor_unconfirmed", "desktop_unavailable", "input_unavailable", "input_stale", "receiver_fixed", "receiver_recovery":
						reason = p.S
					}
					peerReturnStatus.Store(&peerReturnNotice{epoch:epoch,token:p.N,reason:reason})
					diagnostic("peer requested control return reason=" + reason)
					post.Call(hwnd, wmApp+2, uintptr(p.Y), uintptr(p.N))
				}
			default:
				if rl == 2 {
					if !inputInboxRemote.push(epoch, p) {
						diagnostic("receiver input queue overflow")
						return
					}
				}
			}
		}
	}()
	tick := time.NewTicker(4 * time.Millisecond)
	defer tick.Stop()
	ping := time.NewTicker(400 * time.Millisecond)
	defer ping.Stop()
	for {
		select {
		case <-ch:
			diagnostic(fmt.Sprintf("link stopped by session role=%d epoch=%d",rl,epoch))
			return
		case <-done:
			diagnostic(fmt.Sprintf("link worker ended role=%d epoch=%d",rl,epoch))
			return
		case <-ping.C:
			if time.Now().UnixNano()-lastPeer.Load()>int64(time.Second){updateFileRate(0)}
			if e := diagnosticWritePacket(c, packet{T: "ping", N: time.Now().UnixNano(), A:desktopFeatureBits(desktopReady.Load(),privilegedDesktopReady.Load())|featureControlLease,S:appVersion,Control:receiverLeaseToken(epoch)}); e != nil {
				return
			}
		case <-tick.C:
			items, overflow := q.drain()
			if overflow {
				diagnostic("input transport closing: outgoing queue overflow")
				return
			}
			for _, p := range items {
				if e := diagnosticWritePacket(c, p); e != nil {
					return
				}
			}
			if len(items) == 0 {
				select {
				case p := <-clipboardOut:
					if e := diagnosticWritePacket(c, p); e != nil {
						return
					}
				default:
				}
			}
		}
	}
}

var remoteMu sync.Mutex
var remoteQueue []packet
var remotePosted bool

func enqueueRemote(p packet) bool {
	remoteMu.Lock()
	defer remoteMu.Unlock()
	if len(remoteQueue) > 512 {
		return false
	}
	remoteQueue = append(remoteQueue, p)
	if !remotePosted {
		remotePosted = true
		post.Call(hwnd, wmApp+3, 0, 0)
	}
	return true
}
func drainRemote() {
	remoteMu.Lock()
	items := remoteQueue
	remoteQueue = nil
	remotePosted = false
	remoteMu.Unlock()
	if !connected.Load() {
		return
	}
	for _, p := range items {
		if p.epoch != linkEpoch.Load() {
			continue
		}
		if p.T == "clip" || p.T == "clipfiles" || p.T=="clipimage" {
			if enabledClip.Load() && desktopReady.Load() {
				clipboardPoll()
				acceptClipboard(p)
			} else {resolveRemotePaste(p.ticket)}
		}
	}
}
func diagnosticWritePacket(c net.Conn, p packet) error {
	defer diagMark(&diagWrite)()
	e := writePacket(c,p)
	if e != nil { diagnostic("transport write failed kind="+transportErrorKind(e)) } else if p.T == "move" || p.T == "mouse" || p.T == "key" { diagSent.Add(1) }
	return e
}
func queue(p packet) bool {
	if !connected.Load() {
		return false
	}
	if !q.push(p) {
		connected.Store(false)
		inputInboxRemote.signal()
		diagnostic("outgoing input queue overflow")
		post.Call(hwnd, wmApp+1, 0, 0)
		return false
	}
	if p.T == "move" || p.T == "mouse" || p.T == "key" { diagQueued.Add(1) }
	return true
}
func notePeerControl(epoch uint64,p packet) {
	peerLeaseSupported.Store(p.A&featureControlLease!=0)
	peerControlLease.Store(&controlLease{epoch:epoch,token:p.Control,at:time.Now()})
}

// Both physical hooks and the UI timer fail open when actual input is unavailable.
func checkControllerSafety() {
	if !active.Load(){return}
	now:=time.Now()
	reason:=""
	if !connected.Load() || now.UnixNano()-lastPeer.Load()>int64(inputSilenceLimit) {
		reason="transport_silence_or_disconnect"
	} else if !anchorSet || !desktopHandoffAllowed(localInputAvailable(),peerDesktopPaused.Load()) {
		reason="input_unavailable"
	} else {
		if l:=peerControlLease.Load();l.matches(linkEpoch.Load(),activeToken,now,controlLeaseTimeout)&&l.at.After(lastControlAck){lastControlAck=l.at}
		if controlLeaseExpired(lastControlAck,now){reason="receiver_lease_expired"}
	}
	if reason!="" {
		localReturn(reason,connected.Load())
		cooldown=now.Add(2*time.Second)
		noteEdge("입력 응답 없음 · 로컬 제어 복귀")
	}
}

func localReturn(reason string, notify bool) {
	finishControllerHandoff(reason, notify, nil)
}

func finishControllerHandoff(reason string, notify bool, peerY *int32) {
	deferredEdge = edgeIntent{}
	if !active.Swap(false) {
		return
	}
	wasParked := anchorSet
	anchorSet = false
	cooldown = time.Now().Add(450 * time.Millisecond)
	diagnostic(fmt.Sprintf("controller local return reason=%s notify=%t connected=%t", reason, notify, connected.Load()))
	if notify {
		queue(packet{T: "leave"})
	}
	if wasParked && desktopReady.Load() {
		scheduleCursorReturn(peerY)
	}
}

func returnAt(y int32, token int64) {
	if !active.Load() || !matchingReturn(activeToken, token) {
		return
	}
	finishControllerHandoff("peer_return", false, &y)
	if p:=peerReturnStatus.Load();p!=nil&&p.epoch==linkEpoch.Load()&&p.token==token{
		switch p.reason {
		case "edge":noteEdge("화면 경계 · 데스크톱 복귀")
		case "receiver_fixed":noteEdge("상대 PC 고정 · 전환 차단")
		case "receiver_recovery":noteEdge("상대 PC에서 입력 복구")
		case "desktop_unavailable":noteEdge("상대 입력 화면 사용 불가")
		default:noteEdge("상대 입력 응답 없음 · 안전 복귀")
		}
	}
}

type mouseHook struct {
	Pt                point
	Data, Flags, Time uint32
	Extra             uintptr
}
type keyHook struct {
	VK, Scan, Flags, Time uint32
	Extra                 uintptr
}

func pass(h uintptr, n int, w, l uintptr) uintptr {
	v, _, _ := nextHook.Call(h, uintptr(n), w, l)
	return v
}

// Clear stale local press bookkeeping from actual Windows key state.
// Never use this on remotely suppressed inputs, which Windows may not register.
func physicallyDown(vk uint32) bool {
	v, _, _ := asyncKey.Call(uintptr(vk))
	return v&0x8000 != 0
}
func localHeld() bool {
	pruneReleased(keys, physicallyDown)
	for b := range buttons {
		vk := map[uint32]uint32{1: 1, 2: 2, 3: 4, 11: 5, 12: 6}[b]
		if vk == 0 || !physicallyDown(vk) {
			delete(buttons, b)
		}
	}
	// Also check keys pressed before the session began (including Alt/Ctrl).
	for _, vk := range []uint32{1, 2, 4, 5, 6, 0x10, 0x11, 0x12, 0x5b, 0x5c} {
		if physicallyDown(vk) {
			return true
		}
	}
	return len(keys) > 0 || len(buttons) > 0
}
func installHooks() bool {
	hinst, _, _ := proc(k, "GetModuleHandleW").Call(0)
	if mh != 0 {
		unhook.Call(mh)
		mh = 0
	}
	if kh != 0 {
		unhook.Call(kh)
		kh = 0
	}
	mh, _, _ = setHook.Call(14, mouseCallback, hinst, 0)
	kh, _, _ = setHook.Call(13, keyCallback, hinst, 0)
	if mh == 0 || kh == 0 {
		if mh != 0 {
			unhook.Call(mh)
			mh = 0
		}
		if kh != 0 {
			unhook.Call(kh)
			kh = 0
		}
		return false
	}
	diagLastMove.Store(time.Now().UnixNano())
	lastMouse = cursor()
	return true
}

var mouseCallback, keyCallback uintptr

func recoverInput() {
	diagnostic("input hook recovery reason=manual_recovery")
	localReturn("manual_recovery", true)
	if role.Load()==2 {requestReceiverRecovery()}
	clear(keys)
	clear(buttons)
	// Preserve suppressed releases until observed; do not release local keys
	// synthetically or steal focus from the foreground app.
	cooldown = time.Now().Add(200 * time.Millisecond)
	if installHooks() {
		edgeNote = "입력 복구 완료 · 경계로 이동하세요"
	} else {
		edgeNote = "입력 후크 복구 실패 · 다시 실행하세요"
	}
}
func mouseProc(n int, wparam, lparam uintptr) uintptr {
	if int32(n) < 0 {
		return pass(mh, n, wparam, lparam)
	}
	m := *(*mouseHook)(unsafe.Pointer(lparam))
	if m.Flags&1 == 0 && !pendingCursorReturn.until.IsZero() &&
		(uint32(wparam) != wmMouseMove || m.Pt != pendingCursorReturn.parked) {
		pendingCursorReturn = cursorReturn{}
	}
	if m.Flags&1 != 0 || role.Load() != 1 || !desktopReady.Load() {
		return pass(mh, n, wparam, lparam)
	}
	typ := uint32(wparam)
	if typ == wmMouseMove {
		diagLastMove.Store(time.Now().UnixNano())
		diagHook.Add(1)
	}
	if typ != wmMouseMove { deferredEdge = edgeIntent{} }
	base, down, up := mouseButton(typ, m.Data)
	if down {
		buttons[base] = true
	}
	if up {
		delete(buttons, base)
		if suppressedMouse[base] && !active.Load() {
			delete(suppressedMouse, base)
			return 1
		}
	}
	checkControllerSafety()
	if active.Load() {
		if typ == wmMouseMove {
			// Hook blocks local motion; measure relative to the actual parked position.
			if !anchorSet {
				localReturn("anchor_unavailable",true)
				return pass(mh,n,wparam,lparam)
			}
			dx, dy := m.Pt.X-anchor.X, m.Pt.Y-anchor.Y
			if dx != 0 || dy != 0 {
				if !queue(packet{T: "move", X: dx, Y: dy}) {
					localReturn("send_failed", false)
					return pass(mh, n, wparam, lparam)
				}
			}
			return 1
		}
		if !validMouseMessage(typ) {return pass(mh,n,wparam,lparam)}
		if down {
			suppressedMouse[base] = true
		}
		if up {
			delete(suppressedMouse, base)
		}
		if !queue(packet{T: "mouse", A: typ, B: m.Data}) {
			localReturn("send_failed", false)
			return pass(mh, n, wparam, lparam)
		}
		return 1
	}
	if typ == wmMouseMove {
		old := lastMouse
		lastMouse = m.Pt
		r := screen()
		// The previous hook sample can be stale after cursor parking, a
		// desktop change or a foreground application moving the pointer.
		// At the joining edge, prefer the actual pre-dispatch cursor.
		if atJoiningEdge(side.Load(), m.Pt.X, r.L, r.R) {
			if actual, ok := readCursorPosition(); ok {
				old = actual
			}
		}
		s := side.Load()
		if !edgePoint(s, m.Pt.X, m.Pt.Y, r.L, r.T, r.R, r.B) {
			deferredEdge = edgeIntent{}
			if controllerEdgeReady() && atJoiningEdge(s, m.Pt.X, r.L, r.R) && r.height() > 1 {
				noteEdge("모서리 보호 · 화면 가장자리 가운데로 이동")
			}
		} else if ((s == 0 && m.Pt.X >= old.X) || (s == 1 && m.Pt.X <= old.X)) {
			if reason:=controllerEdgeBlockReason();reason!="" {deferredEdge=edgeIntent{};noteEdge(reason);return pass(mh,n,wparam,lparam)}
			if localHeld() {
				deferredEdge = edgeIntent{}
				noteEdge("키 또는 버튼 누름 · 놓고 다시 이동")
			} else {
				h, _, _ := foreground.Call()
				currentMode := mode.Load()
				{
					// Park the cursor after Windows has finished dispatching this hook.
					deferredEdge = edgeIntent{
						until: time.Now().Add(edgeIntentLifetime), window: h,
						epoch: linkEpoch.Load(), desktop: desktopGeneration.Load(),
						side: s, mode: currentMode,
					}
					if currentMode == 0 && h != cachedForeground {
						noteEdge("활성 앱 확인 중")
					}
					requestControllerForegroundRefresh()
				}
			}
		} else {
			deferredEdge = edgeIntent{}
			noteEdge("화면 경계 도달 · 전환 방향 불일치")
		}
	}
	return pass(mh, n, wparam, lparam)
}
// Shared gates for immediate and deferred handoff. Never relax game or desktop protection.
func controllerEdgeBlockReason() string {
	switch {
	case !connected.Load(): return "연결 끊김 · 전환 불가"
	case role.Load()!=1 || active.Load() || mh==0 || kh==0: return "입력 제어 대기"
	case !peerLeaseSupported.Load(): return "양쪽 FlowLink 0.3.12 이상 필요"
	case !desktopHandoffAllowed(localInputAvailable(),peerDesktopPaused.Load()): return "입력 화면 사용 불가"
	case mode.Load()==2: return "현재 PC 고정 · 전환하지 않음"
	case time.Now().Before(cooldown): return "안전 복귀 후 잠시 대기"
	default:return ""
	}
}
func controllerEdgeReady() bool {return controllerEdgeBlockReason()==""}

func beginEdgeHandoff(pos point, r rect) bool {
	if !controllerEdgeReady() || !edgePoint(side.Load(), pos.X, pos.Y, r.L, r.T, r.R, r.B) || localHeld() {
		return false
	}
	if mode.Load() == 0 {
		h, _, _ := foreground.Call()
		if h != cachedForeground {noteEdge("활성 앱 확인 중");return false}
		if blocked.Load() {noteEdge("보호 앱 · 전환하지 않음");return false}
	}
	if time.Now().UnixNano()-lastPeer.Load() > int64(inputSilenceLimit) {
		noteEdge("통신 응답 대기 · 복구 후 전환")
		return false
	}
	pendingCursorReturn = cursorReturn{}
	target := point{r.L + r.width()/2, r.T + r.height()/2}
	if !inputDesktopReady(){
		cooldown=time.Now().Add(150*time.Millisecond)
		noteEdge("입력 화면 사용 불가")
		return false
	}
	if !cursorTargetAllowed(target){
		cooldown=time.Now().Add(150*time.Millisecond)
		noteEdge("앱의 커서 이동 제한 · 전환 불가")
		return false
	}
	if !setControllerCursor(target,"park"){
		cursorFailureWindow, _, _ = foreground.Call()
		cursorFailureMoves = uint64(diagHook.Load())
		deferredEdge = edgeIntent{}
		fallbackValid = false
		cooldown=time.Now().Add(150*time.Millisecond)
		noteEdge("커서 이동 제한 · 다른 창에서 다시 시도")
		return false
	}
	parked, ok := readCursorPosition()
	if !ok || !cursorPositionMatches(parked.X,parked.Y,target.X,target.Y,controllerParkTolerance) {
		diagnostic(fmt.Sprintf("controller cursor park position unconfirmed app=%q read_ok=%t delta=(%d,%d)",appName,ok,parked.X-target.X,parked.Y-target.Y))
		cooldown = time.Now().Add(150*time.Millisecond)
		noteEdge("커서 위치 확인 실패 · 다시 시도")
		return false
	}
	anchor = parked
	handoffEntryY = pos.Y
	anchorSet = true
	controlSerial++
	activeToken = controlSerial
	lastControlAck=time.Now()
	active.Store(true)
	if !queue(packet{T: "enter", N: activeToken, A: uint32(side.Load()), Y: clamp((pos.Y-r.T)*10000/(r.height()-1), 0, 10000)}) {
		localReturn("enter_send_failed", false)
		return false
	}
	noteEdge("노트북 전환 · 입력 확인 대기")
	return true
}

func retryDeferredEdge() {
	if deferredEdge.until.IsZero() { return }
	intent := deferredEdge
	h, _, _ := foreground.Call()
	r := screen()
	pos, ok := readCursorPosition()
	if reason := controllerEdgeBlockReason(); reason != "" {
		noteEdge(reason)
		deferredEdge = edgeIntent{}
		return
	}
	if mode.Load() != intent.mode || localHeld() ||
		!intent.matches(time.Now(), h, linkEpoch.Load(), desktopGeneration.Load(), side.Load()) {
		diagnostic(fmt.Sprintf("controller edge cancelled app=%q expired=%t window_changed=%t mode_changed=%t held=%t epoch_changed=%t desktop_changed=%t side_changed=%t", appName, time.Now().After(intent.until), h != intent.window, mode.Load() != intent.mode, localHeld(), linkEpoch.Load() != intent.epoch, desktopGeneration.Load() != intent.desktop, side.Load() != intent.side))
		deferredEdge = edgeIntent{}
		return
	}
	if !ok || !edgePoint(intent.side, pos.X, pos.Y, r.L, r.T, r.R, r.B) {
		// The posted message can be handled before Windows updates the
		// cursor. Wait for a fresh sample while the edge intent remains valid.
		if !ok { noteEdge("커서 위치 읽기 실패") } else { noteEdge("화면 경계 위치 확인 대기") }
		return
	}
	if intent.mode == 0 {
		refreshSmartProtection(true)
		current, _, _ := foreground.Call()
		if current != h { deferredEdge = edgeIntent{}; return }
		if h != cachedForeground { noteEdge("활성 앱 확인 중"); return }
	}
	deferredEdge = edgeIntent{} // one attempt, never replay a click or drag
	beginEdgeHandoff(pos, r)
}

func mouseButton(t, d uint32) (uint32, bool, bool) {
	switch t {
	case 0x201:
		return 1, true, false
	case 0x202:
		return 1, false, true
	case 0x204:
		return 2, true, false
	case 0x205:
		return 2, false, true
	case 0x207:
		return 3, true, false
	case 0x208:
		return 3, false, true
	case 0x20b:
		return 10 + (d >> 16), true, false
	case 0x20c:
		return 10 + (d >> 16), false, true
	}
	return 0, false, false
}
func keyProc(n int, wparam, lparam uintptr) uintptr {
	if int32(n) < 0 {
		return pass(kh, n, wparam, lparam)
	}
	m := *(*keyHook)(unsafe.Pointer(lparam))
	if m.Flags&0x10 != 0 || !desktopReady.Load() {
		return pass(kh, n, wparam, lparam)
	}
	up := m.Flags&0x80 != 0
	if role.Load()==2 && m.VK==0x7b && !up && physicallyDown(0x11) && physicallyDown(0x12) {
		requestReceiverRecovery()
		return 1
	}
	if role.Load() == 1 { deferredEdge = edgeIntent{} }
	checkControllerSafety()
	if role.Load() != 1 || !active.Load() {
		if localPasteKey(m.VK, up) {
			return 1
		}
	}
	if role.Load() != 1 {
		return pass(kh, n, wparam, lparam)
	}
	if up {
		delete(keys, m.VK)
	} else {
		keys[m.VK] = true
	}
	if up && suppressed[m.VK] && !active.Load() {
		delete(suppressed, m.VK)
		return 1
	}
	if active.Load() {
		if !connected.Load() {
			localReturn("disconnected", false)
			return pass(kh, n, wparam, lparam)
		}
		if m.VK == 0x7b && !up && (keys[0xa2] || keys[0xa3] || keys[0x11]) && (keys[0xa4] || keys[0xa5] || keys[0x12]) {
			suppressed[m.VK] = true
			localReturn("emergency_hotkey", true)
			return 1
		}
		if up {
			delete(suppressed, m.VK)
		} else {
			suppressed[m.VK] = true
		}
		f := int32(0)
		if m.Flags&1 != 0 {
			f |= 1
		}
		if up {
			f |= 2
		}
		if !queue(packet{T: "key", A: m.VK, B: m.Scan, X: f}) {
			localReturn("send_failed", false)
			return pass(kh, n, wparam, lparam)
		}
		return 1
	}
	return pass(kh, n, wparam, lparam)
}

// INPUT union is 40 bytes on Windows x64. KEYBDINPUT/MOUSEINPUT share offset 8.
func injectMouse(flags, data uint32) bool {
	if foregroundRouteBlocked() {
		return false
	}
	broker := currentSecureClient()
	kind := secureinput.KindMouse
	useBroker := privilegedDesktopReady.Load() || foregroundIsElevated.Load()
	targetPermission := secureinput.PermissionOrdinary
	if !useBroker && broker != nil && desktopReady.Load() && secureinput.MouseTargetButton(flags, data) {
		target := secureinput.CurrentMouseTarget()
		if target.PID != 0 && target.PID != foregroundRoute.window.PID {
			targetPermission = secureinput.QueryWindowPermission(target)
			useBroker = targetPermission != secureinput.PermissionOrdinary
			kind = secureinput.KindMouseTarget
		}
	}
	if useBroker {
		if broker != nil {
			result, err := broker.Inject(secureinput.Request{Kind: kind, Flags: flags, Data: data})
			if err == nil && result.Status == secureinput.StatusAccepted {
				rememberSecureCursor(result)
				return true
			}
			if err != nil {
				dropSecureClient(broker)
			}
			// A denied target with unknown permission can still accept
			// ordinary Windows input. An ambiguous delivery must end here.
			if kind == secureinput.KindMouseTarget &&
				(err != nil || result.Status != secureinput.StatusDenied || targetPermission == secureinput.PermissionElevated) {
				return false
			}
		}
		if foregroundNeedsBroker {
			return false
		}
	}
	return desktopReady.Load() && wininput.Mouse(flags, data)
}
func injectKey(p packet,forceUp bool) bool {
	if foregroundRouteBlocked(){return false}
	if privilegedDesktopReady.Load()||foregroundIsElevated.Load(){
		if c:=currentSecureClient();c!=nil{
			r,e:=c.Inject(secureinput.Request{Kind:secureinput.KindKey,VK:uint16(p.A),Scan:uint16(p.B),WireFlags:uint16(p.X),ForceUp:forceUp})
			if e==nil&&r.Status==secureinput.StatusAccepted{rememberSecureCursor(r);return true}
			if e!=nil{dropSecureClient(c)}
			if !desktopReady.Load()||foregroundNeedsBroker{return false}
		}else if !desktopReady.Load()||foregroundNeedsBroker{return false}
	}
	if !desktopReady.Load(){return false}
	return wininput.Key(p.A,p.B,p.X,forceUp)
}

func mouseFlags(t uint32) uint32 {
	switch t {
	case 0x201:
		return 2
	case 0x202:
		return 4
	case 0x204:
		return 8
	case 0x205:
		return 16
	case 0x207:
		return 32
	case 0x208:
		return 64
	case 0x20a:
		return 0x800
	case 0x20b:
		return 0x80
	case 0x20c:
		return 0x100
	case 0x20e:
		return 0x1000
	}
	return 0
}
func mouseData(p packet) uint32 {
	if p.A == 0x20a || p.A == 0x20e {
		return uint32(int32(int16(p.B >> 16)))
	}
	if p.A == 0x20b || p.A == 0x20c {
		return p.B >> 16
	}
	return 0
}
func releaseRemote() {
	remoteWorkerLease.Store(nil)
	receiverUnhealthySince=time.Time{}
	if !desktopReady.Load() && !privilegedDesktopReady.Load() {
		// No authorized desktop is available; discard stale held state.
		clear(remoteHeldKeys);clear(remoteHeldButtons);clear(failedKeyUps);clear(failedMouseUps)
		remoteOn.Store(false)
		remoteReturnGuard=returnGuard{}
		remoteMoveFailureSince=time.Time{}
		remotePendingConfirmation=false
		suppressRemoteV=false
		clearInjectionWarning()
		return
	}
	for _, p := range remoteHeldKeys {
		injectKey(p, true)
	}
	for _, p := range remoteHeldButtons {
		p.A++
		injectMouse(mouseFlags(p.A), mouseData(p))
	}
	clear(remoteHeldKeys)
	clear(remoteHeldButtons)
	clear(failedKeyUps)
	clear(failedMouseUps)
	remoteOn.Store(false)
	remoteReturnGuard = returnGuard{}
	remoteMoveFailureSince = time.Time{}
	remotePendingConfirmation=false
	suppressRemoteV = false
	clearInjectionWarning()
}
func handleRemote(p packet) {
	switch p.T {
	case "enter":
		releaseRemote()
		if mode.Load()==2 {queue(packet{T:"return",N:p.N,Y:5000,S:"receiver_fixed"});return}
		r := screen()
		if r.width() < 3 || r.height() < 3 {
			queue(packet{T:"return",N:p.N,Y:5000,S:"input_unavailable"})
			return
		}
		remoteSide = p.A
		remoteToken = p.N
		x := r.L + 2
		if p.A == 1 {
			x = r.R - 3
		}
		y := r.T + p.Y*(r.height()-1)/10000
		remoteOn.Store(true)
		remoteReturnGuard.readyAt = time.Now().Add(returnEntryDelay)
		if remoteMoveTo(point{x,y},r,cursorEnterConfirmTimeout) {
			diagnostic("receiver entered")
		} else {
			diagnostic("receiver enter cursor placement pending")
		}
	case "leave":
		releaseRemote()
	case "move":
		if !remoteOn.Load() {
			return
		}
		r := screen()
		if r.width() < 3 || r.height() < 3 {
			return
		}
		retryFailedReleases()
		pos,ok := readCursorPosition()
		if !ok { remoteMoveFailed("GetCursorPos");return }
		pos.X, pos.Y = clamp(pos.X, r.L, r.R-1), clamp(pos.Y, r.T, r.B-1)
		nx, ny := pos.X+p.X, pos.Y+p.Y
		target:=point{clamp(nx,r.L,r.R-1),clamp(ny,r.T,r.B-1)}
		if !remoteMoveTo(target,r,cursorMoveConfirmTimeout) {return}
		remoteReturnGuard.observe(remoteSide, remoteLast.X, r.L, r.R)
		eligible := len(remoteHeldButtons) == 0 && len(remoteHeldKeys) == 0 && mode.Load() != 2 && !(mode.Load() == 0 && blocked.Load())
		// A confirmed move may land up to two pixels short of the requested edge.
		// Only accept that tolerance after explicitly targeting the joining edge.
		atEdge:=confirmedReturnEdge(remoteSide,target.X,remoteLast.X,r.L,r.R)
		startX:=pos.X
		if atEdge && confirmedReturnEdge(remoteSide,target.X,pos.X,r.L,r.R) {
			// Avoid losing all outward pressure when Windows repeatedly reports
			// an otherwise confirmed edge position one pixel inside the screen.
			if remoteSide==0 && p.X<0 {startX=r.L}
			if remoteSide==1 && p.X>0 {startX=r.R-1}
		}
		if remoteReturnGuard.update(remoteSide,startX,p.X,p.Y,r.L,r.R,eligible && atEdge && remoteLast.Y>r.T+10 && remoteLast.Y<r.B-11,time.Now()) && !cursorOverTaskbar() {
			diagnostic("receiver deliberate edge return (physical edge)")
			y := remoteLast.Y
			releaseRemote()
			queue(packet{T: "return", N: remoteToken, Y: clamp((y-r.T)*10000/(r.height()-1), 0, 10000), S: "edge"})
			return
		}
	case "key":
		if !remoteOn.Load() {
			return
		}
		if remotePasteKey(p) {
			return
		}
		if p.X&2==0 {
			if _,pending:=failedKeyUps[p.A];pending {return}
		}
		if !injectKey(p, false) {
			noteInjectionFailure("keyboard")
			if p.X&2 != 0 {
				if _, held := remoteHeldKeys[p.A]; held {
					failedKeyUps[p.A] = p
				}
			}
			return
		}
		clearInjectionWarning()
		delete(failedKeyUps, p.A)
		if p.X&2 != 0 {
			delete(remoteHeldKeys, p.A)
		} else {
			remoteHeldKeys[p.A] = p
		}
	case "mouse":
		if !remoteOn.Load() {
			return
		}
		if remotePendingConfirmation {
			confirmPendingCursor()
		}
		if !remoteMoveFailureSince.IsZero() {
			b, _, up := mouseButton(p.A, p.B)
			if _, held := remoteHeldButtons[b]; !up || !held {
				noteInjectionFailure("mouse_cursor_unconfirmed")
				return
			}
		}
		b, down, up := mouseButton(p.A, p.B)
		if down {
			if _,pending:=failedMouseUps[b];pending {return}
		}
		f := mouseFlags(p.A)
		if f == 0 {
			return
		}
		if !injectMouse(f, mouseData(p)) {
			noteInjectionFailure("mouse")
			if b, _, up := mouseButton(p.A, p.B); up {
				if _, held := remoteHeldButtons[b]; held {
					failedMouseUps[b] = p
				}
			}
			return
		}
		clearInjectionWarning()
		delete(failedMouseUps, b)
		if down {
			remoteHeldButtons[b] = p
		}
		if up {
			delete(remoteHeldButtons, b)
		}
	}
}

// Retry only release events for inputs we actually injected. Never replay a failed down/click.
func retryFailedReleases() {
	if len(failedKeyUps)+len(failedMouseUps) == 0 || time.Since(lastReleaseRetry) < 100*time.Millisecond {
		return
	}
	lastReleaseRetry = time.Now()
	for id, p := range failedKeyUps {
		if injectKey(p, true) {
			delete(failedKeyUps, id)
			delete(remoteHeldKeys, id)
		}
	}
	for id, p := range failedMouseUps {
		if injectMouse(mouseFlags(p.A), mouseData(p)) {
			delete(failedMouseUps, id)
			delete(remoteHeldButtons, id)
		}
	}
}

func activeApp() (string, bool) {
	h, _, _ := foreground.Call()
	if h == 0 {
		return "바탕화면 전환 중", false
	}
	var cls [128]uint16
	proc(u, "GetClassNameW").Call(h, ptr(&cls[0]), 128)
	cn := syscall.UTF16ToString(cls[:])
	if cn == "Progman" || cn == "WorkerW" || cn == "Shell_TrayWnd" || cn == "Shell_SecondaryTrayWnd" {
		return "Windows 바탕화면", false
	}
	name:=windowExeName(h)
	return name,currentSwitchRules().protected(name)
}
func readClipboard() (string, bool) {
	v, _, _ := openClip.Call(hwnd)
	if v == 0 {
		return "", false
	}
	defer closeClip.Call()
	h, _, _ := getClip.Call(13)
	if h == 0 {
		return "", false
	}
	n, _, _ := globalSize.Call(h)
	if n < 2 || n > maxClipboard*2+2 {
		return "", false
	}
	p, _, _ := globalLock.Call(h)
	if p == 0 {
		return "", false
	}
	defer globalUnlock.Call(h)
	s := syscall.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(p)), int(n/2)))
	if len(s) > maxClipboard {
		return "", false
	}
	return s, true
}
func writeClipboard(s string) bool {
	if len(s) > maxClipboard || strings.ContainsRune(s, 0) {
		return false
	}
	b, e := syscall.UTF16FromString(s)
	if e != nil {
		return false
	}
	h, _, _ := globalAlloc.Call(2, uintptr(len(b)*2))
	if h == 0 {
		return false
	}
	p, _, _ := globalLock.Call(h)
	if p == 0 {
		globalFree.Call(h)
		return false
	}
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(p)), len(b)), b)
	globalUnlock.Call(h)
	if v, _, _ := openClip.Call(hwnd); v == 0 {
		globalFree.Call(h)
		return false
	}
	defer closeClip.Call()
	if v, _, _ := emptyClip.Call(); v == 0 {
		globalFree.Call(h)
		return false
	}
	if v, _, _ := setClip.Call(13, h); v == 0 {
		globalFree.Call(h)
		return false
	}
	return true
}

var lastFileUI string
var lastUI string
var lastDetail string
var lastCode string
var tickCount int
var appName string
var clipPending *string
var foregroundRefreshPosted bool

func requestControllerForegroundRefresh() {
	if !foregroundRefreshPosted {
		ok, _, _ := post.Call(hwnd, wmForegroundRefresh, 0, 0)
		foregroundRefreshPosted = ok != 0
	}
}

func refreshSmartProtection(force bool) {
	h, _, _ := foreground.Call()
	if h == cachedForeground && !force {
		return
	}
	name, protect := activeApp()
	after, _, _ := foreground.Call()
	if after != h {
		cachedForeground = 0
		return
	}
	if appName!=name {edgeNote=""}
	appName = name
	if blocked.Swap(protect) != protect {
		diagnostic(fmt.Sprintf("smart protection active=%t app=%q", protect, appName))
	}
	cachedForeground = h
}

// Sample outside the low-level hook; never change cursor or input state here.
// Observe real cursor motion independently of hook delivery. Require a fresh
// outward movement from inside the screen; never switch on a stationary edge.
var fallbackPos point
var fallbackValid bool
var fallbackWindow uintptr
var fallbackEpoch uint64
var fallbackSide int32

var cursorFailureWindow uintptr
var cursorFailureMoves uint64

func pollControllerEdge() {
	if cursorFailureWindow != 0 {
		h, _, _ := foreground.Call()
		if h == cursorFailureWindow && uint64(diagHook.Load()) == cursorFailureMoves {
			fallbackValid = false
			return
		}
		cursorFailureWindow = 0
		fallbackValid = false
	}

	if !controllerEdgeReady() || localHeld() || !pendingCursorReturn.until.IsZero() {
		fallbackValid = false
		return
	}
	p, ok := readCursorPosition()
	if !ok { fallbackValid = false; return }
	h, _, _ := foreground.Call()
	r := screen()
	s := side.Load()
	epoch := linkEpoch.Load()
	old := fallbackPos
	valid := fallbackValid && fallbackWindow == h && fallbackEpoch == epoch && fallbackSide == s
	fallbackPos, fallbackValid, fallbackWindow, fallbackEpoch, fallbackSide = p, true, h, epoch, s
	if !valid || !deferredEdge.until.IsZero() || !edgePoint(s,p.X,p.Y,r.L,r.T,r.R,r.B) || atJoiningEdge(s,old.X,r.L,r.R) { return }
	if (s == 0 && p.X <= old.X) || (s == 1 && p.X >= old.X) { return }
	deferredEdge = edgeIntent{until:time.Now().Add(edgeIntentLifetime),window:h,epoch:epoch,desktop:desktopGeneration.Load(),side:s,mode:mode.Load()}
	retryDeferredEdge()
}

func probeControllerEdge() {
	if role.Load()!=1 || !connected.Load() || active.Load() || time.Since(lastEdgeProbe)<time.Second {return}
	lastEdgeProbe=time.Now()
	moves:=uint64(diagHook.Load())
	if moves==lastEdgeProbeMoves && cursorFailureWindow==0 {return}
	lastEdgeProbeMoves=moves
	p,ok:=readCursorPosition()
	r:=screen()
	var clip rect
	clipped,_,_:=clipRect.Call(ptr(&clip))
	h,_,_:=foreground.Call()
	name,_:=activeApp()
	diagnostic(fmt.Sprintf("edge probe app=%q hwnd=%x cursor=%v cursor_ok=%t hook=%v screen=%v clip=%v clip_ok=%t side=%d mode=%d dpi=%d edge=%t held=%t pending=%t gate=%q",name,h,p,ok,lastMouse,r,clip,clipped!=0,side.Load(),mode.Load(),scale,edgePoint(side.Load(),p.X,p.Y,r.L,r.T,r.R,r.B),localHeld(),!deferredEdge.until.IsZero(),controllerEdgeBlockReason()))
}

func uiTick() {
	defer func(){diagLastUI.Store(time.Now().UnixNano());diagUI.Store(0);signalUpdateHealth()}()
	diagUI.Store(time.Now().UnixNano())
	tickCount++
	syncDesktopUI()
	processCursorReturn()
	updateButtonState()
	if tickCount%3 == 0 || !deferredEdge.until.IsZero() {
		side.Store(cbGet(sideBox))
		newMode := cbGet(modeBox)
		if newMode == 2 && active.Load() {
			localReturn("local_only_mode", true)
		}
		mode.Store(newMode)
		v, _, _ := send.Call(clipBox, 0xf0, 0, 0)
		enabledClip.Store(v == 1)
		refreshSmartProtection(tickCount%15 == 0)
		retryDeferredEdge()
		if tickCount%15 == 0 {
			rememberUI()
		}
	}
	checkControllerSafety()
	pollControllerEdge()
	probeControllerEdge()
	clipboardPoll()

	fs := getFileStatus()
	if fs != lastFileUI {
		txt(fileBox, fs)
		lastFileUI = fs
	}
	s, d, c := getStatus()
	if connected.Load() {
		if role.Load() == 1 {
			if active.Load() {
				s = "연결됨 · 노트북 제어 중"
			} else if mode.Load() == 2 {
				s = "연결됨 · 현재 PC 고정"
			} else if mode.Load() == 0 && blocked.Load() {
				s = "연결됨 · 지정 게임/앱 보호"
			} else {
				s = "연결됨 · 데스크톱 제어 중"
			}
		} else {
			s = "연결됨 · 노트북 수신 대기"
			if remoteOn.Load() {
				s = "연결됨 · 원격 입력 수신 중"
			}
		}
		if rtt.Load() > 0 {
			d = fmt.Sprintf("왕복 %.1f ms | TLS 1.3", float64(rtt.Load())/1e6)
			if v,_:=peerVersion.Load().(string);v!="" {d+=" | 상대 v"+v;if v!=appVersion{d+=" (버전 불일치)"}}
			if role.Load() == 2 && remoteInjectionWarning.Load() {
				d += "\r\n입력 보류 · 진단 로그 확인 (연결 유지)"
			}
			if role.Load() == 1 || role.Load() == 2 {
				name:=appName
				if name=="" {name="앱 이름 확인 불가"}
				switch switchPolicyReason(mode.Load(),name,currentSwitchRules()) {
				case "fixed": d+="\r\n고정 · "+name
				case "game": d+="\r\n차단(기본 게임) · "+name
				case "custom": d+="\r\n차단(사용자 지정) · "+name
				case "allow_override":d+="\r\n허용(사용자 지정) · "+name
				case "free":d+="\r\n허용(자유 전환) · "+name
				default: d+="\r\n허용 · "+name
				}
				if role.Load()==2 {
					if remoteOn.Load(){d+="\r\n원격 입력 수신 중"}else{d+="\r\n원격 입력 대기"}
				} else if active.Load() && peerControlLease.Load().matches(linkEpoch.Load(),activeToken,time.Now(),controlLeaseTimeout) {
					d+="\r\n원격 입력 확인됨"
				} else if edgeNote!="" {
					d+="\r\n"+edgeNote
				} else {d+="\r\n경계 전환 대기"}
			}
		}
	}
	if connected.Load() && (!localInputAvailable() || peerDesktopPaused.Load()) {
		s="연결 유지 · 보안 화면 대기"
		d="보안 화면 제어가 허용되지 않아 입력을 일시 정지했습니다."
	} else if connected.Load()&&privilegedDesktopReady.Load() {
		s="연결됨 · 승인된 보안 화면 제어 중"
		d="고급 입력 제어가 활성화되어 있습니다."
	}
	if s != lastUI {
		txt(statusBox, s)
		lastUI = s
	}
	if d != lastDetail {
		txt(detailBox, d)
		lastDetail = d
	}
	if role.Load() == 2 && tickCount%30 == 0 {
		if p, e := parsePair(c); e == nil {
			if ip := localAddress(); ip != "" && p.Addr != net.JoinHostPort(ip, port) {
				p.Addr = net.JoinHostPort(ip, port)
				setCode(p.String())
				txt(addrBox, ip)
			}
		}
	}
	if c != lastCode {
		lastCode = c
		if c != "" && role.Load() == 2 {
			txt(codeBox, c)
		}
	}
}

type wndClass struct {
	Size, Style                                                    uint32
	WndProc                                                        uintptr
	ClsExtra, WndExtra                                             int32
	Instance, Icon, Cursor, Background, Menu, ClassName, SmallIcon uintptr
}
type msg struct {
	Hwnd           uintptr
	Message        uint32
	Pad            uint32
	WParam, LParam uintptr
	Time           uint32
	Pt             point
	Private        uint32
}

func wnd(h uintptr, m uint32, wp, lp uintptr) uintptr {
	if taskbarCreated != 0 && uintptr(m) == taskbarCreated {
		trayAdded = false
		tray(true)
		return 0
	}
	switch m {
	case 0x14:
		if bgBrush != 0 {
			eraseBackground(wp, h)
			return 1
		}
	case 0x138, 0x135:
		if bgBrush != 0 {
			return controlColor(wp, lp)
		}
	case 0x2b:
		return drawButton(lp)
	case 0x112:
		if wp&0xfff0 == 0xf020 {
			post.Call(hwnd, wmApp+5, 0, 0)
			return 0
		}
	case trayMessage:
		if lp == 0x202 || lp == 0x203 {
			showMain()
		} else if lp == 0x205 {
			trayMenu()
		}
		return 0
	case wmCommand:
		switch int(wp & 0xffff) {
		case idReceive:
			receiver(strings.TrimSpace(readText(addrBox)))
		case idConnect:
			controller(readText(codeBox))
		case idStop:
			stopSession()
			cfg.Role = 0
			saveConfig()
		case idCopy:
			_, _, c := getStatus()
			if c != "" {
				if writeClipboard(c) {
					lastClipSeq, _, _ = clipSeq.Call()
					describe("연결 코드 복사됨. 다른 PC에 안전하게 전달하세요.")
				}
			} else {
				describe("받기 시작을 먼저 눌러주세요.")
			}
		case idFreeze:
			markFreeze()
		case idAppPolicy:
			showAppPolicy()
		case idUpdate:
			startUpdateCheck()
		case idRecover:
			recoverInput()
		case idReset:
			if v, _, _ := proc(u, "MessageBoxW").Call(hwnd, w("저장된 인증 정보를 삭제하면 다른 PC에서 새 연결 코드를 입력해야 합니다. 계속할까요?"), w("FlowLink · 기기 연결 초기화"), 0x24); v == 6 {
				stopSession()
				cfg.Role = 0
				cfg.Code = ""
				cfg.Cert = nil
				cfg.Key = nil
				cfg.Secret = ""
				txt(codeBox, "")
				saveConfig()
				describe("연결 정보 초기화 완료")
			}

		case idMin:
			post.Call(hwnd, wmApp+5, 0, 0)
		case idExit:
			rememberUI()
			proc(u, "DestroyWindow").Call(h)
		case idStart:
			v, _, _ := send.Call(startBox, 0xf0, 0, 0)
			cfg.Startup = v == 1
			if !setStartup(cfg.Startup) {
				describe("자동 실행 변경 실패")
			}
			saveConfig()
		}
		return 0
	case 0x031d: // WM_CLIPBOARDUPDATE
		clipboardPoll()
		return 0
	case wmTimer:
		uiTick()
		return 0
	case wmApp + 1:
		if !connected.Load() {
			clipboardReset()
			localReturn("disconnected", false)
			inputInboxRemote.signal()
			remoteMu.Lock()
			remoteQueue = nil
			remotePosted = false
			remoteMu.Unlock()
		}
		return 0
	case wmApp + 2:
		returnAt(int32(wp), int64(lp))
		return 0
	case wmApp + 3:
		drainRemote()
		return 0
	case wmApp + 4:
		requestRemotePasteUI(wp, uint64(lp))
		return 0
	case updateReadyMessage:
		offerPreparedUpdate()
		return 0
	case wmApp + 5:
		diagnostic("window hide requested")
		hideMain()
		diagnostic("window hide completed")
		return 0
	case wmForegroundRefresh:
		foregroundRefreshPosted = false
		if role.Load() == 1 && desktopReady.Load() {
			refreshSmartProtection(false)
			retryDeferredEdge()
		}
		return 0
	case wmCursorReturn:
		processCursorReturn()
		return 0
	case wmClose:
		post.Call(hwnd, wmApp+5, 0, 0)
		return 0
	case wmDestroy:
		tray(false)
		rememberUI()
		proc(u, "RemoveClipboardFormatListener").Call(h)
		stopSession()
		if mh != 0 {
			unhook.Call(mh)
		}
		if kh != 0 {
			unhook.Call(kh)
		}
		close(inputWorkerStop)
		select {
		case <-inputWorkerDone:
		case <-time.After(500 * time.Millisecond):
		}
		proc(u, "PostQuitMessage").Call(0)
		return 0
	}
	v, _, _ := def.Call(h, uintptr(m), wp, lp)
	return v
}
// The service-mode app must use the interactive user's normal token. Forcing
// runas here creates a different logon identity on UAC split-token accounts,
// which the broker correctly rejects. Standalone installs retain the existing
// administrator launch for ordinary elevated-app input.
var serviceModeApp, startupElevated, startupElevationKnown bool

func inputElevation() (bool, bool) {
	var token uintptr
	adv := syscall.NewLazyDLL("advapi32.dll")
	process, _, _ := proc(k, "GetCurrentProcess").Call()
	ok, _, _ := proc(adv, "OpenProcessToken").Call(process, 8, ptr(&token))
	if ok == 0 { return false, false }
	defer closeHandle.Call(token)
	var elevated, size uint32
	ok, _, _ = proc(adv, "GetTokenInformation").Call(token, 20, ptr(&elevated), 4, ptr(&size))
	return elevated != 0, ok != 0
}

func ensureInputElevation() bool {
	exe, err := os.Executable()
	if err != nil { return false }
	serviceModeApp = secureinput.IsServiceModeApp(exe)
	startupElevated, startupElevationKnown = inputElevation()
	if serviceModeApp {
		// Even if SCM is temporarily stopped, do not break the login identity.
		// A manually elevated launch is reported in Advanced Input and logs.
		return true
	}
	if !startupElevationKnown { return false }
	if startupElevated { return true }
	args := make([]string, 0, len(os.Args)-1)
	for _, arg := range os.Args[1:] { args = append(args, syscall.EscapeArg(arg)) }
	result, _, _ := proc(syscall.NewLazyDLL("shell32.dll"), "ShellExecuteW").Call(0, w("runas"), w(exe), w(strings.Join(args, " ")), 0, 1)
	if result <= 32 {
		proc(u, "MessageBoxW").Call(0, w("관리자 권한 실행이 취소되었거나 실패했습니다."), w("FlowLink"), 0x30)
	}
	return false
}

func main() {
	runtime.LockOSThread()
	if !ensureInputElevation() { return }
	mutex, _, err := proc(k, "CreateMutexW").Call(0, 0, w("Local\\FlowLinkDesktop"))
	if err == syscall.Errno(183) {
		if old, _, _ := proc(u, "FindWindowW").Call(w("FlowLinkMainWindow"), 0); old != 0 {
			proc(u, "ShowWindow").Call(old, 9)
			proc(u, "SetForegroundWindow").Call(old)
		}
		if mutex != 0 {
			closeHandle.Call(mutex)
		}
		return
	}
	if mutex == 0 { return }
	defer closeHandle.Call(mutex)
	finishLifecycle := beginLifecycle()
	exitReason := "unexpected_return"
	defer func() {
		if p := recover(); p != nil { finishLifecycle("main_panic"); panic(p) }
		finishLifecycle(exitReason)
	}()
	loadConfig()
	if p := proc(u, "SetProcessDpiAwarenessContext"); p.Find() == nil {
		p.Call(^uintptr(3))
	} else {
		proc(u, "SetProcessDPIAware").Call()
	}
	if p := proc(u, "GetDpiForSystem"); p.Find() == nil {
		if v, _, _ := p.Call(); v >= 96 && v <= 192 {
			scale = int(v)
		}
	}
	// Fit fixed preview layout within the primary desktop work area.
	var work rect
	if v, _, _ := proc(u, "SystemParametersInfoW").Call(48, 0, ptr(&work), 0); v != 0 {
		if max := int(work.height()) * 96 / 815; max < scale && max >= 72 {
			scale = max
		}
	}
	hinst, _, _ := proc(k, "GetModuleHandleW").Call(0)
	cur, _, _ := proc(u, "LoadCursorW").Call(0, 32512)
	cls := w("FlowLinkMainWindow")
	appIcon=loadBrandIcon(hinst,false)
	appSmallIcon=loadBrandIcon(hinst,true)
	if appIcon==0 {appIcon,_,_=proc(u,"LoadIconW").Call(0,32512)}
	if appSmallIcon==0 {appSmallIcon=appIcon}
	taskbarCreated, _, _ = proc(u, "RegisterWindowMessageW").Call(w("TaskbarCreated"))
	wc := wndClass{Icon: appIcon, SmallIcon: appSmallIcon, WndProc: syscall.NewCallback(wnd), Instance: hinst, Cursor: cur, Background: 6, ClassName: cls}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if v, _, _ := proc(u, "RegisterClassExW").Call(ptr(&wc)); v == 0 {
		exitReason = "window_class_failed"
		return
	}
	hwnd, _, _ = create.Call(0, cls, w("FlowLink · "+appVersion), 0x00ca0000, 0x80000000, 0x80000000, uintptr(scaled(606)), uintptr(scaled(804)), 0, 0, hinst, 0)
	if hwnd == 0 {
		exitReason = "window_create_failed"
		return
	}
	applyWindowIcons()
	notifyUpdatedIcon()
	initUI()
	go diagnosticGuard("diagnosticWriter", diagnosticWriter)
	go diagnosticGuard("diagnosticWatchdog", diagnosticWatchdog)
	go diagnosticGuard("backgroundVersionCheck", backgroundVersionCheck)
	diagnostic("FlowLink "+appVersion+" startup")
	diagnostic(fmt.Sprintf("startup input mode service_install=%t elevated=%t elevation_known=%t", serviceModeApp, startupElevated, startupElevationKnown))
	go diagnosticGuard("inputWorker", inputWorker)
	restoreUI()
	mouseCallback = syscall.NewCallback(mouseProc)
	keyCallback = syscall.NewCallback(keyProc)
	if !installHooks() {
		exitReason = "initial_hooks_failed"
		proc(u, "MessageBoxW").Call(hwnd, w("입력 후크 초기화 실패. 프로그램을 종료합니다."), w("FlowLink"), 0x10)
		proc(u, "DestroyWindow").Call(hwnd)
		return
	}
	if foregroundHook := watchForegroundChanges(); foregroundHook != 0 {
		defer proc(u, "UnhookWinEvent").Call(foregroundHook)
	}
	lastMouse = cursor()
	lastClipSeq, _, _ = clipSeq.Call()
	proc(u, "AddClipboardFormatListener").Call(hwnd)
	proc(u, "SetTimer").Call(hwnd, 1, 60, 0)
	tray(true)
	if !backgroundStart() || !trayAdded {
		proc(u, "ShowWindow").Call(hwnd, 5)
	}
	restoreConnection()
	proc(u, "UpdateWindow").Call(hwnd)
	diagLastUI.Store(time.Now().UnixNano())
	var m msg
	for {
		r, _, _ := proc(u, "GetMessageW").Call(ptr(&m), 0, 0, 0)
		if int32(r) <= 0 {
			if int32(r) < 0 { exitReason = "message_loop_error" } else { exitReason = "message_loop_quit" }
			break
		}
		proc(u, "TranslateMessage").Call(ptr(&m))
		proc(u, "DispatchMessageW").Call(ptr(&m))
	}
}
