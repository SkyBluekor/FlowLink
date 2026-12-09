//go:build windows && amd64

package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var fileJobs = make(chan copyJob, 1)
var fileResults = make(chan copyResult, 2)
var expectedImage bool
var fileLinkDone <-chan struct{}
var copyCancel chan struct{}
var expectedCopy string
var expectedTicket, readyTicket uint64
var expectedSince time.Time
var readyCopies = map[string]copyResult{}
var pendingText *string
var pendingClear bool
var pasteWindow uintptr
var pasteReady bool
var suppressLocalV, suppressRemoteV bool
var dropQuery = proc(syscall.NewLazyDLL("shell32.dll"), "DragQueryFileW")
var clipAvailable = proc(u, "IsClipboardFormatAvailable")

func cacheBase() string {
	p, e := os.UserCacheDir()
	if e != nil {
		return filepath.Join(os.TempDir(), "FlowLink-clipboard")
	}
	return filepath.Join(p, "FlowLink", "Clipboard")
}
func fileChannelLoop(p pairing, kind uint32, done <-chan struct{}, gen uint64) {
	for !canceledRO(done) {
		c, r, e := dialKind(p, kind)
		if e == nil {
			if kind == 2 {
				batchSender(c, r, done, gen, fileJobs, fileSay)
			} else {
				batchReceiver(c, r, done, gen, cacheBase(), fileResults, fileSay)
			}
		}
		select {
		case <-done:
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}
func cancelLocalCopy() {
	if copyCancel != nil {
		close(copyCancel)
		copyCancel = nil
	}
	select {
	case <-fileJobs:
	default:
	}
}
func clipboardReset() {
	resolveRemotePaste(expectedTicket)
	expectedTicket, readyTicket = 0, 0
	if !connected.Load() || !enabledClip.Load() {
		remotePastePending.Store(0)
	}
	cancelLocalCopy()
	expectedCopy = ""
	expectedImage = false
	pendingText = nil
	pendingClear = false
	pasteWindow = 0
	pasteReady = false
	clear(readyCopies)
	lastClipSeq, _, _ = clipSeq.Call()
}
func readDrop() ([]string, bool, bool) {
	// (paths, is file clipboard, clipboard open succeeded)
	if v, _, _ := openClip.Call(hwnd); v == 0 {
		return nil, false, false
	}
	defer closeClip.Call()
	if v, _, _ := clipAvailable.Call(15); v == 0 {
		return nil, false, true
	}
	h, _, _ := getClip.Call(15)
	if h == 0 {
		return nil, true, false
	}
	n, _, _ := dropQuery.Call(h, 0xffffffff, 0, 0)
	if n == 0 || n > maxBatchEntries {
		return nil, true, true
	}
	paths := make([]string, 0, n)
	for i := uintptr(0); i < n; i++ {
		l, _, _ := dropQuery.Call(h, i, 0, 0)
		if l == 0 || l > 32767 {
			return nil, true, true
		}
		b := make([]uint16, l+1)
		v, _, _ := dropQuery.Call(h, i, ptr(&b[0]), l+1)
		if v != l {
			return nil, true, false
		}
		paths = append(paths, syscall.UTF16ToString(b))
	}
	return paths, true, true
}
func makeDrop(paths []string) []byte {
	b := make([]byte, 20)
	binary.LittleEndian.PutUint32(b, 20)
	binary.LittleEndian.PutUint32(b[16:], 1)
	for _, p := range paths {
		w, e := syscall.UTF16FromString(p)
		if e != nil {
			return nil
		}
		for _, v := range w {
			b = binary.LittleEndian.AppendUint16(b, v)
		}
	}
	return append(b, 0, 0)
}
func clipboardMemory(b []byte) uintptr {
	if len(b) == 0 {
		return 0
	}
	h, _, _ := globalAlloc.Call(0x42, uintptr(len(b)))
	if h == 0 {
		return 0
	}
	p, _, _ := globalLock.Call(h)
	if p == 0 {
		globalFree.Call(h)
		return 0
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(p)), len(b)), b)
	globalUnlock.Call(h)
	return h
}
func writeDrop(paths []string) bool {
	h := clipboardMemory(makeDrop(paths))
	if h == 0 {
		return false
	}
	effect := clipboardMemory([]byte{1, 0, 0, 0})
	if effect == 0 {
		globalFree.Call(h)
		return false
	}
	if v, _, _ := openClip.Call(hwnd); v == 0 {
		globalFree.Call(h)
		globalFree.Call(effect)
		return false
	}
	defer closeClip.Call()
	if v, _, _ := emptyClip.Call(); v == 0 {
		globalFree.Call(h)
		globalFree.Call(effect)
		return false
	}
	if v, _, _ := setClip.Call(15, h); v == 0 {
		globalFree.Call(h)
		globalFree.Call(effect)
		return false
	}
	// Force copy, never cut/move the cached file.
	fmtid, _, _ := proc(u, "RegisterClipboardFormatW").Call(w("Preferred DropEffect"))
	if fmtid == 0 {
		globalFree.Call(effect)
	} else if v, _, _ := setClip.Call(fmtid, effect); v == 0 {
		globalFree.Call(effect)
	}
	return true
}
func clearClipboard() bool {
	if v, _, _ := openClip.Call(hwnd); v == 0 {
		return false
	}
	defer closeClip.Call()
	v, _, _ := emptyClip.Call()
	return v != 0
}
func acceptClipboard(p packet) {
	resolveRemotePaste(expectedTicket)
	expectedTicket, readyTicket = 0, 0
	cancelLocalCopy()
	pasteWindow = 0
	pasteReady = false
	expectedCopy = ""
	expectedImage = false
	pendingText = nil
	pendingClear = false
	if p.T == "clip" {
		s := p.S
		pendingText = &s
	} else {
		expectedCopy = p.S
		expectedImage = p.T=="clipimage"
		expectedTicket = p.ticket
		expectedSince = time.Now()
		pendingClear = true
		if expectedImage {fileSay("다른 PC 이미지 수신 중")} else {fileSay("다른 PC 파일 준비 중 · Ctrl+V는 준비 후 자동 실행")}
	}
	clipboardPoll()
}
func clipboardPoll() {
	if !desktopReady.Load() {pasteWindow=0;pasteReady=false;return}
	defer diagMark(&diagClipboard)()
	if !connected.Load() || !enabledClip.Load() {
		clipboardReset()
		return
	}
	seq, _, _ := clipSeq.Call()
	if seq != lastClipSeq {
		paths, isFile, ok := readDrop()
		if !ok {
			return
		}
		var text string
		var textOK bool
		var image []byte
		var isImage bool
		if !isFile {
			text, textOK = readClipboard()
			if !textOK {
				if v, _, _ := clipAvailable.Call(13); v != 0 {
					return
				}
			}
			if !textOK {
				var imageOK bool
				image,isImage,imageOK=readClipboardImage()
				if !imageOK{return}
			}
		}
		lastClipSeq = seq
		resolveRemotePaste(expectedTicket)
		expectedTicket, readyTicket = 0, 0
		expectedCopy = ""
		expectedImage = false
		pendingText = nil
		pendingClear = false
		pasteWindow = 0
		pasteReady = false
		cancelLocalCopy()
		if isFile {
			if len(paths) == 0 {
				fileSay("지원하지 않는 파일 클립보드")
				return
			}
			id := newCopyID()
			if id == "" {
				return
			}
			copyCancel = make(chan struct{})
			if queue(packet{T: "clipfiles", S: id}) {
				select {
				case fileJobs <- copyJob{id: id, paths: paths, gen: generation.Load(), cancel: copyCancel}:
					fileSay("파일 복사 준비 중 · 자동 전송")
				default:
					cancelLocalCopy()
					fileSay("파일 전송 대기열 사용 중 · 다시 복사하세요")
				}
			}
		}
		if isImage {
			if len(image)==0 {fileSay("지원하지 않는 이미지 형식 또는 크기");return}
			if peerClipboardFeatures.Load()&featureImageClipboard==0 {fileSay("양쪽 PC를 0.2.4 이상으로 업데이트하세요");return}
			id:=newCopyID()
			if id==""{return}
			copyCancel=make(chan struct{})
			if queue(packet{T:"clipimage",S:id}) {
				select {
				case fileJobs<-copyJob{id:id,image:image,gen:generation.Load(),cancel:copyCancel}:
					fileSay("이미지 자동 전송 중")
				default:
					cancelLocalCopy()
					fileSay("이미지 전송 대기열 사용 중 · 다시 복사하세요")
				}
			}
		}
		if textOK && !strings.HasPrefix(text, "FL1|") {
			queue(packet{T: "clip", S: text})
		}
	}
	if pendingText != nil {
		if writeClipboard(*pendingText) {
			pendingText = nil
			lastClipSeq, _, _ = clipSeq.Call()
		}
	}
	if pendingClear {
		if clearClipboard() {
			pendingClear = false
			lastClipSeq, _, _ = clipSeq.Call()
		}
	}
	for {
		select {
		case res := <-fileResults:
			if res.gen == generation.Load() {
				if len(readyCopies) >= 16 {
					clear(readyCopies)
				}
				if len(res.image)>0 {
					for id,old:=range readyCopies {if len(old.image)>0 {delete(readyCopies,id)}}
				}
				readyCopies[res.id] = res
			}
		default:
			goto drained
		}
	}
drained:
	if expectedCopy != "" && !pendingClear {
		if res, ok := readyCopies[expectedCopy]; ok {
			if res.err!="" || (expectedImage!=(len(res.image)>0)) {
				fileSay("클립보드 수신 실패 또는 형식 불일치")
				resolveRemotePaste(expectedTicket)
				expectedTicket, readyTicket = 0, 0
				pasteWindow = 0
				delete(readyCopies, expectedCopy)
				expectedCopy = ""
		expectedImage = false
			} else if (expectedImage&&writeClipboardImage(res.image)) || (!expectedImage&&writeDrop(res.paths)) {
				if expectedImage {fileSay("이미지 복사 완료 · Ctrl+V")} else {fileSay("파일 복사 준비 완료 · 탐색기에서 Ctrl+V")}
				readyTicket = expectedTicket
				resolveRemotePaste(expectedTicket)
				expectedTicket = 0
				lastClipSeq, _, _ = clipSeq.Call()
				delete(readyCopies, expectedCopy)
				expectedCopy = ""
		expectedImage = false
				pasteReady = pasteWindow != 0
			}
		}
		if expectedCopy != "" && (time.Since(expectedSince) > 3*time.Hour || (expectedImage&&time.Since(expectedSince)>45*time.Second)) {
			fileSay("파일 준비 시간 초과 · 다시 복사하세요")
			resolveRemotePaste(expectedTicket)
			expectedTicket, readyTicket = 0, 0
			expectedCopy = ""
		expectedImage = false
			pasteWindow = 0
		}
	}
	if pasteWindow != 0 {
		h, _, _ := foreground.Call()
		if h != pasteWindow {
			pasteWindow = 0
			pasteReady = false
		}
		if pasteReady && pasteWindow != 0 && !physicallyDown(0x11) && !physicallyDown(0x12) && !physicallyDown(0x10) && !physicallyDown(0x56) {
			pasteReady = false
			pasteWindow = 0
			injectKey(packet{A: 0x11}, false)
			injectKey(packet{A: 0x56}, false)
			injectKey(packet{A: 0x56}, true)
			injectKey(packet{A: 0x11}, true)
		}
	}
}
func requestDeferredPaste() {
	h, _, _ := foreground.Call()
	pasteWindow = h
	pasteReady = false
	fileSay("붙여넣기 대기 중 · 파일 준비 후 자동 붙여넣기")
}
func localPasteKey(vk uint32, up bool) bool {
	if vk != 0x56 {
		return false
	}
	if suppressLocalV {
		if up {
			suppressLocalV = false
		}
		return true
	}
	if !up && expectedCopy != "" && physicallyDown(0x11) && !physicallyDown(0x12) && !physicallyDown(0x10) {
		suppressLocalV = true
		requestDeferredPaste()
		return true
	}
	return false
}
func remotePasteKey(p packet) bool {
	if p.A != 0x56 {
		return false
	}
	up := p.X&2 != 0
	if suppressRemoteV {
		if up {
			suppressRemoteV = false
		}
		return true
	}
	_, left := remoteHeldKeys[0xa2]
	_, right := remoteHeldKeys[0xa3]
	_, generic := remoteHeldKeys[0x11]
	if ticket := remotePastePending.Load(); !up && ticket != 0 && (left || right || generic) && !physicallyDown(0x12) && !physicallyDown(0x10) {
		suppressRemoteV = true
		requestRemotePaste(ticket)
		return true
	}
	return false
}

// Runs only on the GUI thread. A delayed paste is tied to its original
// file offer and foreground window, never to a subsequently copied file.
func requestRemotePasteUI(h uintptr, ticket uint64) {
	if !desktopReady.Load() || uiDesktopGeneration!=desktopGeneration.Load() || !connected.Load() || !enabledClip.Load() || role.Load() != 2 || ticket == 0 {
		return
	}
	current, _, _ := foreground.Call()
	if current != h {
		return
	}
	if expectedTicket == ticket && expectedCopy != "" {
		pasteWindow = h
		pasteReady = false
		fileSay("붙여넣기 대기 중 · 파일 준비 후 자동 붙여넣기")
	} else if readyTicket == ticket {
		pasteWindow = h
		pasteReady = true
	}
}
