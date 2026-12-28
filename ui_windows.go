//go:build windows && amd64

package main

import (
	"syscall"
	"unsafe"
)

const trayMessage = wmApp + 10
const idExit = 115
const idStart = 116
const idReset = 117
const idFreeze = 119

var appIcon uintptr
var bgBrush, cardBrush, editBrush uintptr
var titleFont, smallFont uintptr
var labelColors = map[uintptr]uintptr{}
var darkButtons = map[int]bool{idConnect: true, idReceive: true}
var buttonNames = map[int]string{}
var trayAdded bool
var taskbarCreated uintptr
var shell = syscall.NewLazyDLL("shell32.dll")

func rgb(r, g, b uintptr) uintptr { return r | g<<8 | b<<16 }
func brush(c uintptr) uintptr     { h, _, _ := proc(g, "CreateSolidBrush").Call(c); return h }
func fontFor(n, weight int) uintptr {
	h, _, _ := proc(g, "CreateFontW").Call(uintptr(uint32(int32(-scaled(n)))), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0, w("Segoe UI"))
	return h
}
func label(s string, x, y, ww, hh int, c, f uintptr) uintptr {
	h := add("STATIC", s, 0, x, y, ww, hh, 0)
	labelColors[h] = c
	if f != 0 {
		send.Call(h, 0x30, f, 1)
	}
	return h
}
func btn(s string, x, y, ww, hh, id int) uintptr {
	buttonNames[id] = s
	return add("BUTTON", s, 0x0001000b, x, y, ww, hh, id)
}
func initModernUI() {
	bgBrush = brush(rgb(240, 244, 249))
	cardBrush = brush(rgb(255, 255, 255))
	editBrush = cardBrush
	font = fontFor(15, 400)
	titleFont = fontFor(32, 650)
	smallFont = fontFor(13, 400)
	label("FlowLink", 81, 17, 340, 42, rgb(15, 31, 49), titleFont)
	updateButton = btn("업데이트 확인", 420, 25, 140, 34, idUpdate)
	label("PC 간 연결  /  입력 · 클립보드 공유", 83, 61, 482, 22, rgb(83, 102, 123), smallFont)
	statusBox = label("연결되지 않음", 30, 103, 530, 25, rgb(15, 86, 101), fontFor(18, 650))
	detailBox = label("연결을 설정하세요", 30, 132, 530, 47, rgb(77, 95, 115), smallFont)
	label("01    기기 연결", 30, 194, 360, 25, rgb(26, 48, 70), fontFor(17, 650))
	btn("연결 초기화", 440, 190, 120, 29, idReset)
	label("노트북에서 수신 시작 후 연결 코드 복사", 30, 222, 530, 22, rgb(82, 99, 118), smallFont)
	addrBox = add("EDIT", localAddress(), 0x00800080, 30, 250, 190, 30, idAddr)
	btnReceive = btn("수신 시작", 230, 250, 145, 31, idReceive)
	btn("코드 복사", 385, 250, 175, 31, idCopy)
	codeBox = add("EDIT", "", 0x008100a0, 30, 291, 530, 31, idCode)
	btnConnect = btn("연결 / 재연결", 30, 332, 175, 35, idConnect)
	btnStop = btn("연결 종료", 215, 332, 165, 35, idStop)
	btn("트레이로 숨기기", 390, 332, 170, 35, idMin)
	label("02    화면 전환", 30, 390, 530, 25, rgb(26, 48, 70), fontFor(17, 650))
	label("노트북 위치", 30, 422, 150, 24, rgb(55, 72, 92), 0)
	sideBox = add("COMBOBOX", "", 0x00210003, 190, 418, 370, 150, idSide)
	cbAdd(sideBox, "데스크톱 오른쪽")
	cbAdd(sideBox, "데스크톱 왼쪽")
	cbSelect(sideBox, 0)
	label("전환 정책", 30, 462, 150, 24, rgb(55, 72, 92), 0)
	modeBox = add("COMBOBOX", "", 0x00210003, 190, 458, 370, 150, idMode)
	for _, s := range []string{"스마트 · 지정 게임/앱만 보호", "자유 전환", "현재 PC 고정"} {
		cbAdd(modeBox, s)
	}
	cbSelect(modeBox, 0)
	label("앱별 정책 (스마트 모드에 적용)",30,498,530,22,rgb(82,99,118),smallFont)
	policySummaryBox=label("기본 보호 및 사용자 지정",30,525,320,28,rgb(55,72,92),smallFont)
	btn("앱별 정책 관리",355,519,205,34,idAppPolicy)
	label("03    자동화 및 공유", 30, 574, 530, 25, rgb(26, 48, 70), fontFor(17, 650))
	clipBox = add("BUTTON", "클립보드 공유 · 텍스트 / 이미지 / 파일 / 폴더", 0x00010003, 30, 606, 530, 25, idClip)
	send.Call(clipBox, 0xf1, 1, 0)
	enabledClip.Store(true)
	startBox = add("BUTTON", "Windows 로그인 시 자동 실행 및 연결", 0x00010003, 30, 636, 530, 25, idStart)
	fileBox = label(getFileStatus(), 30, 669, 530, 38, rgb(36, 106, 119), smallFont)
	label("긴급 복귀  Ctrl + Alt + F12", 30, 725, 280, 27, rgb(83, 102, 123), smallFont)
	btn("입력 복구", 320, 716, 115, 34, idRecover)
	btn("완전 종료", 445, 716, 115, 34, idExit)
	policyRules.Store(switchRules{})
}
func paintBackground(h uintptr) {
	var r rect
	proc(u, "GetClientRect").Call(h, ptr(&r))
	dc, _, _ := proc(u, "GetDC").Call(h)
	if dc == 0 {
		return
	}
	defer proc(u, "ReleaseDC").Call(h, dc)
	proc(u, "FillRect").Call(dc, ptr(&r), bgBrush)
	if appIcon != 0 {
		proc(u, "DrawIconEx").Call(dc, uintptr(scaled(26)), uintptr(scaled(23)), appIcon, uintptr(scaled(43)), uintptr(scaled(43)), 0, 0, 3)
	}
	for _, v := range [][4]int{{17, 92, 573, 179}, {17, 184, 573, 378}, {17, 382, 573, 560}, {17, 564, 573, 708}} {
		q := rect{int32(scaled(v[0])), int32(scaled(v[1])), int32(scaled(v[2])), int32(scaled(v[3]))}
		proc(u, "FillRect").Call(dc, ptr(&q), cardBrush)
	}
}
func eraseBackground(dc uintptr, h uintptr) {
	var r rect
	proc(u, "GetClientRect").Call(h, ptr(&r))
	proc(u, "FillRect").Call(dc, ptr(&r), bgBrush)
	if appIcon != 0 {
		proc(u, "DrawIconEx").Call(dc, uintptr(scaled(26)), uintptr(scaled(23)), appIcon, uintptr(scaled(43)), uintptr(scaled(43)), 0, 0, 3)
	}
	for _, v := range [][4]int{{17, 92, 573, 179}, {17, 184, 573, 378}, {17, 382, 573, 560}, {17, 564, 573, 708}} {
		q := rect{int32(scaled(v[0])), int32(scaled(v[1])), int32(scaled(v[2])), int32(scaled(v[3]))}
		proc(u, "FillRect").Call(dc, ptr(&q), cardBrush)
	}
}

type drawItem struct {
	Type, ID, Item, Action, State uint32
	Hwnd, DC                      uintptr
	R                             rect
	Data                          uintptr
}

func drawButton(l uintptr) uintptr {
	d := (*drawItem)(unsafe.Pointer(l))
	if d.Type != 4 {
		return 0
	}
	c := rgb(227, 235, 244)
	fg := rgb(27, 53, 77)
	if darkButtons[int(d.ID)] {
		c = rgb(18, 105, 120)
		fg = rgb(255, 255, 255)
	}
	if d.State&1 != 0 {
		c = rgb(64, 118, 135)
		fg = rgb(255, 255, 255)
	}
	b := brush(c)
	old, _, _ := proc(g, "SelectObject").Call(d.DC, b)
	pen, _, _ := proc(g, "GetStockObject").Call(8)
	oldPen, _, _ := proc(g, "SelectObject").Call(d.DC, pen)
	r := d.R
	proc(u, "FillRect").Call(d.DC, ptr(&r), cardBrush)
	proc(g, "RoundRect").Call(d.DC, uintptr(r.L), uintptr(r.T), uintptr(r.R), uintptr(r.B), uintptr(scaled(9)), uintptr(scaled(9)))
	proc(g, "SelectObject").Call(d.DC, oldPen)
	proc(g, "SelectObject").Call(d.DC, old)
	proc(g, "DeleteObject").Call(b)
	proc(g, "SetBkMode").Call(d.DC, 1)
	proc(g, "SetTextColor").Call(d.DC, fg)
	of, _, _ := proc(g, "SelectObject").Call(d.DC, font)
	proc(u, "DrawTextW").Call(d.DC, w(buttonNames[int(d.ID)]), ^uintptr(0), ptr(&r), 0x25)
	proc(g, "SelectObject").Call(d.DC, of)
	if d.State&0x10 != 0 {
		r.L += 3
		r.R -= 3
		r.T += 3
		r.B -= 3
		proc(u, "DrawFocusRect").Call(d.DC, ptr(&r))
	}
	return 1
}
func controlColor(dc, h uintptr) uintptr {
	c := labelColors[h]
	if c == 0 {
		c = rgb(42, 59, 77)
	}
	proc(g, "SetTextColor").Call(dc, c)
	proc(g, "SetBkMode").Call(dc, 1)
	var r rect
	getRect.Call(h, ptr(&r))
	p := point{r.L, r.T}
	proc(u, "ScreenToClient").Call(hwnd, ptr(&p))
	y := int(p.Y) * 96 / scale
	if y < 92 || y >= 708 {
		return bgBrush
	}
	return cardBrush
}

type notifyIcon struct {
	Size                uint32
	Hwnd                uintptr
	ID, Flags, Callback uint32
	Icon                uintptr
	Tip                 [128]uint16
	State, StateMask    uint32
	Info                [256]uint16
	Version             uint32
	InfoTitle           [64]uint16
	InfoFlags           uint32
	GUID                [16]byte
	BalloonIcon         uintptr
}

func tray(add bool) {
	n := notifyIcon{Hwnd: hwnd, ID: 1, Flags: 7, Callback: trayMessage, Icon: appSmallIcon}
	n.Size = uint32(unsafe.Sizeof(n))
	copy(n.Tip[:], syscall.StringToUTF16("FlowLink · PC 공유"))
	if add {
		r, _, _ := proc(shell, "Shell_NotifyIconW").Call(0, ptr(&n))
		trayAdded = r != 0
	} else {
		proc(shell, "Shell_NotifyIconW").Call(2, ptr(&n))
		trayAdded = false
	}
}
func showMain() { proc(u, "ShowWindow").Call(hwnd, 9); proc(u, "SetForegroundWindow").Call(hwnd) }
func hideMain() {
	if !trayAdded {
		tray(true)
	}
	if trayAdded {
		proc(u, "ShowWindow").Call(hwnd, 0)
	} else {
		proc(u, "ShowWindow").Call(hwnd, 6)
	}
}
func trayMenu() {
	p := cursor()
	menu, _, _ := proc(u, "CreatePopupMenu").Call()
	if menu == 0 {
		return
	}
	defer proc(u, "DestroyMenu").Call(menu)
	proc(u, "AppendMenuW").Call(menu, 0, 1, w("FlowLink 열기"))
	proc(u, "AppendMenuW").Call(menu, 0, 7, w("앱별 전환 정책"))
	proc(u, "AppendMenuW").Call(menu, 0, 5, w("고급 입력 제어"))
	proc(u, "AppendMenuW").Call(menu, 0, 6, w("입력 복구"))
	proc(u, "AppendMenuW").Call(menu, 0, 3, w("멈춤 진단 기록"))
	proc(u, "AppendMenuW").Call(menu, 0, 4, w("진단 로그 폴더"))
	proc(u, "AppendMenuW").Call(menu, 0, 2, w("완전 종료"))
	proc(u, "SetForegroundWindow").Call(hwnd)
	cmd, _, _ := proc(u, "TrackPopupMenu").Call(menu, 0x102, uintptr(p.X), uintptr(p.Y), 0, hwnd, 0)
	if cmd == 1 {
		showMain()
	}
	if cmd == 5 { showAdvancedSettings() }
	if cmd == 7 { showAppPolicy() }
	if cmd == 6 { recoverInput() }
	if cmd == 3 { markFreeze() }
	if cmd == 4 { openDiagnosticFolder() }
	if cmd == 2 {
		proc(u, "DestroyWindow").Call(hwnd)
	}
	post.Call(hwnd, 0, 0, 0)
}
