//go:build windows && amd64

package main

import "os"

var appSmallIcon uintptr

func loadBrandIcon(instance uintptr, small bool) uintptr {
	x,y:=uintptr(11),uintptr(12) // SM_CXICON / SM_CYICON
	if small {x,y=49,50} // SM_CXSMICON / SM_CYSMICON
	width,_,_:=metrics.Call(x)
	height,_,_:=metrics.Call(y)
	if width==0||height==0 {width,height=32,32;if small {width,height=16,16}}
	if p:=proc(u,"GetSystemMetricsForDpi");p.Find()==nil {
		dpi:=uintptr(scale)
		if getDpi:=proc(u,"GetDpiForSystem");getDpi.Find()==nil {
			if d,_,_:=getDpi.Call();d>0 {dpi=d}
		}
		if a,_,_:=p.Call(x,dpi);a>0 {width=a}
		if b,_,_:=p.Call(y,dpi);b>0 {height=b}
	}
	// Group icon resource ID 1 includes seven sizes, including 16/24/32.
	h,_,_:=proc(u,"LoadImageW").Call(instance,1,1,width,height,0x8000)
	if h==0 {
		h,_,_=proc(u,"LoadIconW").Call(instance,1)
	}
	return h
}
func applyWindowIcons() {
	if appIcon!=0 {send.Call(hwnd,0x80,1,appIcon)} // WM_SETICON / ICON_BIG
	if appSmallIcon!=0 {send.Call(hwnd,0x80,0,appSmallIcon)} // ICON_SMALL
}
func notifyUpdatedIcon() {
	if len(os.Args)!=3||os.Args[1]!="--update-health" {return}
	if exe,e:=os.Executable();e==nil {
		// Notify Explorer about this item only; do not clear the system cache.
		proc(shell,"SHChangeNotify").Call(0x2000,5,w(exe),0)
	}
}
