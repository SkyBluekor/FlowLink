//go:build windows && amd64

package main

import "unsafe"

// Windows can synthesize CF_DIB from CF_BITMAP or CF_DIBV5.
// Do not copy arbitrary registered image formats or compressed data.
func readClipboardImage() ([]byte,bool,bool) {
	if a,_,_:=clipAvailable.Call(8);a==0 {
		if b,_,_:=clipAvailable.Call(17);b==0 {return nil,false,true}
	}
	if v,_,_:=openClip.Call(hwnd);v==0{return nil,true,false}
	defer closeClip.Call()
	for _,format:=range []uintptr{8,17} {
		h,_,_:=getClip.Call(format)
		if h==0{continue}
		n,_,_:=globalSize.Call(h)
		if n<40||n>maxClipboardImage+128{continue}
		p,_,_:=globalLock.Call(h)
		if p==0{continue}
		b,e:=normalizeDIB(unsafe.Slice((*byte)(unsafe.Pointer(p)),int(n)))
		globalUnlock.Call(h)
		if e==nil{return b,true,true}
	}
	return nil,true,true
}

func writeClipboardImage(b []byte) bool {
	h:=clipboardMemory(b)
	if h==0{return false}
	if v,_,_:=openClip.Call(hwnd);v==0{globalFree.Call(h);return false}
	defer closeClip.Call()
	if v,_,_:=emptyClip.Call();v==0{globalFree.Call(h);return false}
	if v,_,_:=setClip.Call(8,h);v==0{globalFree.Call(h);return false}
	return true
}
