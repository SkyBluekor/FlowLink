//go:build windows && amd64

package main

import "testing"

func TestEmbeddedBrandIcons(t *testing.T) {
	h,_,_:=proc(k,"GetModuleHandleW").Call(0)
	for _,size:=range []uintptr{16,24,32,48,64,128,256} {
		icon,_,e:=proc(u,"LoadImageW").Call(h,1,1,size,size,0)
		if icon==0 {t.Fatalf("missing brand icon %d: %v",size,e)}
		proc(u,"DestroyIcon").Call(icon)
	}
}
