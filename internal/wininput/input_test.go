package wininput

import (
	"testing"
	"unsafe"
)

func TestKeyboardTranslation(t *testing.T) {
	for _,tc:=range []struct{vk,scan uint32; flags int32; force bool; wantVK,wantScan uint16; wantFlags uint32}{
		{0x41,30,0,false,0,30,8},
		{0xa3,29,1,false,0,29,9},
		{0x41,30,2,false,0,30,10},
		{0x41,30,0,true,0,30,10},
		{0x2c,55,0,false,0x2c,0,0},
		{0x11,0,0,true,0x11,0,2},
	}{
		got:=keyboard(tc.vk,tc.scan,tc.flags,tc.force)
		if got.VK!=tc.wantVK||got.Scan!=tc.wantScan||got.Flags!=tc.wantFlags {t.Fatalf("translation: %+v",got)}
	}
}
func TestNativeLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0))!=8 {t.Skip("x64 layout only")}
	if unsafe.Sizeof(nativeInput{})!=40||unsafe.Offsetof(nativeInput{}.Data)!=8||unsafe.Sizeof(mouseInput{})!=32||unsafe.Sizeof(keyInput{})!=24 {t.Fatal("invalid Win32 INPUT layout")}
}
