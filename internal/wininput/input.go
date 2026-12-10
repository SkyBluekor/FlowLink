package wininput

// Native INPUT layout on Windows x64. The ordinary application continues to
// own authorization, handoff state and desktop availability; this package
// only translates its accepted events to the existing Win32 input format.
type nativeInput struct {
	Kind uint32
	Pad uint32
	Data [32]byte
}
type mouseInput struct {
	X,Y int32
	Data,Flags,Time uint32
	Pad uint32
	Extra uintptr
}
type keyInput struct {
	VK,Scan uint16
	Flags,Time uint32
	Pad uint32
	Extra uintptr
}
func keyboard(vk,scan uint32,wireFlags int32,forceUp bool) keyInput {
	flags:=uint32(0)
	if wireFlags&1!=0 {flags|=1}
	if wireFlags&2!=0||forceUp {flags|=2}
	ki:=keyInput{VK:uint16(vk),Flags:flags}
	if scan!=0 && vk!=0x13 && vk!=0x2c && vk!=0x15 && vk!=0x19 {
		ki.VK=0
		ki.Scan=uint16(scan)
		ki.Flags|=8
	}
	return ki
}
