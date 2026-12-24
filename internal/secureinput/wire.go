package secureinput

import (
	"encoding/binary"
	"errors"
)

const (
	Magic uint32 = 0x314c4646 // "FFL1"
	Version uint16 = 1
	HelloSize = 48
	RequestSize = 48
	ResponseSize = 32
	KindHello uint16 = 0
	KindMove uint16 = 1
	KindMouse uint16 = 2
	KindKey uint16 = 3
	KindProbe uint16 = 4
	KindHealth uint16 = 5 // broker-only read-only liveness; never an input grant
	KindMouseTarget uint16 = 6 // button event for the local hit-tested elevated window
	StatusDenied uint16 = 0
	StatusAccepted uint16 = 1
	StatusInactive uint16 = 2
	StatusUnavailable uint16 = 3
)

type Hello struct { Epoch uint64; Peer [32]byte }
type Request struct {
	Kind uint16
	Flags,Data uint32
	X,Y int32
	VK,Scan uint16
	WireFlags uint16
	ForceUp bool
	Sequence uint64
	AllowedScopes uint32
}
type Response struct {
	Status uint16
	X,Y int32
	Surface uint32
	Sequence uint64
}

func (h Hello) Encode() []byte {
	b:=make([]byte,HelloSize)
	binary.LittleEndian.PutUint32(b[0:4],Magic)
	binary.LittleEndian.PutUint16(b[4:6],Version)
	binary.LittleEndian.PutUint16(b[6:8],KindHello)
	binary.LittleEndian.PutUint64(b[8:16],h.Epoch)
	copy(b[16:48],h.Peer[:])
	return b
}
func DecodeHello(b []byte)(Hello,error){
	var h Hello
	if len(b)!=HelloSize||binary.LittleEndian.Uint32(b[:4])!=Magic||binary.LittleEndian.Uint16(b[4:6])!=Version||binary.LittleEndian.Uint16(b[6:8])!=KindHello{return h,errors.New("invalid secure input hello")}
	h.Epoch=binary.LittleEndian.Uint64(b[8:16]);copy(h.Peer[:],b[16:48])
	if h.Epoch==0||h.Peer==[32]byte{}{return Hello{},errors.New("empty secure input identity")}
	return h,nil
}
func (r Request) Encode()([]byte,error){
	if r.Kind<KindMove||r.Kind>KindMouseTarget{return nil,errors.New("invalid secure input request")}
	b:=make([]byte,RequestSize)
	binary.LittleEndian.PutUint32(b[0:4],Magic)
	binary.LittleEndian.PutUint16(b[4:6],Version)
	binary.LittleEndian.PutUint16(b[6:8],r.Kind)
	binary.LittleEndian.PutUint32(b[8:12],r.Flags)
	binary.LittleEndian.PutUint32(b[12:16],r.Data)
	binary.LittleEndian.PutUint32(b[16:20],uint32(r.X))
	binary.LittleEndian.PutUint32(b[20:24],uint32(r.Y))
	binary.LittleEndian.PutUint16(b[24:26],r.VK)
	binary.LittleEndian.PutUint16(b[26:28],r.Scan)
	binary.LittleEndian.PutUint16(b[28:30],r.WireFlags)
	if r.ForceUp {b[30]=1}
	binary.LittleEndian.PutUint64(b[32:40],r.Sequence)
	binary.LittleEndian.PutUint32(b[40:44],r.AllowedScopes)
	return b,nil
}
func DecodeRequest(b []byte)(Request,error){
	var r Request
	if len(b)!=RequestSize||binary.LittleEndian.Uint32(b[:4])!=Magic||binary.LittleEndian.Uint16(b[4:6])!=Version{return r,errors.New("invalid secure input request")}
	r.Kind=binary.LittleEndian.Uint16(b[6:8])
	if r.Kind<KindMove||r.Kind>KindMouseTarget||b[30]>1||b[31]!=0{return Request{},errors.New("invalid secure input fields")}
	r.Flags=binary.LittleEndian.Uint32(b[8:12]);r.Data=binary.LittleEndian.Uint32(b[12:16])
	r.X=int32(binary.LittleEndian.Uint32(b[16:20]));r.Y=int32(binary.LittleEndian.Uint32(b[20:24]))
	r.VK=binary.LittleEndian.Uint16(b[24:26]);r.Scan=binary.LittleEndian.Uint16(b[26:28]);r.WireFlags=binary.LittleEndian.Uint16(b[28:30]);r.ForceUp=b[30]==1;r.Sequence=binary.LittleEndian.Uint64(b[32:40]);r.AllowedScopes=binary.LittleEndian.Uint32(b[40:44])
	if r.Sequence==0||r.AllowedScopes&^uint32(7)!=0||b[44]!=0||b[45]!=0||b[46]!=0||b[47]!=0{return Request{},errors.New("invalid secure input metadata")}
	switch r.Kind {
	case KindMove:
		if r.X<0||r.X>65535||r.Y<0||r.Y>65535{return Request{},errors.New("invalid absolute cursor coordinates")}
	case KindMouse:
		const verticalWheel = 0x0800
		const horizontalWheel = 0x1000
		const allowedMouseFlags = 0xC7FF | verticalWheel | horizontalWheel
		if r.Flags == 0 || r.Flags & ^uint32(allowedMouseFlags) != 0 {
			return Request{}, errors.New("invalid mouse flags")
		}
	case KindKey:
		if r.VK>255||r.Scan>255||r.WireFlags>3{return Request{},errors.New("invalid key data")}
	case KindHealth:
		if r.Flags!=0||r.Data!=0||r.X!=0||r.Y!=0||r.VK!=0||r.Scan!=0||r.WireFlags!=0||r.ForceUp||r.AllowedScopes!=0{return Request{},errors.New("invalid health request")}
	case KindMouseTarget:
		if !MouseTargetButton(r.Flags, r.Data) || r.X != 0 || r.Y != 0 ||
			r.VK != 0 || r.Scan != 0 || r.WireFlags != 0 || r.ForceUp {
			return Request{}, errors.New("invalid targeted mouse request")
		}
	}
	return r,nil
}

// MouseTargetButton accepts one button transition with its Win32 mouseData.
func MouseTargetButton(flags, data uint32) bool {
	switch flags {
	case 0x0002, 0x0004, 0x0008, 0x0010, 0x0020, 0x0040:
		return data == 0
	case 0x0080, 0x0100:
		return data == 1 || data == 2
	default:
		return false
	}
}
func (r Response) Encode()[]byte{
	b:=make([]byte,ResponseSize)
	binary.LittleEndian.PutUint32(b[0:4],Magic)
	binary.LittleEndian.PutUint16(b[4:6],Version)
	binary.LittleEndian.PutUint16(b[6:8],r.Status)
	binary.LittleEndian.PutUint32(b[8:12],uint32(r.X));binary.LittleEndian.PutUint32(b[12:16],uint32(r.Y))
	binary.LittleEndian.PutUint32(b[16:20],r.Surface);binary.LittleEndian.PutUint64(b[24:32],r.Sequence)
	return b
}
func DecodeResponse(b []byte)(Response,error){
	var r Response
	if len(b)!=ResponseSize||binary.LittleEndian.Uint32(b[:4])!=Magic||binary.LittleEndian.Uint16(b[4:6])!=Version{return r,errors.New("invalid secure input response")}
	r.Status=binary.LittleEndian.Uint16(b[6:8]);r.X=int32(binary.LittleEndian.Uint32(b[8:12]));r.Y=int32(binary.LittleEndian.Uint32(b[12:16]));r.Surface=binary.LittleEndian.Uint32(b[16:20]);r.Sequence=binary.LittleEndian.Uint64(b[24:32])
	if r.Status>StatusUnavailable||r.Sequence==0{return Response{},errors.New("invalid secure input response fields")}
	return r,nil
}
