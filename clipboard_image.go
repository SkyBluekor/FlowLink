package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"time"
)

const maxClipboardImage = 32 << 20
const featureImageClipboard uint32 = 1

// Accept only bounded uncompressed true-color DIBs. Normalize to a standard
// 40-byte BI_RGB header before transfer; never expose arbitrary image headers
// or compressed data supplied by a peer to the Windows clipboard.
func normalizeDIB(b []byte) ([]byte,error) {
	bad:=errors.New("unsupported or malformed clipboard bitmap")
	if len(b)<40 || len(b)>maxClipboardImage+128 {return nil,bad}
	h:=int(binary.LittleEndian.Uint32(b))
	if h!=40&&h!=108&&h!=124 || h>len(b){return nil,bad}
	w:=int64(int32(binary.LittleEndian.Uint32(b[4:])))
	height:=int64(int32(binary.LittleEndian.Uint32(b[8:])))
	bpp:=binary.LittleEndian.Uint16(b[14:])
	comp:=binary.LittleEndian.Uint32(b[16:])
	if w<=0||w>16384||height==0||height>16384||height< -16384||binary.LittleEndian.Uint16(b[12:])!=1||(bpp!=24&&bpp!=32)||binary.LittleEndian.Uint32(b[32:])!=0{return nil,bad}
	off:=h
	if comp==3&&bpp==32 {
		if len(b)<52||binary.LittleEndian.Uint32(b[40:])!=0x00ff0000||binary.LittleEndian.Uint32(b[44:])!=0x0000ff00||binary.LittleEndian.Uint32(b[48:])!=0x000000ff{return nil,bad}
		if h==40 {off+=12}
	} else if comp!=0 {return nil,bad}
	if h==124&&(binary.LittleEndian.Uint32(b[112:])!=0||binary.LittleEndian.Uint32(b[116:])!=0){return nil,bad}
	if height<0 {height=-height}
	size:=((w*int64(bpp)+31)/32)*4*height
	if size<=0||size+40>maxClipboardImage||int64(off)+size>int64(len(b)){return nil,bad}
	out:=make([]byte,int(size)+40)
	copy(out,b[:40])
	binary.LittleEndian.PutUint32(out,40)
	binary.LittleEndian.PutUint32(out[16:],0)
	binary.LittleEndian.PutUint32(out[20:],uint32(size))
	copy(out[40:],b[off:int64(off)+size])
	return out,nil
}

func sendImageBatch(c net.Conn,r *bufio.Reader,job copyJob) error {
	if len(job.image)<40||len(job.image)>maxClipboardImage{return errors.New("image size limit")}
	if e:=writePacket(c,packet{T:"imagebatch",S:job.id,N:int64(len(job.image))});e!=nil{return e}
	hash:=sha256.Sum256(job.image)
	for off:=0;off<len(job.image); {
		end:=off+256*1024;if end>len(job.image){end=len(job.image)}
		start:=time.Now()
		c.SetWriteDeadline(start.Add(10*time.Second))
		n,e:=c.Write(job.image[off:end]);if e!=nil{return e};if n!=end-off{return io.ErrShortWrite}
		off=end
		paceFileChunk(n,start)
	}
	if e:=writePacket(c,packet{T:"hash",S:hex.EncodeToString(hash[:])});e!=nil{return e}
	c.SetReadDeadline(time.Now().Add(15*time.Second))
	p,e:=readPacket(r);if e!=nil{return e};if p.T!="batchok"{return errors.New("image rejected")}
	c.SetDeadline(time.Time{})
	return nil
}

func receiveImageBatch(c net.Conn,r *bufio.Reader,n int64) ([]byte,error) {
	if n<40||n>maxClipboardImage{return nil,errors.New("image size limit")}
	b:=make([]byte,int(n))
	for off:=0;off<len(b); {
		end:=off+256*1024;if end>len(b){end=len(b)}
		c.SetReadDeadline(time.Now().Add(10*time.Second))
		got,e:=io.ReadFull(r,b[off:end]);if e!=nil{return nil,e};off+=got
	}
	c.SetReadDeadline(time.Now().Add(10*time.Second))
	p,e:=readPacket(r);hash:=sha256.Sum256(b)
	if e!=nil||p.T!="hash"||p.S!=hex.EncodeToString(hash[:]){return nil,errors.New("image checksum mismatch")}
	clean,e:=normalizeDIB(b);if e!=nil{return nil,e}
	if e=writePacket(c,packet{T:"batchok"});e!=nil{return nil,e}
	c.SetDeadline(time.Time{})
	return clean,nil
}
