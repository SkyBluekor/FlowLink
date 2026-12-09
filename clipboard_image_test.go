package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func sampleDIB(w,h int32,bpp uint16) []byte {
	rows:=int64(h);if rows<0 {rows=-rows}
	n:=((int64(w)*int64(bpp)+31)/32)*4*rows
	b:=make([]byte,40+n)
	binary.LittleEndian.PutUint32(b,40)
	binary.LittleEndian.PutUint32(b[4:],uint32(w))
	binary.LittleEndian.PutUint32(b[8:],uint32(h))
	binary.LittleEndian.PutUint16(b[12:],1)
	binary.LittleEndian.PutUint16(b[14:],bpp)
	binary.LittleEndian.PutUint32(b[20:],uint32(n))
	for i:=40;i<len(b);i++{b[i]=byte(i%251)}
	return b
}
func TestNormalizeDIB(t *testing.T) {
	for _,tc:=range []struct{w,h int32;bpp uint16}{{3,2,24},{3,-2,32},{1920,1080,32},{3840,2160,32}} {
		b:=sampleDIB(tc.w,tc.h,tc.bpp)
		got,e:=normalizeDIB(b);if e!=nil||!bytes.Equal(got,b){t.Fatalf("valid bitmap rejected: %v",e)}
	}
	b:=sampleDIB(4,3,32)
	if _,e:=normalizeDIB(b[:len(b)-1]);e==nil{t.Fatal("truncated bitmap accepted")}
	binary.LittleEndian.PutUint32(b[4:],0x7fffffff)
	if _,e:=normalizeDIB(b);e==nil{t.Fatal("oversized dimension accepted")}
	b=sampleDIB(4,3,32)
	binary.LittleEndian.PutUint32(b[16:],5)
	if _,e:=normalizeDIB(b);e==nil{t.Fatal("compressed data accepted")}
}
func TestImageBatchRoundtrip(t *testing.T) {
	a,b:=net.Pipe();defer a.Close();defer b.Close()
	want:=sampleDIB(64,32,32)
	id:=newCopyID()
	errs:=make(chan error,1)
	go func(){errs<-sendImageBatch(a,bufio.NewReaderSize(a,maxLine+1),copyJob{id:id,image:want})}()
	r:=bufio.NewReaderSize(b,maxLine+1)
	p,e:=readPacket(r)
	if e!=nil||p.T!="imagebatch"||p.S!=id{t.Fatalf("bad offer %v %v",p,e)}
	got,e:=receiveImageBatch(b,r,p.N)
	if e!=nil||!bytes.Equal(want,got){t.Fatalf("image transfer failed: %v",e)}
	if e:=<-errs;e!=nil{t.Fatal(e)}
}
func TestRateAdaptation(t *testing.T) {
	if r:=nextFileRate(initialFileRate,5*time.Millisecond,true);r!=10<<20{t.Fatal(r)}
	if r:=nextFileRate(fileRate,40*time.Millisecond,true);r!=16<<20{t.Fatal(r)}
	if r:=nextFileRate(minFileRate,0,true);r!=minFileRate{t.Fatal(r)}
	if r:=nextFileRate(fileRate,1*time.Millisecond,true);r!=fileRate{t.Fatal(r)}
	if r:=nextFileRate(fileRate,1*time.Millisecond,false);r!=initialFileRate{t.Fatal(r)}
}
func TestClipImageOfferValidation(t *testing.T) {
	if !validInput(packet{T:"clipimage",S:newCopyID()})||validInput(packet{T:"clipimage",S:"bad"}){t.Fatal("image offer validation")}
}
