package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

const maxFile int64 = 32 << 30
const fileRate int64 = 32 << 20
const initialFileRate int64 = 8 << 20
const minFileRate int64 = 2 << 20
var fileRateLimit atomic.Int64

func currentFileRate() int64 {
	r:=fileRateLimit.Load()
	if r<minFileRate||r>fileRate{return initialFileRate}
	return r
}
func nextFileRate(rate int64, latency time.Duration, transferring bool) int64 {
	if !transferring {return initialFileRate}
	if latency<=0||latency>35*time.Millisecond {
		rate/=2;if rate<minFileRate {rate=minFileRate};return rate
	}
	if latency<12*time.Millisecond {
		rate+=2<<20;if rate>fileRate {rate=fileRate}
	}
	return rate
}
func updateFileRate(latency time.Duration) {
	fileRateLimit.Store(nextFileRate(currentFileRate(),latency,activeFileTransfers.Load()>0))
}
func paceFileChunk(n int,start time.Time) {
	rate:=currentFileRate()
	if wait:=time.Duration(int64(n)*int64(time.Second)/rate)-time.Since(start);wait>0{time.Sleep(wait)}
}

func safeName(n string) bool {
	if n == "" || len(n) > 240 || n == "." || n == ".." || strings.TrimRight(n, " .") != n || strings.ContainsAny(n, `<>:"/\|?*`) {
		return false
	}
	for _, r := range n {
		if r < 32 {
			return false
		}
	}
	stem := strings.ToUpper(strings.SplitN(n, ".", 2)[0])
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³", "CONIN$", "CONOUT$":
		return false
	}
	return true
}
func watchCancel(c net.Conn, ch <-chan struct{}) func() {
	done := make(chan struct{})
	go func() {
		select {
		case <-ch:
			c.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}
func sendFile(c net.Conn, r *bufio.Reader, path string, progress func(string)) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() || st.Size() > maxFile || !safeName(st.Name()) {
		return errors.New("Regular file under 32 GiB with a valid name required")
	}
	if e = writePacket(c, packet{T: "file", S: st.Name(), N: st.Size()}); e != nil {
		return e
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	p, e := readPacket(r)
	if e != nil {
		return fmt.Errorf("파일 수신 준비 확인 실패: %w", e)
	}
	if p.T == "error" {
		return errors.New(p.S)
	}
	if p.T != "ready" {
		return errors.New("노트북이 파일 수신을 준비하지 못했습니다.")
	}
	hash := sha256.New()
	buf := make([]byte, 256<<10)
	var total int64
	last := time.Now()
	for total < st.Size() {
		n := int64(len(buf))
		if rem := st.Size() - total; rem < n {
			n = rem
		}
		start := time.Now()
		got, e := io.ReadFull(f, buf[:n])
		if e != nil {
			return e
		}
		hash.Write(buf[:got])
		c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		written, e := c.Write(buf[:got])
		if e != nil {
			return e
		}
		if written != got {
			return io.ErrShortWrite
		}
		total += int64(got)
		paceFileChunk(got,start)
		if time.Since(last) > 300*time.Millisecond {
			progress(fmt.Sprintf("전송 중: %.1f / %.1f MiB", float64(total)/(1<<20), float64(st.Size())/(1<<20)))
			last = time.Now()
		}
	}
	if e = writePacket(c, packet{T: "hash", S: hex.EncodeToString(hash.Sum(nil))}); e != nil {
		return e
	}
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	p, e = readPacket(r)
	if e == nil && p.T == "error" {
		return errors.New(p.S)
	}
	if e != nil || p.T != "saved" {
		return errors.New("Receiver did not confirm saved file")
	}
	progress("전송 완료: " + p.S)
	return nil
}
func receiveFile(c net.Conn, r *bufio.Reader, dir string, progress func(string)) error {
	return receiveFileExpected(c, r, dir, "", -1, progress)
}
func receiveFileExpected(c net.Conn, r *bufio.Reader, dir, expected string, size int64, progress func(string)) error {
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	p, e := readPacket(r)
	if e != nil {
		return e
	}
	if p.T != "file" || !safeName(p.S) || p.N < 0 || p.N > maxFile || (expected != "" && (p.S != expected || p.N != size)) {
		return errors.New("Invalid file metadata")
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".flowlink-*.part")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if e = writePacket(c, packet{T: "ready"}); e != nil {
		return e
	}
	hash := sha256.New()
	buf := make([]byte, 256<<10)
	var total int64
	last := time.Now()
	for total < p.N {
		n := int64(len(buf))
		if rem := p.N - total; rem < n {
			n = rem
		}
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		got, e := io.ReadFull(r, buf[:n])
		if e != nil {
			return e
		}
		hash.Write(buf[:got])
		if _, e = f.Write(buf[:got]); e != nil {
			return e
		}
		total += int64(got)
		if time.Since(last) > 300*time.Millisecond {
			progress(fmt.Sprintf("수신 중: %.1f / %.1f MiB", float64(total)/(1<<20), float64(p.N)/(1<<20)))
			last = time.Now()
		}
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	h, e := readPacket(r)
	if e != nil || h.T != "hash" || h.S != hex.EncodeToString(hash.Sum(nil)) {
		return errors.New("File checksum mismatch")
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	name := p.S
	ext := filepath.Ext(name)
	base := strings.TrimSuffix(name, ext)
	for i := 0; i < 1000; i++ {
		if i > 0 {
			name = fmt.Sprintf("%s (%d)%s", base, i, ext)
		}
		dest := filepath.Join(dir, name)
		e = os.Link(tmp, dest)
		if e == nil {
			progress("수신 완료: " + name)
			return writePacket(c, packet{T: "saved", S: name})
		}
		if expected != "" || !os.IsExist(e) {
			return e
		}
	}
	return errors.New("Too many filename conflicts")
}

// Read the sender's offer before replying so closing the TCP socket does not
// discard the rejection while unread metadata is still in flight.
func refuseFile(c net.Conn, r *bufio.Reader, reason string) {
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if p, e := readPacket(r); e == nil && p.T == "file" {
		_ = writePacket(c, packet{T: "error", S: reason})
	}
}
