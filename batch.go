package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxBatchEntries = 10000
const maxBatchBytes int64 = 64 << 30

type copyJob struct {
	id     string
	paths  []string
	image []byte
	gen    uint64
	cancel <-chan struct{}
}
type copyResult struct {
	id    string
	paths []string
	image []byte
	err   string
	gen   uint64
}

func newCopyID() string {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}
func validCopyID(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 16 && s == strings.ToLower(s)
}
func safeRel(s string) bool {
	if len(s) > 2048 {
		return false
	}
	for _, p := range strings.Split(s, "/") {
		if !safeName(p) {
			return false
		}
	}
	return true
}

type batchEntry struct {
	path, rel string
	dir       bool
	size      int64
}

func scanBatch(paths []string) ([]batchEntry, error) {
	var out []batchEntry
	var total int64
	seen := map[string]bool{}
	for _, root := range paths {
		root = filepath.Clean(root)
		name := filepath.Base(root)
		if !filepath.IsAbs(root) || !safeName(name) || seen[strings.ToLower(name)] {
			return nil, errors.New("중복 또는 지원하지 않는 파일 이름")
		}
		seen[strings.ToLower(name)] = true
		e := filepath.WalkDir(root, func(path string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			st, e := d.Info()
			if e != nil {
				return e
			}
			if !st.IsDir() && !st.Mode().IsRegular() {
				return errors.New("심볼릭 링크 및 특수 파일은 지원하지 않습니다")
			}
			if isReparse(path) {
				return errors.New("링크 또는 재분석 지점은 지원하지 않습니다")
			}
			rel, e := filepath.Rel(root, path)
			if e != nil {
				return e
			}
			rel = name + "/" + filepath.ToSlash(rel)
			if path == root {
				rel = name
			}
			if !safeRel(rel) || len(out) >= maxBatchEntries {
				return errors.New("파일 경로 또는 개수 제한 초과")
			}
			size := int64(0)
			if !st.IsDir() {
				size = st.Size()
				if size > maxFile || size < 0 || total > maxBatchBytes-size {
					return errors.New("파일 용량 제한 초과")
				}
				total += size
			}
			out = append(out, batchEntry{path, rel, st.IsDir(), size})
			return nil
		})
		if e != nil {
			return nil, e
		}
	}
	if len(out) == 0 {
		return nil, errors.New("복사할 파일 없음")
	}
	return out, nil
}
func sendBatch(c net.Conn, r *bufio.Reader, job copyJob, progress func(string)) error {
	// Send an ID first so every failure can be attributed to the correct offer.
	if e := writePacket(c, packet{T: "batch", S: job.id}); e != nil {
		return e
	}
	entries, e := scanBatch(job.paths)
	if e != nil {
		if sendErr := writePacket(c, packet{T: "batcherror", S: e.Error()}); sendErr != nil {
			return sendErr
		}
		return e
	}
	for _, v := range entries {
		typ := "entry"
		if v.dir {
			typ = "dir"
		}
		if e = writePacket(c, packet{T: typ, S: v.rel, N: v.size}); e != nil {
			return e
		}
		if !v.dir {
			if e = sendFile(c, r, v.path, progress); e != nil {
				return e
			}
		}
	}
	if e = writePacket(c, packet{T: "batchend"}); e != nil {
		return e
	}
	c.SetReadDeadline(time.Now().Add(30 * time.Second))
	p, e := readPacket(r)
	if e != nil {
		return e
	}
	if p.T != "batchok" {
		return errors.New("파일 목록 수신 실패")
	}
	c.SetDeadline(time.Time{})
	return nil
}
func receiveBatch(c net.Conn, r *bufio.Reader, base, id string, progress func(string)) (paths []string, err error) {
	if !validCopyID(id) {
		return nil, errors.New("invalid copy ID")
	}
	if e := os.MkdirAll(base, 0700); e != nil {
		return nil, e
	}
	dir, e := os.MkdirTemp(base, "copy-")
	if e != nil {
		return nil, e
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()
	seen := map[string]bool{}
	var total int64
	for n := 0; ; n++ {
		c.SetReadDeadline(time.Now().Add(60 * time.Second))
		p, e := readPacket(r)
		if e != nil {
			return nil, e
		}
		if p.T == "batcherror" {
			return nil, errors.New(p.S)
		}
		if p.T == "batchend" {
			if len(paths) == 0 {
				return nil, errors.New("empty batch")
			}
			if e = writePacket(c, packet{T: "batchok"}); e != nil {
				return nil, e
			}
			c.SetDeadline(time.Time{})
			return paths, nil
		}
		if n >= maxBatchEntries || !safeRel(p.S) || seen[strings.ToLower(p.S)] || p.N < 0 || p.N > maxFile || total > maxBatchBytes-p.N || (p.T != "entry" && p.T != "dir") {
			return nil, errors.New("invalid batch entry")
		}
		seen[strings.ToLower(p.S)] = true
		total += p.N
		dest := filepath.Join(dir, filepath.FromSlash(p.S))
		parent := filepath.Dir(dest)
		if parent != dir {
			st, e := os.Stat(parent)
			if e != nil || !st.IsDir() {
				return nil, errors.New("missing batch parent")
			}
		}
		if p.T == "dir" {
			if p.N != 0 {
				return nil, errors.New("invalid directory")
			}
			if e = os.Mkdir(dest, 0700); e != nil {
				return nil, e
			}
		} else {
			// Existing per-file implementation verifies size and SHA-256. Bind metadata to the declared path.
			if e = receiveFileExpected(c, r, parent, filepath.Base(dest), p.N, progress); e != nil {
				return nil, e
			}
		}
		if parent == dir {
			paths = append(paths, dest)
		}
	}
}
func batchSender(c net.Conn, r *bufio.Reader, done <-chan struct{}, gen uint64, jobs <-chan copyJob, report func(string)) {
	defer c.Close()
	stop := watchCancel(c, done)
	defer stop()
	for {
		select {
		case <-done:
			return
		case job := <-jobs:
			if job.gen != gen || canceledRO(job.cancel) {
				continue
			}
			stopJob := watchCancel(c, job.cancel)
			activeFileTransfers.Add(1)
			var e error
			if len(job.image)>0 {e=sendImageBatch(c,r,job)} else {e=sendBatch(c,r,job,report)}
			activeFileTransfers.Add(-1)
			stopJob()
			if e != nil {
				report("파일 복사 실패: " + e.Error())
				return
			}
			if len(job.image)>0 {report("이미지 전송 완료")} else {report("파일 전송 완료")}
		}
	}
}
func batchReceiver(c net.Conn, r *bufio.Reader, done <-chan struct{}, gen uint64, base string, results chan<- copyResult, report func(string)) {
	defer c.Close()
	stop := watchCancel(c, done)
	defer stop()
	for {
		c.SetDeadline(time.Time{})
		p, e := readPacket(r)
		if e != nil || (p.T != "batch" && p.T != "imagebatch") || !validCopyID(p.S) {
			return
		}
		activeFileTransfers.Add(1)
		res:=copyResult{id:p.S,gen:gen}
		if p.T=="imagebatch" {res.image,e=receiveImageBatch(c,r,p.N)} else {res.paths,e=receiveBatch(c,r,base,p.S,report)}
		activeFileTransfers.Add(-1)
		if e != nil {
			res.err = e.Error()
		}
		select {
		case results <- res:
		case <-done:
			return
		}
		if e != nil {
			report(fmt.Sprintf("파일 복사 실패: %v", e))
			return
		}
	}
}

func canceledRO(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
