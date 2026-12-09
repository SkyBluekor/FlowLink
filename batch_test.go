package main

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBatchFolderAndMultipleFiles(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	src := t.TempDir()
	folder := filepath.Join(src, "사진 자료")
	if e := os.MkdirAll(filepath.Join(folder, "빈 폴더"), 0700); e != nil {
		t.Fatal(e)
	}
	content := bytes.Repeat([]byte("hello"), 2000)
	if e := os.WriteFile(filepath.Join(folder, "한글.txt"), content, 0600); e != nil {
		t.Fatal(e)
	}
	other := filepath.Join(src, "다른.txt")
	os.WriteFile(other, []byte("other"), 0600)
	id := newCopyID()
	res := make(chan copyResult, 1)
	done := make(chan struct{})
	defer close(done)
	go batchReceiver(b, bufio.NewReaderSize(b, maxLine+1), done, 1, t.TempDir(), res, func(string) {})
	if e := sendBatch(a, bufio.NewReaderSize(a, maxLine+1), copyJob{id: id, paths: []string{folder, other}}, func(string) {}); e != nil {
		t.Fatal(e)
	}
	select {
	case r := <-res:
		if r.err != "" || r.id != id || len(r.paths) != 2 {
			t.Fatalf("%+v", r)
		}
		v, e := os.ReadFile(filepath.Join(r.paths[0], "한글.txt"))
		if e != nil || !bytes.Equal(v, content) {
			t.Fatal("mismatch", e)
		}
		st, e := os.Stat(filepath.Join(r.paths[0], "빈 폴더"))
		if e != nil || !st.IsDir() {
			t.Fatal("missing empty folder")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}
}
func TestBatchRejectTraversal(t *testing.T) {
	for _, p := range []string{"../evil", "folder/../file", "/evil", "C:/bad", "folder/NUL", "folder\\bad"} {
		if safeRel(p) {
			t.Fatal(p)
		}
	}
}
func TestBatchFailureIsReported(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	id := newCopyID()
	res := make(chan copyResult, 1)
	done := make(chan struct{})
	defer close(done)
	go batchReceiver(b, bufio.NewReaderSize(b, maxLine+1), done, 1, t.TempDir(), res, func(string) {})
	if e := sendBatch(a, bufio.NewReaderSize(a, maxLine+1), copyJob{id: id, paths: []string{filepath.Join(t.TempDir(), "missing")}}, func(string) {}); e == nil {
		t.Fatal("expected sender error")
	}
	select {
	case r := <-res:
		if r.err == "" || r.id != id {
			t.Fatalf("%+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out")
	}
}
