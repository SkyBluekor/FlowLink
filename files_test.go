package main

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestFile(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	src := t.TempDir()
	dst := t.TempDir()
	path := filepath.Join(src, "한글.txt")
	content := bytes.Repeat([]byte("FlowLink"), 8000)
	if e := os.WriteFile(path, content, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dst, "한글.txt"), []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- receiveFile(b, bufio.NewReaderSize(b, maxLine+1), dst, func(string) {}) }()
	if e := sendFile(a, bufio.NewReaderSize(a, maxLine+1), path, func(string) {}); e != nil {
		t.Fatal(e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	got, e := os.ReadFile(filepath.Join(dst, "한글 (1).txt"))
	if e != nil || !bytes.Equal(got, content) {
		t.Fatal(e)
	}
	got, _ = os.ReadFile(filepath.Join(dst, "한글.txt"))
	if string(got) != "original" {
		t.Fatal("overwrite")
	}
}
func TestNames(t *testing.T) {
	for _, n := range []string{"../x", "..\\x", "C:evil", "NUL.txt", "a.", "CONIN$", "a/b", "LPT1", "bad\x00"} {
		if safeName(n) {
			t.Fatal(n)
		}
	}
	if !safeName("한글 파일.txt") {
		t.Fatal("valid name rejected")
	}
}

func TestRefusalReason(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	path := filepath.Join(t.TempDir(), "test.txt")
	if e := os.WriteFile(path, []byte("test"), 0600); e != nil {
		t.Fatal(e)
	}
	reason := "노트북에서 파일 수신 허용에 체크하세요."
	done := make(chan struct{})
	go func() { defer close(done); refuseFile(b, bufio.NewReaderSize(b, maxLine+1), reason) }()
	e := sendFile(a, bufio.NewReaderSize(a, maxLine+1), path, func(string) {})
	if e == nil || e.Error() != reason {
		t.Fatal(e)
	}
	<-done
}
