//go:build windows && amd64

package main

import (
	"os"
	"path/filepath"
	"time"
)

var diagnosticEvents = make(chan string, 128)

func diagnostic(s string) {
	select {
	case diagnosticEvents <- s:
	default:
		diagDropped.Add(1)
	}
}
func diagnosticWriter() {
	base, e := os.UserCacheDir()
	if e != nil {
		return
	}
	dir := filepath.Join(base, "FlowLink")
	if os.MkdirAll(dir, 0700) != nil {
		return
	}
	path := filepath.Join(dir, "diagnostics.log")
	for s := range diagnosticEvents {
		if st, e := os.Stat(path); e == nil && st.Size() > 4*1024*1024 {
			_ = os.Remove(path + ".1")
			_ = os.Rename(path, path+".1")
		}
		f, e := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if e != nil {
			continue
		}
		_, _ = f.WriteString(time.Now().Format(time.RFC3339Nano) + " " + s + "\r\n")
		_ = f.Close()
	}
}
