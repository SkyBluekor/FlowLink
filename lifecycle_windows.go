//go:build windows && amd64

package main

import (
 "fmt"
 "os"
 "path/filepath"
 "runtime"
 "time"
)

// Lifecycle records are separate from the asynchronous input diagnostics.
func lifecycleRecord(path, event string) bool {
 if path == "" { return false }
 f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
 if err != nil { return false }
 defer f.Close()
 _, err = fmt.Fprintf(f, "%s pid=%d version=%s %s\r\n", time.Now().Format(time.RFC3339Nano), os.Getpid(), appVersion, event)
 return err == nil && f.Sync() == nil
}

// Record only stack frames, never panic values or goroutine arguments.
func diagnosticGuard(name string, fn func()) {
 defer func(){
  if p:=recover(); p!=nil {
   pcs:=make([]uintptr,64)
   n:=runtime.Callers(2,pcs)
   frames:=runtime.CallersFrames(pcs[:n])
   event:="panic worker="+name
   for { f,more:=frames.Next(); event+=fmt.Sprintf(" %s:%d",f.Function,f.Line); if !more {break} }
   if dir:=diagnosticDir();dir!="" { lifecycleRecord(filepath.Join(dir,"lifecycle.log"),event) }
   panic(p)
  }
 }()
 fn()
}

func beginLifecycle() func(string) {
 dir := diagnosticDir()
 if dir == "" || os.MkdirAll(dir, 0700) != nil { return func(string) {} }
 path := filepath.Join(dir, "lifecycle.log")
 if st, err := os.Stat(path); err == nil && st.Size() > 1024*1024 {
  _ = os.Remove(path+".1")
  _ = os.Rename(path,path+".1")
 }
 marker := filepath.Join(dir,"run.pending")
 if _, err := os.Stat(marker); err == nil {
  lifecycleRecord(path,"previous_run_missing_exit (cause_unknown)")
 }
 if err := os.WriteFile(marker, []byte(fmt.Sprintf("pid=%d version=%s",os.Getpid(),appVersion)),0600); err != nil {
  lifecycleRecord(path,"marker_write_failed")
 }
 lifecycleRecord(path,"start")
 return func(reason string) {
  if lifecycleRecord(path,"exit reason="+reason) { _ = os.Remove(marker) }
 }
}
