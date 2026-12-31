//go:build windows && amd64

package main

import (
 "fmt"
 "os"
 "path/filepath"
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
