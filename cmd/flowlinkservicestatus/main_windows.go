//go:build windows && amd64

// Read-only status probe for the disposable Windows integration test.
package main

import (
	"fmt"
	"os"
	"flowlink/internal/servicestatus"
)
func main(){
	s,e:=servicestatus.Query()
	if e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}
	fmt.Println(s.String())
}
