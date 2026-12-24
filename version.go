package main

import (
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
)

const appVersion = "0.3.10"

var activeFileTransfers atomic.Int32

func parseVersion(s string) ([3]int,error) {
	var v [3]int
	parts:=strings.Split(s,".")
	if len(parts)!=3{return v,errors.New("invalid version")}
	for i,p:=range parts {
		n,e:=strconv.Atoi(p)
		if e!=nil||n<0||strconv.Itoa(n)!=p{return v,errors.New("invalid version")}
		v[i]=n
	}
	return v,nil
}
func isNewerVersion(candidate,current string)(bool,error){
	a,e:=parseVersion(candidate);if e!=nil{return false,e}
	b,e:=parseVersion(current);if e!=nil{return false,e}
	for i:=range a{if a[i]!=b[i]{return a[i]>b[i],nil}}
	return false,nil
}
