package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestDeferredEdgeIdentity(t *testing.T) {
	now := time.Now()
	i := edgeIntent{until: now.Add(edgeIntentLifetime), window: 11, epoch: 3, desktop: 5, side: 0}
	for _, c := range []struct {
		name string
		at time.Time
		window uintptr
		epoch, desktop uint64
		side int32
		want bool
	}{
		{"confirmed", now.Add(180*time.Millisecond), 11, 3, 5, 0, true},
		{"expired", now.Add(edgeIntentLifetime), 11, 3, 5, 0, false},
		{"new window", now, 12, 3, 5, 0, false},
		{"no foreground", now, 0, 3, 5, 0, false},
		{"reconnected", now, 11, 4, 5, 0, false},
		{"desktop changed", now, 11, 3, 6, 0, false},
		{"side changed", now, 11, 3, 5, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := i.matches(c.at,c.window,c.epoch,c.desktop,c.side); got != c.want { t.Fatalf("got %t want %t",got,c.want) }
		})
	}
	if (edgeIntent{}).matches(now,11,3,5,0) { t.Fatal("empty intent accepted") }
}

func TestDeferredEdgeGeometry(t *testing.T) {
	for _, c := range []struct { side,x,y int32; want bool }{
		{0,1919,500,true},{1,0,500,true},{0,1918,500,false},{1,1,500,false},
		{0,1919,10,false},{0,1919,11,true},{0,1919,1069,false},{0,1919,1068,true},
		{1,1919,500,false},{2,1919,500,false},
	} {
		if got:=edgePoint(c.side,c.x,c.y,0,0,1920,1080);got!=c.want{t.Errorf("%+v got %t",c,got)}
	}
	if !edgePoint(1,-1920,100,-1920,-100,1920,1080){t.Fatal("negative origin edge lost")}
}

func TestTransportErrorCategories(t *testing.T) {
	for _, c := range []struct { err error; want string }{
		{nil,"none"},{io.EOF,"peer_eof"},{io.ErrUnexpectedEOF,"truncated_stream"},
		{net.ErrClosed,"socket_closed"},{bufio.ErrBufferFull,"frame_too_large"},
		{&json.SyntaxError{},"invalid_json"},{&json.UnmarshalTypeError{},"invalid_json"},
		{fmt.Errorf("wrapped: %w",os.ErrDeadlineExceeded),"timeout"},
		{&net.OpError{Op:"read",Err:fmt.Errorf("private address")},"network_error"},
		{fmt.Errorf("private payload"),"other_io_error"},
	} {
		if got:=transportErrorKind(c.err);got!=c.want{t.Errorf("got %q want %q",got,c.want)}
	}
}
