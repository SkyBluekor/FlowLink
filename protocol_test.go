package main

import (
	"crypto/tls"
	"testing"
	"time"
)

func TestPair(t *testing.T) {
	cert, pin, secret, e := certificate()
	if e != nil {
		t.Fatal(e)
	}
	ln, e := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	p := pairing{ln.Addr().String(), pin, secret}
	if q, e := parsePair(p.String()); e != nil || q != p {
		t.Fatal(q, e)
	}
	done := make(chan error, 1)
	go func() {
		c, e := ln.Accept()
		if e != nil {
			done <- e
			return
		}
		defer c.Close()
		r, e := authServer(c, secret)
		if e == nil {
			var p packet
			p, e = readPacket(r)
			if e == nil && p.S != "한글 test" {
				t.Error(p)
			}
		}
		done <- e
	}()
	c, _, e := dial(p)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	if e = writePacket(c, packet{T: "clip", S: "한글 test"}); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("timeout")
	}
}
func TestQueue(t *testing.T) {
	var q eventQueue
	q.push(packet{T: "move", X: 2})
	q.push(packet{T: "move", X: 3})
	q.push(packet{T: "key", A: 1})
	q.push(packet{T: "move", X: 4})
	p, o := q.drain()
	if o || len(p) != 3 || p[0].X != 5 || p[2].X != 4 {
		t.Fatal(p, o)
	}
	for i := 0; i < 512; i++ {
		if !q.push(packet{T: "key"}) {
			t.Fatal(i)
		}
	}
	if q.push(packet{T: "key"}) {
		t.Fatal("overflow not detected")
	}
	q.reset()
	if !q.push(packet{T: "key"}) {
		t.Fatal("reset")
	}
}
func TestReject(t *testing.T) {
	for _, p := range []packet{{T: "evil"}, {T: "key", A: 256}, {T: "enter", Y: 10001}, {T: "move", X: 100001}} {
		if validInput(p) {
			t.Fatal(p)
		}
	}
	if _, e := parsePair("FL1|bad|bad|bad"); e == nil {
		t.Fatal("bad pairing accepted")
	}
}
func TestBadAuth(t *testing.T) {
	cert, pin, secret, e := certificate()
	if e != nil {
		t.Fatal(e)
	}
	ln, e := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	go func() {
		for i := 0; i < 2; i++ {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			_, _ = authServer(c, secret)
			c.Close()
		}
	}()
	bad := pairing{ln.Addr().String(), "0000000000000000000000000000000000000000000000000000000000000000", secret}
	if c, _, e := dial(bad); e == nil {
		c.Close()
		t.Fatal("invalid pin accepted")
	}
	bad.Pin = pin
	bad.Secret = "invalid"
	if c, _, e := dial(bad); e == nil {
		c.Close()
		t.Fatal("invalid secret accepted")
	}
}

func TestPruneReleased(t *testing.T) {
	keys := map[uint32]bool{0x41: true, 0xa2: true, 0x12: true}
	pruneReleased(keys, func(v uint32) bool { return v == 0xa2 })
	if len(keys) != 1 || !keys[0xa2] {
		t.Fatal(keys)
	}
	pruneReleased(keys, func(v uint32) bool { return false })
	if len(keys) != 0 {
		t.Fatal(keys)
	}
}
