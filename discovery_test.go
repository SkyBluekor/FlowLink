package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestDiscoveryFingerprint(t *testing.T) {
	pin := strings.Repeat("a", 64)
	done := make(chan struct{})
	defer close(done)
	go discoveryServer(pin, done)
	time.Sleep(40 * time.Millisecond)
	c, e := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 47642})
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	c.Write([]byte("FLDISC1|" + pin))
	b := make([]byte, 128)
	n, e := c.Read(b)
	if e != nil || string(b[:n]) != "FLHERE1|"+pin {
		t.Fatal("bad reply", e)
	}
	c.SetDeadline(time.Now().Add(100 * time.Millisecond))
	c.Write([]byte("FLDISC1|wrong"))
	if _, e = c.Read(b); e == nil {
		t.Fatal("unexpected reply")
	}
}
