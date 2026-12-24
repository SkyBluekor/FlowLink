package main

import (
	"net"
	"strings"
	"time"
)

func discoveryServer(pin string, done <-chan struct{}) {
	c, e := net.ListenUDP("udp4", &net.UDPAddr{Port: 47642})
	if e != nil {
		return
	}
	defer c.Close()
	b := make([]byte, 128)
	for !canceledRO(done) {
		c.SetReadDeadline(time.Now().Add(time.Second))
		n, a, e := c.ReadFromUDP(b)
		if e == nil && string(b[:n]) == "FLDISC1|"+pin {
			c.WriteToUDP([]byte("FLHERE1|"+pin), a)
		}
	}
}
func discoverPeer(pin string) (string, error) {
	c, e := net.ListenUDP("udp4", nil)
	if e != nil {
		return "", &connectionError{"discovery_socket", e}
	}
	defer c.Close()
	if e := c.SetDeadline(time.Now().Add(900 * time.Millisecond)); e != nil {
		return "", &connectionError{"discovery_deadline", e}
	}
	msg := []byte("FLDISC1|" + pin)
	_, sendErr := c.WriteToUDP(msg, &net.UDPAddr{IP: net.IPv4bcast, Port: 47642})
	sent := sendErr == nil
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			ip, n, e := net.ParseCIDR(a.String())
			if e != nil || ip.To4() == nil {
				continue
			}
			ip = ip.To4()
			if len(n.Mask) != 4 {
				continue
			}
			b := make(net.IP, 4)
			for j := 0; j < 4; j++ {
				b[j] = ip[j] | ^n.Mask[j]
			}
			if _, e := c.WriteToUDP(msg, &net.UDPAddr{IP: b, Port: 47642}); e == nil {
				sent = true
			}
		}
	}
	if !sent {
		return "", &connectionError{"discovery_send", sendErr}
	}
	buf := make([]byte, 128)
	for {
		n, a, e := c.ReadFromUDP(buf)
		if e != nil {
			return "", &connectionError{"discovery_reply", e}
		}
		if strings.TrimSpace(string(buf[:n])) == "FLHERE1|"+pin {
			return net.JoinHostPort(a.IP.String(), port), nil
		}
	}
}
