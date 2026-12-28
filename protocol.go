package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

const port = "47642"
const maxLine = 2 << 20
const maxClipboard = 64 << 10

var errReceiverFingerprint = errors.New("Receiver fingerprint mismatch")
var errUnexpectedAuthReply = errors.New("Receiver rejected connection")

type connectionError struct {
	stage string
	err   error
}

func (e *connectionError) Error() string { return e.stage + ": " + e.err.Error() }
func (e *connectionError) Unwrap() error { return e.err }

func connectionFailure(stage string, err error) string {
	var failure *connectionError
	if errors.As(err, &failure) {
		stage = failure.stage
	}
	kind := transportErrorKind(err)
	switch {
	case errors.Is(err, errReceiverFingerprint):
		kind = "fingerprint_mismatch"
	case errors.Is(err, errUnexpectedAuthReply):
		kind = "unexpected_auth_reply"
	}
	var errno syscall.Errno
	errors.As(err, &errno)
	return fmt.Sprintf("stage=%s kind=%s os_code=%d", stage, kind, errno)
}

type packet struct {
	ticket uint64 // local-only clipboard announcement identity
	epoch  uint64 // local-only authenticated link identity
	T      string `json:"t"`
	X      int32  `json:"x,omitempty"`
	Y      int32  `json:"y,omitempty"`
	A      uint32 `json:"a,omitempty"`
	B      uint32 `json:"b,omitempty"`
	S      string `json:"s,omitempty"`
	N      int64  `json:"n,omitempty"`
	Control int64 `json:"control,omitempty"`
}
type pairing struct{ Addr, Pin, Secret string }

func (p pairing) String() string { return "FL1|" + p.Addr + "|" + p.Pin + "|" + p.Secret }
func parsePair(s string) (pairing, error) {
	a := strings.Split(strings.TrimSpace(s), "|")
	if len(a) != 4 || a[0] != "FL1" {
		return pairing{}, errors.New("Invalid connection code")
	}
	if _, _, e := net.SplitHostPort(a[1]); e != nil {
		return pairing{}, e
	}
	for i, n := range []int{32, 24} {
		b, e := hex.DecodeString(a[i+2])
		if e != nil || len(b) != n {
			return pairing{}, errors.New("Invalid connection code")
		}
	}
	return pairing{a[1], a[2], a[3]}, nil
}
func certificate() (tls.Certificate, string, string, error) {
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return tls.Certificate{}, "", "", e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return tls.Certificate{}, "", "", e
	}
	tmpl := x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if e != nil {
		return tls.Certificate{}, "", "", e
	}
	secret := make([]byte, 24)
	if _, e = rand.Read(secret); e != nil {
		return tls.Certificate{}, "", "", e
	}
	hash := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, hex.EncodeToString(hash[:]), hex.EncodeToString(secret), nil
}
func clientConfig(p pairing) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, VerifyConnection: func(c tls.ConnectionState) error {
		if len(c.PeerCertificates) == 0 {
			return errors.New("No server certificate")
		}
		h := sha256.Sum256(c.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(h[:])), []byte(p.Pin)) != 1 {
			return errReceiverFingerprint
		}
		return nil
	}}
}
func writePacket(c net.Conn, p packet) error {
	b, e := json.Marshal(p)
	if e != nil {
		return e
	}
	if len(b) > maxLine {
		return errors.New("Packet too large")
	}
	b = append(b, '\n')
	_ = c.SetWriteDeadline(time.Now().Add(750 * time.Millisecond))
	for len(b) > 0 {
		n, e := c.Write(b)
		if e != nil {
			return e
		}
		if n == 0 {
			return errors.New("Empty write")
		}
		b = b[n:]
	}
	return nil
}
// Log only fixed categories, never raw errors containing network addresses or packet data.
func transportErrorKind(err error) string {
	var ne net.Error
	var syntax *json.SyntaxError
	var shape *json.UnmarshalTypeError
	switch {
	case err == nil: return "none"
	case errors.Is(err, net.ErrClosed): return "socket_closed"
	case errors.Is(err, io.EOF): return "peer_eof"
	case errors.Is(err, io.ErrUnexpectedEOF): return "truncated_stream"
	case errors.Is(err, bufio.ErrBufferFull): return "frame_too_large"
	case errors.As(err, &syntax), errors.As(err, &shape): return "invalid_json"
	case errors.As(err, &ne) && ne.Timeout(): return "timeout"
	case errors.As(err, &ne): return "network_error"
	default: return "other_io_error"
	}
}

func readPacket(r *bufio.Reader) (packet, error) {
	b, e := r.ReadSlice('\n')
	if e != nil {
		return packet{}, e
	}
	var p packet
	e = json.Unmarshal(b, &p)
	return p, e
}
func authServer(c net.Conn, secret string) (*bufio.Reader, error) {
	r, _, e := authServerKind(c, secret)
	return r, e
}
func authServerKind(c net.Conn, secret string) (*bufio.Reader, uint32, error) {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReaderSize(c, maxLine+1)
	p, e := readPacket(r)
	if e != nil || p.T != "auth" || p.A > 3 || subtle.ConstantTimeCompare([]byte(p.S), []byte(secret)) != 1 {
		return nil, 0, errors.New("Authentication failed")
	}
	if e = writePacket(c, packet{T: "ok"}); e != nil {
		return nil, 0, e
	}
	_ = c.SetDeadline(time.Time{})
	return r, p.A, nil
}
func authClient(c net.Conn, p pairing) (*bufio.Reader, error) { return authClientKind(c, p, 0) }
func authClientKind(c net.Conn, p pairing, kind uint32) (*bufio.Reader, error) {
	return authClientBefore(c, p, kind, time.Now().Add(5*time.Second))
}

func authClientBefore(c net.Conn, p pairing, kind uint32, deadline time.Time) (*bufio.Reader, error) {
	_ = c.SetDeadline(deadline)
	if e := writePacket(c, packet{T: "auth", S: p.Secret, A: kind}); e != nil {
		return nil, &connectionError{"auth_write", e}
	}
	r := bufio.NewReaderSize(c, maxLine+1)
	q, e := readPacket(r)
	if e != nil {
		return nil, &connectionError{"auth_reply", e}
	}
	if q.T != "ok" {
		return nil, &connectionError{"auth_reply", errUnexpectedAuthReply}
	}
	_ = c.SetDeadline(time.Time{})
	return r, nil
}

type eventQueue struct {
	mu       sync.Mutex
	items    []packet
	overflow bool
}

func (q *eventQueue) push(p packet) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.overflow {
		return false
	}
	n := len(q.items)
	if n > 0 && p.T == "move" && q.items[n-1].T == "move" {
		q.items[n-1].X = boundedMotionSum(q.items[n-1].X,p.X)
		q.items[n-1].Y = boundedMotionSum(q.items[n-1].Y,p.Y)
		return true
	}
	if n >= 512 {
		q.overflow = true
		return false
	}
	if p.T=="move" {p.X=boundedMotionSum(0,p.X);p.Y=boundedMotionSum(0,p.Y)}
	q.items = append(q.items, p)
	return true
}
func (q *eventQueue) drain() ([]packet, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	p := q.items
	q.items = nil
	return p, q.overflow
}
func (q *eventQueue) reset() { q.mu.Lock(); q.items = nil; q.overflow = false; q.mu.Unlock() }
func clamp(v, lo, hi int32) int32 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
func localAddress() string {
	ifs, _ := net.Interfaces()
	var addresses []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			ip, _, _ := net.ParseCIDR(a.String())
			if ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
				addresses = append(addresses, ip.String())
			}
		}
	}
	if len(addresses) == 0 {
		return ""
	}
	for _, a := range addresses {
		ip := net.ParseIP(a)
		if ip.IsPrivate() {
			return a
		}
	}
	return addresses[0]
}
func validInput(p packet) bool {
	switch p.T {
	case "enter":
		return p.A <= 1 && p.Y >= 0 && p.Y <= 10000
	case "move":
		return p.X >= -100000 && p.X <= 100000 && p.Y >= -100000 && p.Y <= 100000
	case "key":
		return p.A <= 255 && p.B <= 255 && p.X >= 0 && p.X <= 3
	case "mouse":
		return validMouseMessage(p.A)
	case "leave", "return", "ping", "pong":
		return true
	case "clip":
		return len(p.S) <= maxClipboard
	case "clipfiles", "clipimage":
		return validCopyID(p.S)
	default:
		return false
	}
}
func dial(p pairing) (net.Conn, *bufio.Reader, error) { return dialKind(p, 0) }
func dialKind(p pairing, kind uint32) (net.Conn, *bufio.Reader, error) {
	raw, e := net.DialTimeout("tcp", p.Addr, 3*time.Second)
	if e != nil {
		return nil, nil, &connectionError{"tcp_connect", e}
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	c := tls.Client(raw, clientConfig(p))
	deadline := time.Now().Add(5 * time.Second)
	_ = c.SetDeadline(deadline)
	if e := c.Handshake(); e != nil {
		c.Close()
		return nil, nil, &connectionError{"tls_handshake", e}
	}
	r, e := authClientBefore(c, p, kind, deadline)
	if e != nil {
		c.Close()
		return nil, nil, e
	}
	return c, r, nil
}

// Reconcile local tracked keys with the platform state before switching.
func pruneReleased(keys map[uint32]bool, down func(uint32) bool) {
	for k := range keys {
		if !down(k) {
			delete(keys, k)
		}
	}
}

func validMouseMessage(message uint32) bool {
	return message>=0x201 && message<=0x20e && message!=0x203 && message!=0x206 && message!=0x209 && message!=0x20d
}

// Saturate only locally generated/coalesced motion. Invalid wire packets
// remain rejected by validInput. Use wide arithmetic before clamping.
func boundedMotionSum(a,b int32) int32 {
	v:=int64(a)+int64(b)
	if v>100000 {return 100000}
	if v< -100000 {return -100000}
	return int32(v)
}

// Keep arbitrary peer strings and all input contents out of diagnostics.
func inputPacketCategory(t string) string {
	switch t {
	case "enter","move","mouse","key","leave","return","ping","pong","clip","clipfiles","clipimage":return t
	default:return "unknown"
	}
}
