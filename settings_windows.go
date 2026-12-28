//go:build windows && amd64

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

type config struct {
	Role               int32
	Code               string
	Side, Mode         int32
	Clipboard, Startup bool
	Games              string // legacy custom protection list
	AllowedApps        string // explicit allow overrides
	Cert, Key          []byte
	Secret             string
}

var cfg = config{Clipboard: true, Startup: true}
var lastSaved string
var configLoaded bool
var startBox uintptr
var crypt = syscall.NewLazyDLL("crypt32.dll")

type dataBlob struct {
	Len  uint32
	Data *byte
}

func protectBytes(b []byte, decrypt bool) ([]byte, error) {
	if len(b) == 0 {
		return nil, errors.New("empty configuration")
	}
	in := dataBlob{uint32(len(b)), &b[0]}
	var out dataBlob
	var ok uintptr
	if decrypt {
		ok, _, _ = proc(crypt, "CryptUnprotectData").Call(ptr(&in), 0, 0, 0, 0, 1, ptr(&out))
	} else {
		ok, _, _ = proc(crypt, "CryptProtectData").Call(ptr(&in), w("FlowLink settings"), 0, 0, 0, 1, ptr(&out))
	}
	if ok == 0 || out.Data == nil {
		return nil, errors.New("Windows DPAPI failed")
	}
	defer proc(k, "LocalFree").Call(uintptr(unsafe.Pointer(out.Data)))
	return append([]byte(nil), unsafe.Slice(out.Data, int(out.Len))...), nil
}
func cfgPath() string {
	p, e := os.UserConfigDir()
	if e != nil {
		return ""
	}
	return filepath.Join(p, "FlowLink", "settings.dat")
}
func loadConfig() {
	p := cfgPath()
	if p == "" {
		return
	}
	b, e := os.ReadFile(p)
	if e != nil {
		return
	}
	b, e = protectBytes(b, true)
	if e != nil {
		return
	}
	var c config
	if json.Unmarshal(b, &c) != nil {
		return
	}
	cfg = c
	configLoaded = true
	if cfg.Side < 0 || cfg.Side > 1 {
		cfg.Side = 0
	}
	if cfg.Mode < 0 || cfg.Mode > 2 {
		cfg.Mode = 0
	}
	if cfg.Role < 0 || cfg.Role > 2 {
		cfg.Role = 0
	}
}
func saveConfig() {
	b, e := json.Marshal(cfg)
	if e != nil || string(b) == lastSaved {
		return
	}
	p := cfgPath()
	if p == "" {
		return
	}
	enc, e := protectBytes(b, false)
	if e != nil {
		describe("설정 암호화 실패")
		return
	}
	if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		return
	}
	tmp := p + ".tmp"
	if e = os.WriteFile(tmp, enc, 0600); e == nil {
		e = os.Rename(tmp, p)
	}
	if e == nil {
		lastSaved = string(b)
	} else {
		describe("설정 저장 실패")
	}
}
func receiverIdentity() (tls.Certificate, string, string, error) {
	if len(cfg.Cert) > 0 && len(cfg.Key) > 0 && len(cfg.Secret) == 48 {
		key, e := x509.ParsePKCS8PrivateKey(cfg.Key)
		if e == nil {
			h := sha256.Sum256(cfg.Cert)
			return tls.Certificate{Certificate: [][]byte{cfg.Cert}, PrivateKey: key}, hex.EncodeToString(h[:]), cfg.Secret, nil
		}
	}
	cert, pin, secret, e := certificate()
	if e != nil {
		return cert, pin, secret, e
	}
	key, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if e != nil {
		return cert, "", "", e
	}
	cfg.Cert = cert.Certificate[0]
	cfg.Key = key
	cfg.Secret = secret
	saveConfig()
	return cert, pin, secret, nil
}
func setStartup(on bool) bool {
	adv := syscall.NewLazyDLL("advapi32.dll")
	var h uintptr
	r, _, _ := proc(adv, "RegOpenKeyExW").Call(0x80000001, w(`Software\Microsoft\Windows\CurrentVersion\Run`), 0, 2, ptr(&h))
	if r != 0 {
		return false
	}
	defer proc(adv, "RegCloseKey").Call(h)
	if !on {
		r, _, _ = proc(adv, "RegDeleteValueW").Call(h, w("FlowLink"))
		return r == 0 || r == 2
	}
	exe, e := os.Executable()
	if e != nil {
		return false
	}
	s, _ := syscall.UTF16FromString(`"` + exe + `" --background`)
	r, _, _ = proc(adv, "RegSetValueExW").Call(h, w("FlowLink"), 0, 1, ptr(&s[0]), uintptr(len(s)*2))
	return r == 0
}
func backgroundStart() bool {
	for _, a := range os.Args[1:] {
		if strings.EqualFold(a, "--background") {
			return true
		}
	}
	return false
}
func rememberUI() {
	cfg.Side = side.Load()
	cfg.Mode = mode.Load()
	cfg.Clipboard = enabledClip.Load()
	saveConfig()
}
func restoreUI() {
	cbSelect(sideBox, int(cfg.Side))
	side.Store(cfg.Side)
	cbSelect(modeBox, int(cfg.Mode))
	mode.Store(cfg.Mode)
	policyRules.Store(switchRules{Blocked:cfg.Games,Allowed:cfg.AllowedApps})
	refreshPolicySummary()
	if !cfg.Clipboard {
		send.Call(clipBox, 0xf1, 0, 0)
		enabledClip.Store(false)
	}
	if cfg.Startup {
		send.Call(startBox, 0xf1, 1, 0)
	}
	if cfg.Code != "" {
		txt(codeBox, cfg.Code)
	}
	if !setStartup(cfg.Startup) {
		describe("자동 실행 등록 실패 · Windows 시작 앱 설정 확인")
	}
}
func saveAppRules(r switchRules) bool {
	cfg.Games=r.Blocked
	cfg.AllowedApps=r.Allowed
	policyRules.Store(r)
	saveConfig()
	b,e:=json.Marshal(cfg)
	return e==nil&&string(b)==lastSaved
}

func restoreConnection() {
	if cfg.Role == 2 {
		receiver(localAddress())
	} else if cfg.Role == 1 && cfg.Code != "" {
		controller(cfg.Code)
	}
}
