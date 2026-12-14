package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

type blob struct {
	Size uint32
	Data *byte
}

var crypt = syscall.NewLazyDLL("crypt32.dll")
var protect = crypt.NewProc("CryptProtectData")
var unprotect = crypt.NewProc("CryptUnprotectData")

func dpapi(data []byte, encrypt bool) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty DPAPI input")
	}
	in := blob{uint32(len(data)), &data[0]}
	var out blob
	proc := unprotect
	if encrypt {
		proc = protect
	}
	r, _, e := proc.Call(uintptr(unsafe.Pointer(&in)), 0, 0, 0, 0, 1, uintptr(unsafe.Pointer(&out)))
	runtime.KeepAlive(data)
	if r == 0 {
		return nil, e
	}
	defer syscall.LocalFree(syscall.Handle(uintptr(unsafe.Pointer(out.Data))))
	return append([]byte(nil), unsafe.Slice(out.Data, int(out.Size))...), nil
}
func credentialPath() (string, error) {
	p := os.Getenv("LOCALAPPDATA")
	if p == "" {
		return "", errors.New("LOCALAPPDATA missing")
	}
	return filepath.Join(p, "CG-Agent-Probe", "credentials.dpapi"), nil
}
func loadCredentials() (credentials, error) {
	var c credentials
	p, e := credentialPath()
	if e != nil {
		return c, e
	}
	b, e := os.ReadFile(p)
	if e != nil {
		return c, e
	}
	b, e = dpapi(b, false)
	if e != nil {
		return c, e
	}
	e = json.Unmarshal(b, &c)
	if e == nil && (!hexID(c.ID) || len(c.Token) < 40 || c.Protocol != 1) {
		e = errors.New("invalid stored credentials")
	}
	return c, e
}
func saveCredentials(c credentials) error {
	p, e := credentialPath()
	if e != nil {
		return e
	}
	b, e := json.Marshal(c)
	if e != nil {
		return e
	}
	b, e = dpapi(b, true)
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		return e
	}
	f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	return ce
}

func credentialPathForJournal() (string, error) { p, e := credentialPath(); return filepath.Dir(p), e }
func sealJournal(b []byte) ([]byte, error)      { return dpapi(b, true) }
func unsealJournal(b []byte) ([]byte, error)    { return dpapi(b, false) }

func lockClient() (func(), error) {
	p, e := credentialPath()
	if e != nil {
		return nil, e
	}
	if e = os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		return nil, e
	}
	name, e := syscall.UTF16PtrFromString(filepath.Join(filepath.Dir(p), "agent-v03.lock"))
	if e != nil {
		return nil, e
	}
	h, e := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if e != nil {
		return nil, errors.New("another CG Agent 0.3 may already be running")
	}
	return func() { _ = syscall.CloseHandle(h) }, nil
}
