package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type savedResult struct {
	State  string          `json:"state"`
	Result json.RawMessage `json:"result"`
}

func journalDir() (string, error) {
	p, e := credentialPathForJournal()
	if e != nil {
		return "", e
	}
	p = filepath.Join(p, "jobs-v03")
	e = os.MkdirAll(p, 0700)
	return p, e
}
func markJob(dir, id string) error {
	f, e := os.OpenFile(filepath.Join(dir, id+".started"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	e = f.Sync()
	ce := f.Close()
	if e != nil {
		return e
	}
	return ce
}
func readSaved(dir, id string) (savedResult, error) {
	var r savedResult
	b, e := os.ReadFile(filepath.Join(dir, id+".result"))
	if e != nil {
		return r, e
	}
	b, e = unsealJournal(b)
	if e != nil {
		return r, e
	}
	e = json.Unmarshal(b, &r)
	if e == nil && (r.State != "SUCCEEDED" && r.State != "FAILED" && r.State != "CANCELLED" || !json.Valid(r.Result)) {
		e = errors.New("invalid saved result")
	}
	return r, e
}
func saveResult(dir, id string, r savedResult) error {
	b, e := json.Marshal(r)
	if e != nil {
		return e
	}
	b, e = sealJournal(b)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, id+".tmp-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e != nil {
		f.Close()
		return e
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), filepath.Join(dir, id+".result"))
}
