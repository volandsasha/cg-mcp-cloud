package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Deliberately not part of production run(): isolated loopback test only.
func TestGraphPollFixture47(t *testing.T) {
	base := os.Getenv("CG47_TEST_CONTROL")
	if base == "" {
		t.Skip("isolated Control fixture not configured")
	}
	if !strings.HasPrefix(base, "http://127.0.0.1:") {
		t.Fatal("fixture must be loopback")
	}
	root := os.Getenv("CG47_TEST_ROOT")
	workerRoot = root
	workerDCRoot = root
	workerHelper = filepath.Join(root, "agent", "worker_helper.mjs")
	workerPython = os.Getenv("CG47_TEST_PYTHON")
	if e := validateWorkerConfig(); e != nil {
		t.Fatal(e)
	}
	node := os.Getenv("CG47_TEST_NODE")
	if !filepath.IsAbs(node) {
		t.Fatal("explicit fixture node required")
	}
	p := &dcProcess{cmd: exec.Command(node)}
	p.cmd.Dir = root
	c := credentials{ID: os.Getenv("CG47_TEST_DEVICE"), Token: os.Getenv("CG47_TEST_TOKEN"), Protocol: 1}
	if !hexID(c.ID) || len(c.Token) < 40 {
		t.Fatal("invalid synthetic credentials")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	if e := newAPI(base).pollDC(ctx, c, p, os.Getenv("CG47_TEST_JOURNAL")); e != nil {
		t.Fatal(e)
	}
}
