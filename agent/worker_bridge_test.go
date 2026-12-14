package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWorkerCapabilitySeparate(t *testing.T) {
	oldH, oldR, oldP := workerHelper, workerRoot, workerPython
	defer func() { workerHelper, workerRoot, workerPython = oldH, oldR, oldP }()
	c := credentials{Tools: []string{"dc.start_process", "worker.run", "worker.result"}}
	workerHelper, workerRoot, workerPython = "", "", ""
	if workerAllowed(c, "worker.run") {
		t.Fatal("enabled by default")
	}
	workerHelper, workerRoot, workerPython = "helper", "root", "python"
	if !workerAllowed(c, "worker.run") || !workerAllowed(c, "worker.result") {
		t.Fatal("grant not recognized")
	}
	for _, tools := range [][]string{{"dc.start_process"}, {"worker.run", "worker.result"}, {"dc.start_process", "worker.result"}} {
		if workerAllowed(credentials{Tools: tools}, "worker.result") {
			t.Fatal("result without complete permission")
		}
	}
	if workerAllowed(credentials{Tools: []string{"dc.start_process", "worker.run"}}, "worker.result") {
		t.Fatal("result not separately permitted")
	}
}

func TestWorkerJournalBinding(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("synthetic POSIX helper")
	}
	oldH, oldR, oldP, oldD := workerHelper, workerRoot, workerPython, workerDCRoot
	defer func() { workerHelper, workerRoot, workerPython, workerDCRoot = oldH, oldR, oldP, oldD }()
	dir := t.TempDir()
	workerHelper, workerRoot, workerPython, workerDCRoot = filepath.Join(dir, "helper"), dir, "/usr/bin/python3", dir
	// Shell used only as a synthetic local adapter in the test, not the production code.
	script := `#!/bin/sh
cat > "$2/seen"
printf '%s' '{"isError":false,"structuredContent":{"state":"SUCCEEDED","summary":"OK"}}'
`
	if e := os.WriteFile(workerHelper, []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	p := &dcProcess{cmd: exec.Command("/bin/sh")}
	p.cmd.Dir = dir
	c := credentials{Tools: []string{"dc.start_process", "worker.run", "worker.result"}}
	original, worker, query := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	j := job{ID: query, Tool: "worker.result", Args: map[string]any{"job_id": original}}
	if _, e := invokeWorker(context.Background(), c, j, p, dir); e == nil {
		t.Fatal("unknown original accepted")
	}
	r := savedResult{"SUCCEEDED", json.RawMessage(`{"structuredContent":{"admission_only":true,"cg_job_id":"` + original + `","worker_job_id":"` + worker + `"}}`)}
	if e := saveResult(dir, original, r); e != nil {
		t.Fatal(e)
	}
	if _, e := invokeWorker(context.Background(), c, j, p, dir); e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(filepath.Join(dir, "seen"))
	if e != nil {
		t.Fatal(e)
	}
	if string(data) != `{"worker_job_id":"`+worker+`"}` {
		t.Fatalf("incorrect lookup %s", data)
	}
}

func TestGraphGrantsSeparate47(t *testing.T) {
	oldH, oldR, oldP := workerHelper, workerRoot, workerPython
	defer func() { workerHelper, workerRoot, workerPython = oldH, oldR, oldP }()
	workerHelper, workerRoot, workerPython = "helper", "root", "python"
	legacy := credentials{Tools: []string{"dc.start_process", "worker.run", "worker.result"}}
	for _, tool := range []string{"worker.graph_lookup", "worker.graph_analyze", "worker.graph_result"} {
		if workerAllowed(legacy, tool) {
			t.Fatal("legacy grants enabled graph")
		}
	}
	graph := credentials{Tools: []string{"worker.graph_lookup", "worker.graph_analyze", "worker.graph_result"}}
	if !workerAllowed(graph, "worker.graph_lookup") || !workerAllowed(graph, "worker.graph_analyze") || !workerAllowed(graph, "worker.graph_result") {
		t.Fatal("graph grant rejected")
	}
	if workerAllowed(graph, "worker.run") {
		t.Fatal("graph grants enabled shell")
	}
	if workerAllowed(credentials{Tools: []string{"worker.graph_result"}}, "worker.graph_result") {
		t.Fatal("result without analysis grant")
	}
}
