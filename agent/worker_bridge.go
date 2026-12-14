package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Empty by default. Only local startup configuration can enable this adapter.
var workerHelper, workerRoot, workerPython, workerDCRoot string

func hasTool(c credentials, tool string) bool {
	for _, t := range c.Tools {
		if t == tool {
			return true
		}
	}
	return false
}
func isGraphTool(tool string) bool {
	return tool == "worker.graph_lookup" || tool == "worker.graph_analyze" || tool == "worker.graph_result"
}
func isWorkerTool(tool string) bool {
	return tool == "worker.run" || tool == "worker.result" || isGraphTool(tool)
}
func workerAllowed(c credentials, tool string) bool {
	if isGraphTool(tool) {
		return workerHelper != "" && workerRoot != "" && workerPython != "" && hasTool(c, tool) &&
			(tool != "worker.graph_result" || hasTool(c, "worker.graph_analyze"))
	}

	return workerHelper != "" && workerRoot != "" && workerPython != "" &&
		hasTool(c, "dc.start_process") && hasTool(c, "worker.run") && hasTool(c, tool)
}
func validateWorkerConfig() error {
	if workerHelper == "" && workerRoot == "" && workerPython == "" {
		return nil
	}
	for _, p := range []string{workerHelper, workerRoot, workerPython, workerDCRoot} {
		if !filepath.IsAbs(p) {
			return errors.New("worker configuration requires absolute local paths")
		}
		if _, e := os.Stat(p); e != nil {
			return errors.New("worker configuration path not available")
		}
	}
	return nil
}
func invokeWorker(ctx context.Context, c credentials, j job, p *dcProcess, dir string) (json.RawMessage, error) {
	if !workerAllowed(c, j.Tool) {
		return nil, errors.New("Worker capability not locally enabled and granted; no command started")
	}
	op := "run"
	args := j.Args
	if j.Tool == "worker.result" || j.Tool == "worker.graph_result" {
		original, ok := j.Args["job_id"].(string)
		if !ok || !hexID(original) || len(j.Args) != 1 {
			return nil, errors.New("invalid original CG job id")
		}
		prior, e := readSaved(dir, original)
		if e != nil || prior.State != "SUCCEEDED" {
			return nil, errors.New("original Worker admission not available")
		}
		var result struct {
			Structured struct {
				Job       string `json:"cg_job_id"`
				Worker    string `json:"worker_job_id"`
				Admission bool   `json:"admission_only"`
				Kind      string `json:"kind"`
			} `json:"structuredContent"`
		}
		if json.Unmarshal(prior.Result, &result) != nil || !result.Structured.Admission || result.Structured.Job != original || !hexID(result.Structured.Worker) {
			return nil, errors.New("original job is not a verified Worker admission")
		}
		if j.Tool == "worker.graph_result" {
			if result.Structured.Kind != "graph_analyze" {
				return nil, errors.New("not a graph admission")
			}
			op = "graph_result"
		} else {
			if result.Structured.Kind != "" {
				return nil, errors.New("not an ordinary Worker admission")
			}
			op = "result"
		}
		args = map[string]any{"worker_job_id": result.Structured.Worker}
	} else if j.Tool == "worker.graph_lookup" {
		op = "graph_lookup"
	} else if j.Tool == "worker.graph_analyze" {
		op = "graph_analyze"
	} else if j.Tool != "worker.run" {
		return nil, errors.New("unknown Worker operation")
	}
	data, e := json.Marshal(args)
	if e != nil || len(data) > 65536 {
		return nil, errors.New("invalid Worker payload")
	}
	limit, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(limit, p.cmd.Path, workerHelper, workerDCRoot, workerRoot, workerPython, j.ID, op)
	cmd.Dir = p.cmd.Dir
	cmd.Stdin = bytes.NewReader(data)
	cmd.Stderr = io.Discard
	out, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, errors.New("Worker helper did not start")
	}
	b, e := io.ReadAll(io.LimitReader(out, 1024*1024+1))
	if e != nil || len(b) > 1024*1024 {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, errors.New("Worker reply incomplete; do not repeat execution")
	}
	if e = cmd.Wait(); e != nil || !json.Valid(b) {
		return nil, errors.New("Worker helper outcome unknown; do not repeat execution")
	}
	return json.RawMessage(b), nil
}
