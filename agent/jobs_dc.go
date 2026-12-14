package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func failure(s string) savedResult {
	b, _ := json.Marshal(map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": s}}})
	return savedResult{"FAILED", b}
}
func (a api) deliver(ctx context.Context, c credentials, j job, r savedResult) error {
	path := "/v1/agent/jobs/" + j.ID
	body := map[string]any{"claim": j.Claim, "state": r.State}
	var reply map[string]any
	if len(r.Result) <= 32*1024 {
		body["result"] = map[string]any{"dc_result": r.Result}
	} else {
		if len(r.Result) > 64*1024*1024 {
			return errors.New("result exceeds storage limit; retained in local journal")
		}
		for seq, start := 0, 0; start < len(r.Result); seq, start = seq+1, start+48*1024 {
			end := start + 48*1024
			if end > len(r.Result) {
				end = len(r.Result)
			}
			if e := a.call(ctx, path+"/output", c.Token, map[string]any{"claim": j.Claim, "seq": seq, "stream": "event", "data_b64": base64.StdEncoding.EncodeToString(r.Result[start:end])}, &reply); e != nil {
				return e
			}
		}
		body["result"] = map[string]any{"chunked": true, "encoding": "MCP result JSON UTF-8", "bytes": len(r.Result)}
	}
	return a.call(ctx, path+"/finish", c.Token, body, &reply)
}
func (a api) handleDC(ctx context.Context, c credentials, j job, p *dcProcess, dir string) error {
	if !hexID(j.ID) || len(j.Claim) < 32 {
		return errors.New("invalid job")
	}
	if r, e := readSaved(dir, j.ID); e == nil {
		return a.deliver(ctx, c, j, r)
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	var r savedResult
	if j.State == "CANCEL_REQUESTED" {
		if _, e := os.Stat(filepath.Join(dir, j.ID+".started")); e == nil {
			r = failure("previous execution outcome unknown; cancellation not confirmed")
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		} else {
			r = savedResult{"CANCELLED", json.RawMessage(`{"reason":"cancelled before dispatch"}`)}
		}
	} else if j.State == "RUNNING" {
		// A previous start succeeded but no durable final result exists. Never repeat a potentially mutating operation.
		r = failure("previous execution outcome unknown; not automatically repeated")
	} else if isWorkerTool(j.Tool) && !workerAllowed(c, j.Tool) {
		r = failure("Worker capability not locally enabled and granted; no command started")
	} else if !isWorkerTool(j.Tool) && (!strings.HasPrefix(j.Tool, "dc.") || !enabledDC[strings.TrimPrefix(j.Tool, "dc.")]) {
		r = failure("tool not enabled")
	} else {
		if e := markJob(dir, j.ID); e != nil {
			if errors.Is(e, os.ErrExist) {
				r = failure("previous dispatch outcome unknown; not automatically repeated")
			} else {
				return e
			}
		} else {
			var reply map[string]any
			if e := a.call(ctx, "/v1/agent/jobs/"+j.ID+"/start", c.Token, map[string]any{"claim": j.Claim}, &reply); e != nil {
				return e
			}
			done := make(chan struct{})
			defer close(done)
			// Maintain device heartbeat while the original tool runs. Never dispatch a second job here.
			go func() {
				ticker := time.NewTicker(10 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-done:
						return
					case <-ctx.Done():
						return
					case <-ticker.C:
						var ignored pollResult
						_ = a.call(ctx, "/v1/agent/poll", c.Token, nil, &ignored)
					}
				}
			}()
			var raw json.RawMessage
			var e error
			if isWorkerTool(j.Tool) {
				raw, e = invokeWorker(ctx, c, j, p, dir)
			} else {
				raw, e = p.invoke(ctx, strings.TrimPrefix(j.Tool, "dc."), j.Args)
			}
			if e != nil {
				r = failure(e.Error())
			} else {
				var result struct {
					IsError bool `json:"isError"`
				}
				if json.Unmarshal(raw, &result) != nil {
					r = failure("invalid original MCP result")
				} else {
					state := "SUCCEEDED"
					if result.IsError {
						state = "FAILED"
					}
					r = savedResult{state, raw}
				}
			}
		}
	}
	if e := saveResult(dir, j.ID, r); e != nil {
		return fmt.Errorf("cannot persist result; will not repeat execution: %w", e)
	}
	return a.deliver(ctx, c, j, r)
}
func (a api) pollDC(ctx context.Context, c credentials, p *dcProcess, dir string) error {
	var q pollResult
	if e := a.call(ctx, "/v1/agent/poll", c.Token, nil, &q); e != nil {
		return e
	}
	// Only the authenticated polling response may supply current Worker grants.
	// An old server omitting tools disables Worker; ordinary DC remains unchanged.
	c.Tools = q.Tools
	jobs := q.Reconcile
	if q.New != nil {
		jobs = []job{*q.New}
	}
	for _, j := range jobs {
		if j.Tool == "agent.probe" {
			if e := a.handle(ctx, c, j); e != nil {
				return e
			}
		} else {
			if e := a.handleDC(ctx, c, j, p, dir); e != nil {
				return e
			}
		}
	}
	return nil
}
