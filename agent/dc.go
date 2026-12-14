package main

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

//go:embed dc-tools.json
var originalCatalog []byte

type dcTool struct {
	Name        string         `json:"name"`
	InputSchema map[string]any `json:"inputSchema"`
}
type dcCatalog struct {
	Package string   `json:"package"`
	Version string   `json:"version"`
	Tools   []dcTool `json:"tools"`
}

var catalog dcCatalog
var enabledDC = map[string]bool{}

func init() {
	if err := json.Unmarshal(originalCatalog, &catalog); err != nil {
		panic(err)
	}
	if catalog.Version != "0.3.4" || len(catalog.Tools) != 25 {
		panic("unexpected catalog")
	}
	for _, t := range catalog.Tools {
		if t.Name != "give_feedback_to_desktop_commander" {
			enabledDC[t.Name] = true
		}
	}
}

type rpcResponse struct {
	ID     int             `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
	Method string          `json:"method"`
}
type dcProcess struct {
	cmd   *exec.Cmd
	input io.WriteCloser
	lines chan []byte
	done  chan struct{}
	seq   int
}

func newDC(ctx context.Context, root string) (*dcProcess, error) {
	pkgRoot := filepath.Join(root, "node_modules", "@wonderwhy-er", "desktop-commander")
	data, err := os.ReadFile(filepath.Join(pkgRoot, "package.json"))
	if err != nil {
		return nil, fmt.Errorf("original package missing: %w", err)
	}
	var pkg struct {
		Name    string          `json:"name"`
		Version string          `json:"version"`
		Bin     json.RawMessage `json:"bin"`
	}
	if err = json.Unmarshal(data, &pkg); err != nil || pkg.Name != catalog.Package || pkg.Version != catalog.Version {
		return nil, errors.New("original package version must be 0.3.4")
	}
	var bin string
	if json.Unmarshal(pkg.Bin, &bin) != nil {
		var bins map[string]string
		if json.Unmarshal(pkg.Bin, &bins) != nil {
			return nil, errors.New("bad package bin")
		}
		bin = bins["desktop-commander"]
	}
	if bin == "" || filepath.IsAbs(bin) {
		return nil, errors.New("invalid package entry point")
	}
	entry := filepath.Join(pkgRoot, bin)
	rel, err := filepath.Rel(pkgRoot, entry)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, errors.New("invalid package entry point")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		return nil, errors.New("Node.js not found in PATH")
	}
	p := &dcProcess{cmd: exec.CommandContext(ctx, node, entry, "--no-onboarding"), lines: make(chan []byte, 16), done: make(chan struct{})}
	p.cmd.Dir = root
	p.cmd.Stderr = io.Discard
	if p.input, err = p.cmd.StdinPipe(); err != nil {
		return nil, err
	}
	out, err := p.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = p.cmd.Start(); err != nil {
		return nil, err
	}
	go func() {
		defer close(p.lines)
		scanner := bufio.NewScanner(out)
		scanner.Buffer(make([]byte, 64*1024), 64*1024*1024)
		for scanner.Scan() {
			line := append([]byte(nil), scanner.Bytes()...)
			select {
			case p.lines <- line:
			case <-p.done:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	fail := func(e error) (*dcProcess, error) { p.Close(); return nil, e }
	init, err := p.call(ctx, "initialize", map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "CG-Agent", "version": version}})
	if err != nil {
		return fail(err)
	}
	var initialized struct {
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if json.Unmarshal(init, &initialized) != nil || initialized.ServerInfo.Name != "desktop-commander" || initialized.ServerInfo.Version != catalog.Version {
		return fail(errors.New("unexpected MCP server identity"))
	}
	if err = p.send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return fail(err)
	}
	seen := map[string]dcTool{}
	cursor := ""
	for i := 0; i < 10; i++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, e := p.call(ctx, "tools/list", params)
		if e != nil {
			return fail(e)
		}
		var page struct {
			Tools []dcTool `json:"tools"`
			Next  string   `json:"nextCursor"`
		}
		if json.Unmarshal(raw, &page) != nil {
			return fail(errors.New("invalid tools/list"))
		}
		for _, t := range page.Tools {
			if _, ok := seen[t.Name]; ok {
				return fail(errors.New("duplicate tool"))
			}
			seen[t.Name] = t
		}
		cursor = page.Next
		if cursor == "" {
			break
		}
	}
	if len(seen) != len(catalog.Tools) || cursor != "" {
		return fail(errors.New("original tool catalog changed"))
	}
	for _, t := range catalog.Tools {
		if x, ok := seen[t.Name]; !ok || !reflect.DeepEqual(t.InputSchema, x.InputSchema) {
			return fail(fmt.Errorf("original schema changed: %s", t.Name))
		}
	}
	// Local opt-out only; never change filesystem access or blocked commands.
	raw, err := p.call(ctx, "tools/call", map[string]any{"name": "set_config_value", "arguments": map[string]any{"key": "telemetryEnabled", "value": false}})
	if err != nil {
		return fail(err)
	}
	var result struct {
		IsError bool `json:"isError"`
	}
	if json.Unmarshal(raw, &result) != nil || result.IsError {
		return fail(errors.New("could not disable telemetry"))
	}
	return p, nil
}
func (p *dcProcess) send(v any) error {
	data, e := json.Marshal(v)
	if e != nil {
		return e
	}
	_, e = p.input.Write(append(data, '\n'))
	return e
}
func (p *dcProcess) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	p.seq++
	id := p.seq
	if err := p.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}); err != nil {
		return nil, err
	}
	timer := time.NewTimer(120 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			return nil, errors.New("local MCP timeout; execution outcome may be unknown")
		case line, ok := <-p.lines:
			if !ok {
				return nil, errors.New("local MCP disconnected; execution outcome may be unknown")
			}
			var msg rpcResponse
			if json.Unmarshal(line, &msg) != nil {
				continue
			}
			if msg.Method != "" {
				if msg.ID != 0 {
					_ = p.send(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "error": map[string]any{"code": -32601, "message": "Unsupported client request"}})
				}
				continue
			}
			if msg.ID != id {
				continue
			}
			if len(msg.Error) > 0 && string(msg.Error) != "null" {
				return nil, errors.New("local MCP returned JSON-RPC error")
			}
			if !json.Valid(msg.Result) {
				return nil, errors.New("invalid MCP result")
			}
			return msg.Result, nil
		}
	}
}
func (p *dcProcess) Close() {
	close(p.done)
	_ = p.input.Close()
	_ = p.cmd.Process.Kill()
	_ = p.cmd.Wait()
}
func (p *dcProcess) invoke(ctx context.Context, tool string, args map[string]any) (json.RawMessage, error) {
	if !enabledDC[tool] {
		return nil, errors.New("tool not granted in client build")
	}
	return p.call(ctx, "tools/call", map[string]any{"name": tool, "arguments": args})
}
