package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"time"
)

const version = "0.3.3-stage33"
const endpoint = "https://mcp.example.invalid/agent"

type credentials struct {
	ID       string   `json:"device_id"`
	Token    string   `json:"device_token"`
	Tools    []string `json:"tools"`
	Protocol int      `json:"protocol"`
}
type job struct {
	ID    string         `json:"id"`
	Claim string         `json:"claim"`
	Tool  string         `json:"tool"`
	State string         `json:"state"`
	Args  map[string]any `json:"args"`
}
type pollResult struct {
	Tools     []string `json:"tools"`
	New       *job     `json:"new"`
	Reconcile []job    `json:"reconcile"`
}
type apiError int

func (e apiError) Error() string { return fmt.Sprintf("HTTP %d", int(e)) }

type api struct {
	base string
	http *http.Client
}

func newAPI(base string) api {
	return api{base, &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}
}
func (a api) call(ctx context.Context, path, token string, body any, out any) error {
	var b []byte
	var err error
	if body != nil {
		b, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, "POST", a.base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	r, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return apiError(r.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 512*1024+1))
	if err != nil {
		return err
	}
	if len(data) > 512*1024 {
		return errors.New("oversize response")
	}
	return json.Unmarshal(data, out)
}
func info() map[string]string {
	h, _ := os.Hostname()
	return map[string]string{"hostname": h, "os": runtime.GOOS, "arch": runtime.GOARCH, "client_version": version}
}
func (a api) pair(ctx context.Context, code string) (credentials, error) {
	var c credentials
	err := a.call(ctx, "/v1/pair", "", map[string]any{"code": code, "info": info()}, &c)
	if err != nil {
		return c, err
	}
	if c.Protocol != 1 || len(c.Token) < 40 || len(c.ID) != 32 {
		return c, errors.New("invalid pairing response")
	}
	return c, nil
}
func hexID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
func (a api) handle(ctx context.Context, c credentials, j job) error {
	if !hexID(j.ID) || len(j.Claim) < 32 {
		return errors.New("invalid job")
	}
	// Only a deterministic, read-only probe. Never run commands or access files.
	path := "/v1/agent/jobs/" + j.ID
	body := map[string]any{"claim": j.Claim}
	var result map[string]any
	state := "SUCCEEDED"
	data := map[string]any{"probe": "ok", "client_version": version}
	if j.State == "CANCEL_REQUESTED" {
		state = "CANCELLED"
		data = map[string]any{"reason": "cancelled before probe"}
	} else if j.Tool != "agent.probe" {
		state = "FAILED"
		data = map[string]any{"reason": "unsupported tool in probe build"}
	} else {
		if err := a.call(ctx, path+"/start", c.Token, body, &result); err != nil {
			return err
		}
	}
	body["state"] = state
	body["result"] = data
	return a.call(ctx, path+"/finish", c.Token, body, &result)
}
func (a api) poll(ctx context.Context, c credentials) error {
	var p pollResult
	if err := a.call(ctx, "/v1/agent/poll", c.Token, nil, &p); err != nil {
		return err
	}
	if p.New != nil {
		return a.handle(ctx, c, *p.New)
	}
	for _, j := range p.Reconcile {
		if err := a.handle(ctx, c, j); err != nil {
			return err
		}
	}
	return nil
}
func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	root := flag.String("dc-root", `C:\CG-DC-Original\runtime`, "Path to installed original Desktop Commander runtime")
	flag.StringVar(&workerHelper, "worker-helper", "", "Locally approved Worker adapter script (disabled by default)")
	flag.StringVar(&workerRoot, "worker-root", "", "Locally approved Worker application directory")
	flag.StringVar(&workerPython, "worker-python", "", "Locally approved Worker Python executable")
	flag.Parse()
	workerDCRoot = *root
	if err := validateWorkerConfig(); err != nil {
		return err
	}
	fmt.Println("CG Agent", version, "(original Desktop Commander)")
	fmt.Println("Server:", endpoint)
	release, err := lockClient()
	if err != nil {
		return err
	}
	defer release()
	a := newAPI(endpoint)
	c, err := loadCredentials()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot load saved credentials: %w", err)
	}
	if errors.Is(err, os.ErrNotExist) {
		fmt.Print("Paste one-time pairing code: ")
		s, e := bufio.NewReader(os.Stdin).ReadString('\n')
		if e != nil && len(s) == 0 {
			return e
		}
		c, err = a.pair(ctx, strings.TrimSpace(s))
		if err != nil {
			return fmt.Errorf("pairing failed: %w", err)
		}
		if err = saveCredentials(c); err != nil {
			return fmt.Errorf("registration succeeded, but storing credentials failed: %w", err)
		}
	}
	p, err := newDC(ctx, *root)
	if err != nil {
		return fmt.Errorf("Desktop Commander startup failed: %w", err)
	}
	defer p.Close()
	dir, err := journalDir()
	if err != nil {
		return err
	}
	fmt.Println("Original Desktop Commander 0.3.4 verified; 24 remote tools ready.")
	fmt.Println("Device ID:", c.ID)
	fmt.Println("Stop with Ctrl+C. Automatic reconnection enabled.")
	delay := time.Second
	online := false
	for ctx.Err() == nil {
		err = a.pollDC(ctx, c, p, dir)
		if err == nil {
			if !online {
				fmt.Println("Connected; heartbeat active.")
			}
			online = true
			delay = time.Second
		} else {
			if ctx.Err() != nil {
				break
			}
			if err == apiError(401) {
				return errors.New("device authorization rejected; ask administrator to check registration")
			}
			fmt.Println("Connection/job check failed:", err)
			online = false
			delay *= 2
			if delay > 15*time.Second {
				delay = 15 * time.Second
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
	}
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
