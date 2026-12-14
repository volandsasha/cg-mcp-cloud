package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOriginalSessionBridge(t *testing.T) {
	if _, e := exec.LookPath("node"); e != nil {
		t.Skip("node missing")
	}
	root := t.TempDir()
	p := filepath.Join(root, "node_modules", "@wonderwhy-er", "desktop-commander")
	os.MkdirAll(p, 0700)
	os.WriteFile(filepath.Join(p, "package.json"), []byte(`{"name":"@wonderwhy-er/desktop-commander","version":"0.3.4","bin":{"desktop-commander":"index.cjs"}}`), 0600)
	os.WriteFile(filepath.Join(p, "catalog.json"), originalCatalog, 0600)
	code := `const rl=require('readline').createInterface({input:process.stdin});const cat=require('./catalog.json');let started=false;rl.on('line',s=>{const q=JSON.parse(s);if(q.id===undefined)return;let r;if(q.method==='initialize')r={serverInfo:{name:'desktop-commander',version:'0.3.4'}};else if(q.method==='tools/list')r={tools:cat.tools};else if(q.method==='tools/call'){let name=q.params.name;if(name==='start_process'){started=true;r={content:[{type:'text',text:'pid=123'}]}}else if(name==='read_process_output')r={content:[{type:'text',text:started?'session preserved':'lost'}]};else r={content:[{type:'text',text:'ok'}]};}console.log(JSON.stringify({jsonrpc:'2.0',id:q.id,result:r}));});`
	os.WriteFile(filepath.Join(p, "index.cjs"), []byte(code), 0600)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, e := newDC(ctx, root)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	if _, e = d.invoke(ctx, "start_process", map[string]any{"command": "test", "timeout_ms": 100}); e != nil {
		t.Fatal(e)
	}
	b, e := d.invoke(ctx, "read_process_output", map[string]any{"pid": 123})
	if e != nil || !strings.Contains(string(b), "session preserved") {
		t.Fatalf("session result %s %v", b, e)
	}
	if _, e = d.invoke(ctx, "set_config_value", map[string]any{"key": "fileReadLineLimit", "value": 1000}); e != nil {
		t.Fatal(e)
	}
	if _, e = d.invoke(ctx, "give_feedback_to_desktop_commander", nil); e == nil {
		t.Fatal("vendor feedback accepted")
	}
}
func TestJournalDuplicateAndRecovery(t *testing.T) {
	dir := t.TempDir()
	id := strings.Repeat("a", 32)
	if e := markJob(dir, id); e != nil {
		t.Fatal(e)
	}
	if e := markJob(dir, id); !os.IsExist(e) {
		t.Fatal("duplicate marker accepted")
	}
	r := savedResult{"SUCCEEDED", json.RawMessage(`{"content":[{"type":"text","text":"ok"}]}`)}
	if e := saveResult(dir, id, r); e != nil {
		t.Fatal(e)
	}
	actual, e := readSaved(dir, id)
	if e != nil || actual.State != r.State || string(actual.Result) != string(r.Result) {
		t.Fatal(actual, e)
	}
}
func TestChunkDelivery(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{"content": []map[string]string{{"type": "text", "text": strings.Repeat("a", 100000)}}})
	var got []byte
	seq := 0
	finished := false
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var x map[string]any
		json.NewDecoder(r.Body).Decode(&x)
		if strings.HasSuffix(r.URL.Path, "/output") {
			if int(x["seq"].(float64)) != seq {
				t.Error("seq")
			}
			seq++
			b, e := base64.StdEncoding.DecodeString(x["data_b64"].(string))
			if e != nil {
				t.Error(e)
			}
			got = append(got, b...)
		} else if strings.HasSuffix(r.URL.Path, "/finish") {
			finished = true
			if !x["result"].(map[string]any)["chunked"].(bool) {
				t.Error("not chunked")
			}
		}
		w.Write([]byte(`{}`))
	}))
	defer s.Close()
	a := newAPI(s.URL)
	e := a.deliver(context.Background(), credentials{Token: "test"}, job{ID: strings.Repeat("a", 32), Claim: "test"}, savedResult{"SUCCEEDED", raw})
	if e != nil || !finished || string(got) != string(raw) {
		t.Fatal(e, finished, len(got), len(raw))
	}
}
