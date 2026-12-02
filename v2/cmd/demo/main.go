// Synthetic demo, not an authenticated or encrypted messaging service.
package main
import (
 "encoding/json"
 "flag"
 "fmt"
 "io"
 "log"
 "net/http"
 "os"
 "time"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)
func principal(action string) core.Principal {
 switch action {
 case "submit","cancel":return core.Principal{ID:"demo-sender",Role:"sender"}
 case "ack","complete":return core.Principal{ID:"demo-recipient",Role:"recipient"}
 default:return core.Principal{ID:"demo-worker",Role:"worker"}
 }
}
type request struct {
 Audience string `json:"audience"`
 Command core.Command `json:"command"`
}
func handler(e core.Engine) http.Handler {
 mux:=http.NewServeMux()
 mux.HandleFunc("GET /",func(w http.ResponseWriter,r *http.Request){
  if r.URL.Path!="/" {http.NotFound(w,r);return}
  w.Header().Set("Content-Type","text/html; charset=utf-8");w.Header().Set("Cache-Control","no-store")
  w.Header().Set("Content-Security-Policy","default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
  fmt.Fprint(w,page)
 })
 mux.HandleFunc("GET /state",func(w http.ResponseWriter,r *http.Request){
  rec,ok,err:=e.Store.Read("synthetic-demo");if err!=nil{http.Error(w,"state unavailable",503);return};if !ok{rec=core.Record{ID:"synthetic-demo"}}
  w.Header().Set("Content-Type","application/json");json.NewEncoder(w).Encode(rec)
 })
 mux.HandleFunc("POST /apply",func(w http.ResponseWriter,r *http.Request){
  // Local fixture only, no ambient credentials, external endpoint or real payload.
  if r.Host!="127.0.0.1:8765" {http.Error(w,"invalid demo host",403);return}
  if o:=r.Header.Get("Origin");o!=""&&o!="http://127.0.0.1:8765"{http.Error(w,"invalid demo origin",403);return}
  d:=json.NewDecoder(http.MaxBytesReader(w,r.Body,4096));d.DisallowUnknownFields()
  var q request
  if err:=d.Decode(&q);err!=nil {http.Error(w,"invalid JSON",400);return}
  if d.Decode(new(any))!=io.EOF{http.Error(w,"trailing input",400);return}
  if q.Command.ID!="synthetic-demo" || (q.Audience!="human"&&q.Audience!="automation"&&q.Audience!="actor"){http.Error(w,"fixture only",400);return}
  rec,err:=e.Apply(principal(q.Command.Action),q.Command)
  w.Header().Set("Content-Type","application/json")
  if err!=nil {w.WriteHeader(409);json.NewEncoder(w).Encode(map[string]string{"error":err.Error()});return}
  json.NewEncoder(w).Encode(rec)
 })
 return mux
}
func script(e core.Engine) error {
 enc:=json.NewEncoder(os.Stdout)
 for i,a:=range []string{"submit","start","defer","start","sent","ack","complete"}{
  c:=core.Command{ID:"synthetic-demo",OpID:fmt.Sprintf("step-%d",i),Action:a,Expected:uint64(i)}
  r,err:=e.Apply(principal(a),c);if err!=nil{return err}
  again,err:=e.Apply(principal(a),c);if err!=nil||again!=r{return fmt.Errorf("replay mismatch")}
  if err=enc.Encode(r);err!=nil{return err}
 }
 return nil
}
func main(){
 mode:=flag.String("mode","script","script or serve (localhost only)");flag.Parse()
 e:=core.Engine{Store:core.NewMemory()}
 switch *mode {
 case "script":if err:=script(e);err!=nil{log.Fatal(err)}
 case "serve":
  s:=&http.Server{Addr:"127.0.0.1:8765",Handler:handler(e),ReadHeaderTimeout:5*time.Second,ReadTimeout:10*time.Second,WriteTimeout:10*time.Second,IdleTimeout:30*time.Second,MaxHeaderBytes:8192}
  log.Print("synthetic demo only: http://127.0.0.1:8765");log.Fatal(s.ListenAndServe())
 default:log.Fatal("unknown mode")
 }
}
const page = `<!doctype html><meta charset="utf-8"><title>Secure Messaging V2 RDTE</title>
<style>body{font:16px system-ui;max-width:760px;margin:40px auto;padding:16px}button,select,input{font:inherit;padding:8px;margin:4px}pre{background:#eee;color:#222;padding:16px;white-space:pre-wrap}label{display:block}small{display:block}</style>
<h1>Secure Messaging V2 — State-machine demo</h1>
<p>Local synthetic fixture. No encryption, network transport, persistent storage, or real identity. All audiences share the same in-process record.</p>
<label>Audience <select id="aud"><option>human</option><option>automation</option><option>actor</option></select></label>
<label>Operation <select id="action"><option>submit</option><option>start</option><option>defer</option><option>sent</option><option>ack</option><option>complete</option><option>cancel</option><option>fail</option></select></label>
<label>Operation ID <input id="op" value="demo-operation-1"></label>
<label>Expected version <input id="version" type="number" min="0" value="0"></label>
<button id="apply">Apply</button><button id="refresh">Refresh current state</button><button id="new">New operation ID</button>
<small>Retry exactly the same request to see the same receipt. Change an existing operation ID's parameters to see a conflict.</small>
<h2>Current state</h2><pre id="state"></pre><h2>Operation response</h2><pre id="result"></pre>
<script>
const $=id=>document.getElementById(id);
async function refresh(){const r=await fetch('/state');const s=await r.json();$('state').textContent=JSON.stringify(s,null,2);$('version').value=s.version;}
$('refresh').onclick=refresh;
$('new').onclick=()=>{$('op').value=crypto.randomUUID()};
$('apply').onclick=async()=>{const r=await fetch('/apply',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({audience:$('aud').value,command:{id:'synthetic-demo',op_id:$('op').value,action:$('action').value,expected:Number($('version').value)}})});$('result').textContent=r.status+' '+await r.text()};
refresh();
</script>`
