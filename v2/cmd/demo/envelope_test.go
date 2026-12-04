package main

import (
 "encoding/json"
 "net/http/httptest"
 "strings"
 "testing"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// Synthetic-only outer envelope oracle; a rejected frame must have no effect.
func TestStrictOuterEnvelope(t *testing.T) {
 const cmd = `{"id":"synthetic-demo","op_id":"fixture-submit","action":"submit","expected":0}`
 const good = `{"audience":"human","command":`+cmd+`}`
 cases := []struct{name,body string; want int}{
  {"canonical",good,200},
  {"reordered",`{"command":`+cmd+`,"audience":"actor"}`,200},
  {"escaped-key",`{"\u0061udience":"human","command":`+cmd+`}`,200},
  {"duplicate-audience",`{"audience":"automation","audience":"human","command":`+cmd+`}`,400},
  {"duplicate-command",`{"audience":"human","command":`+cmd+`,"command":`+cmd+`}`,400},
  {"escaped-duplicate",`{"audience":"human","\u0061udience":"human","command":`+cmd+`}`,400},
  {"uppercase-audience",`{"Audience":"human","command":`+cmd+`}`,400},
  {"uppercase-command",`{"audience":"human","Command":`+cmd+`}`,400},
  {"unknown",`{"audience":"human","command":`+cmd+`,"identity":"fixture"}`,400},
  {"null-audience",`{"audience":null,"command":`+cmd+`}`,400},
  {"null-command",`{"audience":"human","command":null}`,400},
  {"missing-audience",`{"command":`+cmd+`}`,400},
  {"missing-command",`{"audience":"human"}`,400},
  {"bad-audience",`{"audience":"owner","command":`+cmd+`}`,400},
  {"nested-duplicate",strings.Replace(good,`"expected":0`,`"expected":0,"expected":0`,1),400},
  {"fractional",strings.Replace(good,`"expected":0`,`"expected":0.0`,1),400},
  {"trailing",good+` {}`,400},
  {"oversize",good+strings.Repeat(" ",4097),400},
  {"malformed-utf8",strings.Replace(good,"human","hu\xffman",1),400},
  {"not-object",`[]`,400},
 }
 for _,c:=range cases { t.Run(c.name,func(t *testing.T){
  store:=core.NewMemory(); h:=handler(core.Engine{Store:store})
  req:=httptest.NewRequest("POST","http://127.0.0.1:8765/apply",strings.NewReader(c.body))
  req.Header.Set("Content-Type","application/json")
  w:=httptest.NewRecorder();h.ServeHTTP(w,req)
  if w.Code!=c.want {t.Errorf("status %d want %d",w.Code,c.want)}
  r,ok,err:=store.Read("synthetic-demo");if err!=nil {t.Fatal(err)}
  if c.want==400 {if ok {t.Errorf("rejected envelope mutated store: %+v",r)};return}
  if !ok||r.State!=core.Accepted||r.Version!=1{t.Fatalf("valid frame: %+v %v",r,ok)}
  var receipt core.Record;if err=json.Unmarshal(w.Body.Bytes(),&receipt);err!=nil||receipt!=r{t.Fatalf("receipt %+v %v",receipt,err)}
 })}
}
