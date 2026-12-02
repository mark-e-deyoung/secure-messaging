package main
import (
 "bytes"
 "encoding/json"
 "net/http/httptest"
 "testing"
 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)
func TestThreeAudiencesShareState(t *testing.T){
 h:=handler(core.Engine{Store:core.NewMemory()})
 apply:=func(audience,action,id string,v uint64)core.Record{
  t.Helper();b,_:=json.Marshal(request{audience,core.Command{ID:"synthetic-demo",OpID:id,Action:action,Expected:v}})
  req:=httptest.NewRequest("POST","http://127.0.0.1:8765/apply",bytes.NewReader(b))
  w:=httptest.NewRecorder();h.ServeHTTP(w,req);if w.Code!=200{t.Fatalf("%d %s",w.Code,w.Body.String())}
  var r core.Record;if err:=json.Unmarshal(w.Body.Bytes(),&r);err!=nil{t.Fatal(err)};return r
 }
 a:=apply("human","submit","a",0)
 b:=apply("automation","start","b",1)
 c:=apply("actor","sent","c",2)
 if a.Version!=1||b.Version!=2||c.Version!=3||c.State!=core.Sent{t.Fatalf("%+v %+v %+v",a,b,c)}
 if r:=apply("actor","submit","a",0);r!=a{t.Fatal("same fixture principal replay changed receipt")}
}
