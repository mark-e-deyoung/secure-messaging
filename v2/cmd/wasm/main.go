//go:build js && wasm
// Local standalone synthetic demo; same transition core, separate in-memory store.
package main
import (
 "encoding/json"
 "syscall/js"
 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)
func main(){
 e:=core.Engine{Store:core.NewMemory()}
 g:=js.Global()
 g.Set("secureMessagingDemoApply",js.FuncOf(func(_ js.Value,args []js.Value) any{
  if len(args)!=1||args[0].Type()!=js.TypeString||len(args[0].String())>4096{return "{\"error\":\"invalid input\"}"}
  var c core.Command
  if json.Unmarshal([]byte(args[0].String()),&c)!=nil||c.ID!="synthetic-demo"{return "{\"error\":\"fixture only\"}"}
  p:=core.Principal{ID:"demo-worker",Role:"worker"}
  switch c.Action{case "submit","cancel":p=core.Principal{ID:"demo-sender",Role:"sender"};case "ack","complete":p=core.Principal{ID:"demo-recipient",Role:"recipient"}}
  r,err:=e.Apply(p,c)
  if err!=nil{b,_:=json.Marshal(map[string]string{"error":err.Error()});return string(b)}
  b,_:=json.Marshal(r);return string(b)
 }))
 g.Set("secureMessagingDemoState",js.FuncOf(func(_ js.Value,_ []js.Value)any{r,ok,err:=e.Store.Read("synthetic-demo");if err!=nil{return "{\"error\":\"state unavailable\"}"};if !ok{r=core.Record{ID:"synthetic-demo"}};b,_:=json.Marshal(r);return string(b)}))
 select{}
}
