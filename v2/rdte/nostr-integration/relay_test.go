package transportintegration

import (
 "bytes"
 "context"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "sync"
 "testing"
 "time"

 "fiatjaf.com/nostr"
 "fiatjaf.com/nostr/nip44"
 "fiatjaf.com/nostr/nip59"
 "github.com/coder/websocket"
)

// Bounded NIP-01 subset, for testing local relay store-and-forward behavior.
// It is NOT a production relay, has no ACL or live subscriptions, and reveals
// public event tags. Only ciphertext gift wraps and synthetic inputs allowed.
type relayFixture struct {
 mu sync.Mutex
 path string
 events map[string]json.RawMessage
}
func openRelay(t *testing.T,path string)*relayFixture{
 t.Helper()
 r:=&relayFixture{path:path,events:map[string]json.RawMessage{}}
 raw,err:=os.ReadFile(path)
 if os.IsNotExist(err){return r}
 must(t,err);must(t,json.Unmarshal(raw,&r.events));return r
}
func eventID(raw []byte)string{
 var id struct{ID string `json:"id"`}
 if json.Unmarshal(raw,&id)!=nil{return ""};return id.ID
}
func (r *relayFixture)publish(raw json.RawMessage)(string,bool){
 id:=eventID(raw);var ev nostr.Event
 if id==""||len(raw)>128*1024||json.Unmarshal(raw,&ev)!=nil{return id,false}
 copyEvent:=ev;copyEvent.SetID()
 if ev.Kind!=1059||copyEvent.ID!=ev.ID||!ev.VerifySignature(){return id,false}
 r.mu.Lock();defer r.mu.Unlock()
 if prior,ok:=r.events[id];ok{return id,bytes.Equal(prior,raw)}
 if len(r.events)>=16{return id,false}
 next:=make(map[string]json.RawMessage,len(r.events)+1)
 for k,v:=range r.events{next[k]=v}
 next[id]=append(json.RawMessage(nil),raw...)
 data,err:=json.Marshal(next);if err!=nil{return id,false}
 if err=os.WriteFile(r.path+".tmp",data,0600);err!=nil{return id,false}
 if err=os.Rename(r.path+".tmp",r.path);err!=nil{return id,false}
 r.events=next;return id,true
}
func (r *relayFixture)query(recipient string)[]json.RawMessage{
 r.mu.Lock();defer r.mu.Unlock()
 var found []json.RawMessage
 for _,raw:=range r.events{
  var e nostr.Event
  if json.Unmarshal(raw,&e)!=nil{continue}
  for _,tag:=range e.Tags{if len(tag)>=2&&tag[0]=="p"&&tag[1]==recipient{found=append(found,raw);break}}
 }
 return found
}
func (r *relayFixture)ServeHTTP(w http.ResponseWriter,req *http.Request){
 c,err:=websocket.Accept(w,req,nil);if err!=nil{return}
 defer c.CloseNow()
 c.SetReadLimit(128*1024)
 ctx,cancel:=context.WithTimeout(req.Context(),10*time.Second);defer cancel()
 send:=func(values ...any)error{b,e:=json.Marshal(values);if e!=nil{return e};return c.Write(ctx,websocket.MessageText,b)}
 for{
  typ,b,err:=c.Read(ctx);if err!=nil{return}
  var a []json.RawMessage
  var op string
  if typ!=websocket.MessageText||json.Unmarshal(b,&a)!=nil||len(a)<2||json.Unmarshal(a[0],&op)!=nil{return}
  switch op{
  case "EVENT":
   if len(a)!=2{return}
   id,ok:=r.publish(a[1]);msg:="";if !ok{msg="invalid: fixture event"}
   if send("OK",id,ok,msg)!=nil{return}
  case "REQ":
   if len(a)!=3{return}
   var sub string;var filter struct{Kinds []int `json:"kinds"`;Recipient []string `json:"#p"`}
   if json.Unmarshal(a[1],&sub)!=nil||len(sub)>64||json.Unmarshal(a[2],&filter)!=nil||
    len(filter.Kinds)!=1||filter.Kinds[0]!=1059||len(filter.Recipient)!=1{return}
   for _,e:=range r.query(filter.Recipient[0]){if send("EVENT",sub,e)!=nil{return}}
   if send("EOSE",sub)!=nil{return}
  case "CLOSE":
   return
  default:return
  }
 }
}
type relayClient struct{c *websocket.Conn;ctx context.Context}
func connectRelay(t *testing.T,s *httptest.Server)relayClient{
 t.Helper()
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);t.Cleanup(cancel)
 u:="ws"+strings.TrimPrefix(s.URL,"http")
 c,_,err:=websocket.Dial(ctx,u,&websocket.DialOptions{HTTPClient:&http.Client{Transport:&http.Transport{Proxy:nil}}})
 must(t,err);t.Cleanup(func(){c.CloseNow()});c.SetReadLimit(128*1024)
 return relayClient{c,ctx}
}
func(c relayClient)send(t *testing.T,a ...any){
 t.Helper();b,err:=json.Marshal(a);must(t,err);must(t,c.c.Write(c.ctx,websocket.MessageText,b))
}
func(c relayClient)read(t *testing.T)[]json.RawMessage{
 t.Helper();_,b,err:=c.c.Read(c.ctx);must(t,err)
 var a []json.RawMessage;must(t,json.Unmarshal(b,&a));if len(a)<2{t.Fatal("invalid fixture response")};return a
}
func publishRelay(t *testing.T,c relayClient,event nostr.Event,want bool){
 t.Helper();raw,err:=json.Marshal(event);must(t,err)
 c.send(t,"EVENT",json.RawMessage(raw));a:=c.read(t)
 if len(a)!=4||string(a[0])!="\"OK\""{t.Fatal("missing relay OK")}
 var ok bool;must(t,json.Unmarshal(a[2],&ok));if ok!=want{t.Fatalf("relay admission=%v want=%v",ok,want)}
}
func queryRelay(t *testing.T,c relayClient,recipient nostr.PubKey)[]nostr.Event{
 t.Helper();c.send(t,"REQ","fixture-sub",map[string]any{"kinds":[]int{1059},"#p":[]string{recipient.Hex()}})
 var out []nostr.Event
 for i:=0;i<=16;i++{
  a:=c.read(t);if string(a[0])=="\"EOSE\""{return out}
  if len(a)!=3||string(a[0])!="\"EVENT\""{t.Fatal("unexpected relay response")}
  var ev nostr.Event;must(t,json.Unmarshal(a[2],&ev));out=append(out,ev)
 }
 t.Fatal("too many fixture events");return nil
}
func wrapFixture(t *testing.T,from,to nostr.SecretKey,content string)nostr.Event{
 t.Helper()
 key,err:=nip44.GenerateConversationKey(to.Public(),from);must(t,err)
 rumor:=nostr.Event{Kind:14,PubKey:from.Public(),CreatedAt:nostr.Timestamp(time.Now().Unix()),Tags:nostr.Tags{{"p",to.Public().Hex()}},Content:content}
 rumor.SetID()
 wrapped,err:=nip59.GiftWrap(rumor,to.Public(),func(s string)(string,error){return nip44.Encrypt(s,key)},func(e *nostr.Event)error{return e.Sign(from)},nil)
 must(t,err);return wrapped
}
func TestLocalNostrRelayRestartAndReceipt(t *testing.T){
 path:=filepath.Join(t.TempDir(),"events.json")
 sender,recipient,outsider:=nostr.Generate(),nostr.Generate(),nostr.Generate()
 plain:="synthetic-offline-message-marker"
 wrap:=wrapFixture(t,sender,recipient,plain)
 relay:=openRelay(t,path)
 server:=httptest.NewServer(relay);defer server.Close()
 a:=connectRelay(t,server)
 publishRelay(t,a,wrap,true)
 publishRelay(t,a,wrap,true)
 bad:=wrap;bad.Content+="X";publishRelay(t,a,bad,false)
 a.c.CloseNow();server.Close()
 // Recipient was offline for publication; restart relay from the same
 // bounded on-disk fixture. This is orderly restart, not power-loss proof.
 relay=openRelay(t,path);server2:=httptest.NewServer(relay);defer server2.Close()
 b:=connectRelay(t,server2)
 events:=queryRelay(t,b,recipient.Public());if len(events)!=1{t.Fatalf("dedup count=%d",len(events))}
 decoded,err:=checkedUnwrap(events[0],recipient,sender.Public());must(t,err)
 if decoded.Content!=plain{t.Fatal("offline receive mismatch")}
 if _,err=checkedUnwrap(events[0],outsider,sender.Public());err==nil{t.Fatal("outsider decrypted")}
 if got:=queryRelay(t,b,outsider.Public());len(got)!=0{t.Fatal("wrong recipient filter matched")}
 // A relay OK is not a recipient receipt. Send a distinct encrypted
 // application receipt bound to the exact received outer event ID.
 encoded,err:=json.Marshal(events[0]);must(t,err)
 receiptText:="fixture-receipt:"+eventID(encoded)
 ack:=wrapFixture(t,recipient,sender,receiptText)
 publishRelay(t,b,ack,true)
 a2:=connectRelay(t,server2)
 got:=queryRelay(t,a2,sender.Public());if len(got)!=1{t.Fatal("recipient receipt missing")}
 proof,err:=checkedUnwrap(got[0],sender,recipient.Public());must(t,err)
 if proof.Content!=receiptText{t.Fatal("recipient receipt mismatch")}
 raw,err:=os.ReadFile(path);must(t,err)
 if bytes.Contains(raw,[]byte(plain))||bytes.Contains(raw,[]byte(receiptText)){t.Fatal("plaintext marker stored in relay")}
 t.Log("actual local WebSocket relay publication, dedup, offline restart, encrypted receipt and tamper rejection PASS")
}
