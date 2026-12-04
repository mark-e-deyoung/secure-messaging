package core

import (
 "errors"
 "fmt"
 "testing"
)

// Independently enumerated fixture-only state/role/action oracle. No crypto,
// provider, lease, operational identity or persistent-store coverage implied.
func TestFixtureLifecycleMatrix(t *testing.T) {
 const id="matrix-fixture"
 s:=Principal{ID:"demo-sender",Role:"sender"}
 w:=Principal{ID:"demo-worker",Role:"worker"}
 r:=Principal{ID:"demo-recipient",Role:"recipient"}
 roles:=[]Principal{s,w,r,{ID:"imposter",Role:"worker"}}
 actions:=[]string{"submit","start","reclaim","defer","sent","ack","complete","cancel","fail"}
 authority:=map[string]Principal{"submit":s,"cancel":s,"start":w,"reclaim":w,"defer":w,"sent":w,"fail":w,"ack":r,"complete":r}
 type vertex struct{state State; path []string; edges map[string]State}
 vertices:=[]vertex{
  {"",nil,map[string]State{"submit":Accepted}},
  {Accepted,[]string{"submit"},map[string]State{"start":Sending,"cancel":Cancelled}},
  {Sending,[]string{"submit","start"},map[string]State{"defer":Deferred,"sent":Sent,"fail":Failed}},
  {Deferred,[]string{"submit","start","defer"},map[string]State{"start":Sending,"cancel":Cancelled}},
  {Sent,[]string{"submit","start","sent"},map[string]State{"ack":Acked}},
  {Acked,[]string{"submit","start","sent","ack"},map[string]State{"complete":Completed}},
  {Completed,[]string{"submit","start","sent","ack","complete"},nil},
  {Cancelled,[]string{"submit","cancel"},nil},
  {Failed,[]string{"submit","start","fail"},nil},
 }
 for _,v:=range vertices {for _,a:=range actions {for _,p:=range roles {
  t.Run(fmt.Sprintf("%s/%s/%s",v.state,a,p.ID),func(t *testing.T){
   store:=NewMemory(); e:=Engine{Store:store}
   for i,step:=range v.path {
    if _,err:=e.Apply(authority[step],Command{ID:id,OpID:fmt.Sprintf("setup-%d",i),Action:step,Expected:uint64(i)});err!=nil {t.Fatalf("setup %s: %v",step,err)}
   }
   before,exists,err:=store.Read(id);if err!=nil||exists!=(v.state!="")||before.State!=v.state{t.Fatalf("setup %+v %v %v",before,exists,err)}
   cmd:=Command{ID:id,OpID:"matrix-probe",Action:a,Expected:before.Version}
   target,edge:=v.edges[a]
   var wantErr error
   if p!=authority[a]||a=="reclaim"{wantErr=ErrDenied}else if !edge{wantErr=ErrTransition}
   got,err:=e.Apply(p,cmd)
   if wantErr!=nil {
    if !errors.Is(err,wantErr){t.Fatalf("expected %v got %+v %v",wantErr,got,err)}
    after,ok,err:=store.Read(id);if err!=nil||ok!=exists||after!=before{t.Fatalf("refusal changed state: %+v %v %v",after,ok,err)}
    if len(store.receipts)!=len(v.path){t.Fatal("refusal published receipt")}
    return
   }
   if err!=nil||got.State!=target||got.Version!=before.Version+1{t.Fatalf("edge %+v %v want %s",got,err,target)}
   if replay,err:=e.Apply(p,cmd);err!=nil||replay!=got{t.Fatalf("replay %+v %v",replay,err)}
   changed:=cmd;changed.Expected++
   if _,err:=e.Apply(p,changed);!errors.Is(err,ErrConflict){t.Fatalf("changed replay %v",err)}
   if len(store.receipts)!=len(v.path)+1{t.Fatal("unexpected receipt count")}
   after,ok,err:=store.Read(id);if err!=nil||!ok||after!=got{t.Fatalf("state/receipt mismatch %+v %v %v",after,ok,err)}
  })
 }}}
}
