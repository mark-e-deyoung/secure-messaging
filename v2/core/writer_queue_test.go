package core

import (
 "context"
 "errors"
 "sync/atomic"
 "testing"
 "time"
)

func waitQueued(t *testing.T,q *WriterQueue,n int){
 t.Helper()
 until:=time.Now().Add(2*time.Second)
 for len(q.jobs)!=n{
  if time.Now().After(until){t.Fatal("queue did not reach expected depth")}
  time.Sleep(time.Millisecond)
 }
}
func TestWriterQueueBackpressureCancelAndDrain(t *testing.T){
 q,err:=NewWriterQueue(1);if err!=nil{t.Fatal(err)}
 entered,release:=make(chan struct{}),make(chan struct{})
 first,second:=make(chan WriteResult,1),make(chan WriteResult,1)
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 var calls atomic.Int32
 go func(){first<-q.Do(ctx,func()(Record,error){calls.Add(1);close(entered);<-release;return Record{ID:"first",Version:1},nil})}()
 <-entered
 ctx2,cancel2:=context.WithCancel(context.Background());defer cancel2()
 go func(){second<-q.Do(ctx2,func()(Record,error){calls.Add(1);return Record{},nil})}()
 waitQueued(t,q,1)
 if got:=q.Do(context.Background(),func()(Record,error){calls.Add(1);return Record{},nil});!errors.Is(got.Err,ErrWriterBusy){t.Fatalf("backpressure %v",got.Err)}
 cancel2();cancel() // running operation must still return its definite receipt
 select{case <-first:t.Fatal("running operation returned early");default:}
 close(release)
 q.Close();q.Close()
 a,b:=<-first,<-second
 if a.Err!=nil||a.Record.ID!="first"||!errors.Is(b.Err,context.Canceled)||calls.Load()!=1{t.Fatalf("results %+v %+v calls %d",a,b,calls.Load())}
 if got:=q.Do(context.Background(),func()(Record,error){return Record{},nil});!errors.Is(got.Err,ErrWriterClosed){t.Fatalf("closed queue %v",got.Err)}
}
