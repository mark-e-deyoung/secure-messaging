package core

import (
 "context"
 "errors"
 "sync"
 "time"
)

// WriterQueue is a bounded, process-local RDTE admission candidate. It
// serializes trusted callbacks, not remote effects or independent processes.
// A callback MUST perform its authorization at execution time and use the
// existing transactional Store. Never submit arbitrary client code.
var ErrWriterBusy=errors.New("writer_queue_full")
var ErrWriterClosed=errors.New("writer_queue_closed")
type WriteResult struct {
 Record Record
 Err error
 Wait time.Duration
}
type writeJob struct{
 ctx context.Context
 run func()(Record,error)
 enqueued time.Time
 done chan WriteResult
}
type WriterQueue struct{
 mu sync.Mutex
 closed bool
 jobs chan writeJob
 done chan struct{}
}
func NewWriterQueue(capacity int)(*WriterQueue,error){
 if capacity<1||capacity>64{return nil,ErrInput}
 q:=&WriterQueue{jobs:make(chan writeJob,capacity),done:make(chan struct{})}
 go q.loop()
 return q,nil
}
func(q *WriterQueue)loop(){
 defer close(q.done)
 for job:=range q.jobs{
  wait:=time.Since(job.enqueued)
  if err:=job.ctx.Err();err!=nil{
   job.done<-WriteResult{Err:err,Wait:wait};continue
  }
  r,err:=job.run()
  job.done<-WriteResult{Record:r,Err:err,Wait:wait}
 }
}
// Do returns explicit backpressure before admission. Once admitted, the
// caller waits for the definitive local result, even if its context expires
// after execution starts. Cancellation before dispatch prevents execution.
// There is no automatic retry and no claim of durable in-memory queueing.
func(q *WriterQueue)Do(ctx context.Context,run func()(Record,error))WriteResult{
 if ctx==nil||run==nil{return WriteResult{Err:ErrInput}}
 if err:=ctx.Err();err!=nil{return WriteResult{Err:err}}
 job:=writeJob{ctx:ctx,run:run,enqueued:time.Now(),done:make(chan WriteResult,1)}
 q.mu.Lock()
 if q.closed{q.mu.Unlock();return WriteResult{Err:ErrWriterClosed}}
 select{
 case q.jobs<-job:q.mu.Unlock()
 default:q.mu.Unlock();return WriteResult{Err:ErrWriterBusy}
 }
 return <-job.done
}
// Pending reports waiting callbacks, excluding the active writer. This is
// observational only, not a reservation or guarantee of later capacity.
func(q *WriterQueue)Pending()int{return len(q.jobs)}

// Close drains accepted operations. Idempotent; no new work is accepted
// once closed. Do not invoke Close or recursively enqueue from a callback.
func(q *WriterQueue)Close(){
 q.mu.Lock()
 if !q.closed{q.closed=true;close(q.jobs)}
 q.mu.Unlock()
 <-q.done
}
