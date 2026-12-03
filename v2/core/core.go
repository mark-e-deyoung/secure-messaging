// Package core is a synthetic, payload-free state-machine prototype.
// It does not authenticate principals, encrypt data, or implement transport.
package core

import (
 "errors"
 "fmt"
 "sync"
)

type State string
const (
 Accepted State = "accepted"
 Sending State = "sending"
 Deferred State = "retry_deferred"
 Sent State = "transport_accepted"
 Acked State = "recipient_acknowledged"
 Completed State = "completed"
 Cancelled State = "cancelled"
 Failed State = "failed"
)
var (
 ErrConflict = errors.New("idempotency_conflict")
 ErrVersion = errors.New("version_conflict")
 ErrTransition = errors.New("invalid_transition")
 ErrDenied = errors.New("not_authorized")
 ErrInput = errors.New("invalid_command")
)
type Principal struct { ID string; Role string }
type Command struct {
 ID string `json:"id"`
 OpID string `json:"op_id"`
 Action string `json:"action"`
 Expected uint64 `json:"expected"`
}
type Record struct {
 ID string `json:"id"`
 State State `json:"state"`
 Version uint64 `json:"version"`
 Sender string `json:"sender"`
 Recipient string `json:"recipient"`
}
type Receipt struct {
 Command Command
 Result Record
}
type OperationKey struct { Principal, Operation string }

// Store must commit the result and idempotency receipt atomically, serialize
// competing updates (or report a retryable conflict), and publish neither on
// callback failure. Implementations may invoke decide more than once.
type Store interface {
 Apply(key OperationKey, cmd Command, decide func(Record, bool) (Record,error)) (Record,error)
 Read(id string) (Record,bool,error)
}
type Memory struct {
 mu sync.Mutex
 records map[string]Record
 receipts map[OperationKey]Receipt
}
func NewMemory() *Memory {
 return &Memory{records:make(map[string]Record), receipts:make(map[OperationKey]Receipt)}
}
func (m *Memory) Apply(key OperationKey, cmd Command, decide func(Record,bool)(Record,error)) (Record,error) {
 m.mu.Lock(); defer m.mu.Unlock()
 if receipt,ok:=m.receipts[key]; ok {
  if receipt.Command!=cmd { return Record{},ErrConflict }
  return receipt.Result,nil
 }
 current,ok:=m.records[cmd.ID]
 next,err:=decide(current,ok)
 if err!=nil { return Record{},err }
 m.records[cmd.ID]=next
 m.receipts[key]=Receipt{cmd,next}
 return next,nil
}
func (m *Memory) Read(id string)(Record,bool,error) {
 m.mu.Lock(); defer m.mu.Unlock()
 v,ok:=m.records[id]; return v,ok,nil
}
type Engine struct { Store Store }
func (e Engine) Apply(p Principal, cmd Command)(Record,error) {
 if e.Store==nil || !validID(p.ID)||cmd.Validate()!=nil { return Record{},ErrInput }
 // Fixture identities only: production must resolve authenticated principal,
 // scope, revocation, recipient and policy before any persistence or effects.
 expectedRole:=""
 expectedID:=""
 switch cmd.Action {
 case "submit","cancel": expectedRole,expectedID="sender","demo-sender"
 case "start","reclaim","defer","sent","fail": expectedRole,expectedID="worker","demo-worker"
 case "ack","complete": expectedRole,expectedID="recipient","demo-recipient"
 default: return Record{},ErrInput
 }
 if p.Role!=expectedRole || p.ID!=expectedID { return Record{},ErrDenied }
 if cmd.Action=="reclaim" { if _,ok:=e.Store.(interface{leaseBound()});!ok{return Record{},ErrDenied} }
 return e.Store.Apply(OperationKey{p.ID,cmd.OpID},cmd,func(r Record, exists bool)(Record,error){
  if !exists {
   if cmd.Action!="submit" {return Record{},ErrTransition}
   if cmd.Expected!=0 {return Record{},ErrVersion}
   return Record{ID:cmd.ID,State:Accepted,Version:1,Sender:p.ID,Recipient:"demo-recipient"},nil
  }
  if r.Version!=cmd.Expected || r.Version>=MaxVersion {return Record{},ErrVersion}
  var next State
  switch cmd.Action {
  case "start": if r.State==Accepted||r.State==Deferred {next=Sending}
  case "reclaim": if r.State==Sending {next=Sending}
  case "defer": if r.State==Sending {next=Deferred}
  case "sent": if r.State==Sending {next=Sent}
  case "ack": if r.State==Sent {next=Acked}
  case "complete": if r.State==Acked {next=Completed}
  case "cancel": if r.State==Accepted||r.State==Deferred {next=Cancelled}
  case "fail": if r.State==Sending {next=Failed}
  }
  if next=="" {return Record{},fmt.Errorf("%w: %s to %s",ErrTransition,r.State,cmd.Action)}
  r.State=next; r.Version++
  return r,nil
 })
}
