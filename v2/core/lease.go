package core

import (
 "context"
 "database/sql"
 "encoding/json"
 "errors"
 "time"
)

// Leases fence local state transitions, not remote effects. Providers still
// need stable idempotency keys and explicit ambiguous-outcome reconciliation.
// Owner is a trusted service identity (e.g. hash of an authenticated grant),
// NOT a credential or a value that clients may self-assert.
var ErrLease=errors.New("lease_conflict_or_expired")
const maxLeaseSeconds int64=60
type LeaseRequest struct {
 Owner string
 Fence uint64
 Until int64
}
type WorkerLease struct {
 Owner string
 Fence uint64
 Expires int64
}
type leaseInput struct { Request LeaseRequest; Now int64; Initial *ProviderEffect }
type leasedStore struct{ store *SQLite; cmd Command; input leaseInput; acceptance []byte }
func(*leasedStore)leaseBound(){}
func workerAction(action string)bool{
 switch action{case "start","reclaim","defer","sent","fail":return true}
 return false
}
func claimAction(action string)bool{return action=="start"||action=="reclaim"}

// BindFixtureLease is only for a trusted, authenticated outer service. The
// caller supplies its trusted clock, not a remotely supplied timestamp.
// Do not expose this adapter or Store.Apply as an untrusted client API.
func(s *SQLite)BindFixtureLease(cmd Command,request LeaseRequest,now time.Time)(Store,error){
 if cmd.Validate()!=nil||!workerAction(cmd.Action)||!validID(request.Owner)||now.IsZero()||now.Unix()<=0{return nil,ErrInput}
 if claimAction(cmd.Action){
  if request.Fence!=0||request.Until<=now.Unix()||request.Until-now.Unix()>maxLeaseSeconds{return nil,ErrInput}
 }else if request.Fence==0||request.Fence!=cmd.Expected||request.Until!=0{return nil,ErrInput}
 return &leasedStore{store:s,cmd:cmd,input:leaseInput{Request:request,Now:now.Unix()}},nil
}
// BindFixtureInitialReclaim adds exact initial-effect admission to the
// existing canonical expired-lease transition. Trusted service only.
// The journal is re-read under the same writer reservation as the claim.
func(s *SQLite)BindFixtureInitialReclaim(cmd Command,request LeaseRequest,now time.Time,expected ProviderEffect)(Store,error){
 if s.trust==nil||cmd.Action!="reclaim"||expected.Message!=cmd.ID||!validInitialReclaimEffect(expected,now){return nil,ErrEffect}
 store,err:=s.BindFixtureLease(cmd,request,now)
 if err!=nil{return nil,err}
 bound:=store.(*leasedStore)
 bound.input.Initial=&expected
 return bound,nil
}
func validInitialReclaimEffect(e ProviderEffect,now time.Time)bool{
 if !validEffect(e)||e.WireMode!=WireNativeMatrix||e.MediaMode!=MediaMatrixPreallocated{return false}
 switch e.Stage{
 case EffectIntent,EffectMediaReady:return true
 case EffectMediaReserved:return !now.IsZero()&&now.UnixMilli()<e.AllocationExpiresMS
 default:return false
 }
}
func checkInitialReclaim(ctx context.Context,tx *sql.Tx,id string,in leaseInput,now time.Time)error{
 if in.Initial==nil{return nil}
 e,ok,err:=readEffect(ctx,tx,id)
 if err!=nil{return err}
 if !ok||e!=*in.Initial||!validInitialReclaimEffect(e,now){return ErrEffect}
 raw,ok,err:=readBound(ctx,tx,id,BoundSealed)
 if err!=nil{return err}
 if !ok||shaHex(raw)!=e.PacketSHA256{return ErrEffect}
 return nil
}
func(l *leasedStore)Read(id string)(Record,bool,error){return l.store.Read(id)}
func(l *leasedStore)Apply(key OperationKey,cmd Command,decide func(Record,bool)(Record,error))(Record,error){
 if cmd!=l.cmd{return Record{},ErrDenied}
 kind:=BoundKind("");if len(l.acceptance)>0{kind=BoundProvider}
 return l.store.apply(key,cmd,decide,kind,l.acceptance,&l.input,nil)
}
func readLease(ctx context.Context,q rowQueryer,id string)(WorkerLease,bool,error){
 var l WorkerLease
 err:=q.QueryRowContext(ctx,"SELECT owner,fence,expires FROM sm_worker_leases WHERE id=?",id).Scan(&l.Owner,&l.Fence,&l.Expires)
 if errors.Is(err,sql.ErrNoRows){return WorkerLease{},false,nil}
 if err!=nil{return WorkerLease{},false,err}
 if !validID(l.Owner)||l.Fence==0||l.Fence>MaxVersion||l.Expires<=0{return WorkerLease{},false,ErrLease}
 return l,true,nil
}
func checkLeaseReplay(ctx context.Context,tx *sql.Tx,key OperationKey,in *leaseInput)error{
 var raw []byte
 err:=tx.QueryRowContext(ctx,"SELECT request FROM sm_lease_operations WHERE principal=? AND operation=?",key.Principal,key.Operation).Scan(&raw)
 if errors.Is(err,sql.ErrNoRows){if in==nil{return nil};return ErrConflict}
 if err!=nil{return err}
 var old LeaseRequest
 if json.Unmarshal(raw,&old)!=nil||in==nil||old!=in.Request{return ErrConflict}
 return nil
}
func checkLeaseTransition(ctx context.Context,tx *sql.Tx,cmd Command,record Record,exists bool,in leaseInput)error{
 if !exists||record.Version!=cmd.Expected{return ErrVersion}
 l,ok,err:=readLease(ctx,tx,cmd.ID)
 if err!=nil{return err}
 req:=in.Request
 if claimAction(cmd.Action)&&(req.Until<=in.Now||req.Until-in.Now>maxLeaseSeconds){return ErrLease}
 switch cmd.Action{
 case "start":
  if ok||(record.State!=Accepted&&record.State!=Deferred){return ErrLease}
 case "reclaim":
  if !ok||record.State!=Sending||l.Fence!=record.Version||in.Now<l.Expires{return ErrLease}
  if err=checkInitialReclaim(ctx,tx,cmd.ID,in,time.Unix(in.Now,0));err!=nil{return err}
 default:
  if !ok||record.State!=Sending||l.Fence!=record.Version||l.Fence!=req.Fence||l.Owner!=req.Owner||in.Now>=l.Expires{return ErrLease}
 }
 return nil
}
func commitLease(ctx context.Context,tx *sql.Tx,key OperationKey,cmd Command,next Record,in leaseInput)error{
 req:=in.Request
 if claimAction(cmd.Action){
  if next.State!=Sending||next.Version!=cmd.Expected+1{return ErrLease}
  if _,err:=tx.ExecContext(ctx,"INSERT INTO sm_worker_leases(id,owner,fence,expires) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET owner=excluded.owner,fence=excluded.fence,expires=excluded.expires",cmd.ID,req.Owner,next.Version,req.Until);err!=nil{return err}
 }else{
  res,err:=tx.ExecContext(ctx,"DELETE FROM sm_worker_leases WHERE id=? AND owner=? AND fence=?",cmd.ID,req.Owner,req.Fence)
  if err!=nil{return err}
  n,err:=res.RowsAffected();if err!=nil{return err};if n!=1{return ErrLease}
 }
 raw,err:=json.Marshal(req);if err!=nil{return err}
 _,err=tx.ExecContext(ctx,"INSERT INTO sm_lease_operations(principal,operation,request) VALUES(?,?,?)",key.Principal,key.Operation,raw)
 return err
}

// ReadLeasedFixtureData atomically checks the current lease and returns sealed
// bytes from the same DB snapshot. It does NOT make the following external
// operation atomic with SQLite; recheck policy and use provider idempotency.
func(s *SQLite)ReadLeasedFixtureData(id,owner string,fence uint64,now time.Time)([]byte,error){
 if !validID(id)||!validID(owner)||fence==0||fence>MaxVersion||now.IsZero()||now.Unix()<=0{return nil,ErrInput}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
 defer cancel()
 tx,err:=s.db.BeginTx(ctx,nil)
 if err!=nil{return nil,err}
 defer tx.Rollback()
 // Serialize access against revocation/checkpoint updates. A guarded read
 // also persists the trusted-time high-water mark.
 result,err:=tx.ExecContext(ctx,"UPDATE sm_schema SET version=version WHERE id=1 AND version=?",schemaVersion)
 if err!=nil{return nil,err};n,err:=result.RowsAffected();if err!=nil||n!=1{return nil,ErrTrustRollback}
 trustedNow,err:=s.checkTrust(ctx,tx);if err!=nil{return nil,err};if !trustedNow.IsZero(){now=trustedNow}
 r,ok,err:=sqliteRead(ctx,tx,id);if err!=nil{return nil,err}
 if !ok||r.State!=Sending||r.Version!=fence{return nil,ErrLease}
 l,ok,err:=readLease(ctx,tx,id);if err!=nil{return nil,err}
 if !ok||l.Owner!=owner||l.Fence!=fence||now.Unix()>=l.Expires{return nil,ErrLease}
 // Once preallocation is selected, generic leased-byte reads cannot bypass
 // the committed locator/expiry gate. Use the specialized recovery method.
 e,exists,err:=readEffect(ctx,tx,id);if err!=nil{return nil,err}
 if exists&&e.MediaMode==MediaMatrixPreallocated{return nil,ErrEffect}
 raw,ok,err:=readBound(ctx,tx,id,BoundSealed)
 if err!=nil{return nil,err};if !ok{return nil,ErrLease}
 finalNow,err:=s.checkTrust(ctx,tx);if err!=nil{return nil,err}
 if !finalNow.IsZero()&&finalNow.Unix()>=l.Expires{return nil,ErrLease}
 if err=tx.Commit();err!=nil{return nil,err}
 return raw,nil
}
