//go:build windows

package core

// This is an admission-only parity slice. It cannot deliver sealed artifacts
// because ESE lease/effect/receipt parity is not implemented. Existing
// metadata snapshots remain readable; a first sealed write explicitly
// upgrades the snapshot schema. Never expose the store to untrusted callers.
const eseSealedLimit=384*1024
type eseBoundStore struct{store *ESE;cmd Command;sealed []byte}
func(e *ESE)BindFixtureData(cmd Command,kind BoundKind,data []byte)(Store,error){
 if cmd.Validate()!=nil||cmd.Action!="submit"||kind!=BoundSealed||len(data)==0||len(data)>eseSealedLimit{return nil,ErrInput}
 return &eseBoundStore{e,cmd,append([]byte(nil),data...)},nil
}
func(b *eseBoundStore)Read(id string)(Record,bool,error){return b.store.Read(id)}
func(b *eseBoundStore)Apply(key OperationKey,cmd Command,decide func(Record,bool)(Record,error))(Record,error){
 if cmd!=b.cmd{return Record{},ErrDenied};return b.store.apply(key,cmd,decide,b.sealed)
}
func(e *ESE)ReadBoundData(id string,kind BoundKind)(raw []byte,ok bool,err error){
 if !validID(id)||kind!=BoundSealed{return nil,false,ErrInput}
 err=e.call(func(n *eseNative)error{
  return n.transaction(func()error{s,err:=n.load();if err!=nil{return err};raw,ok=s.Sealed[id];raw=append([]byte(nil),raw...);return nil})
 })
 if err!=nil{return nil,false,err};return raw,ok,nil
}
