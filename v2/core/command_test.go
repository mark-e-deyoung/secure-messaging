package core

import (
 "encoding/json"
 "strings"
 "testing"
)
func TestStrictCommand(t *testing.T){
 good:="{\"id\":\"m\",\"op_id\":\"op-1\",\"action\":\"submit\",\"expected\":0}"
 var c Command
 if err:=json.Unmarshal([]byte(good),&c);err!=nil||c.ID!="m"||c.Expected!=0{t.Fatalf("%+v %v",c,err)}
 for _,bad:=range []string{
  strings.Replace(good,"\"expected\":0","\"expected\":null",1),
  strings.Replace(good,"\"expected\":0","\"expected\":0.0",1),
  strings.Replace(good,"\"expected\":0","\"expected\":9007199254740992",1),
  strings.Replace(good,"\"expected\":0","\"expected\":-1",1),
  strings.Replace(good,"\"expected\":0","\"expected\":\"0\"",1),
  strings.Replace(good,",\"expected\":0","",1),
  strings.Replace(good,"\"id\":\"m\"","\"id\":\"m\",\"id\":\"m\"",1),
  strings.Replace(good,"\"id\":\"m\"","\"id\":\"m\",\"unknown\":true",1),
  strings.Replace(good,"\"m\"","\"m m\"",1),
  strings.Replace(good,"\"m\"","\""+strings.Repeat("x",129)+"\"",1),
  strings.Replace(good,"\"submit\"","null",1),
  good+" {}","null","[]",
 }{
  if err:=json.Unmarshal([]byte(bad),&c);err==nil{t.Errorf("accepted %q",bad)}
 }
}
