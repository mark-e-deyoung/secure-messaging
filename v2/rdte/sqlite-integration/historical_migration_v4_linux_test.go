//go:build linux

package sqliteintegration

import (
 "database/sql"
 "encoding/json"
 "os"
 "path/filepath"
 "testing"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// The existing production-candidate metadata migration remains unchanged.
// This narrowly scoped experimental update runs only on authenticated
// fixture copies, checks the entire inventory, and mutates only schema version.
func historicalVersionTrial(t *testing.T,db *sql.DB,want string,abort bool)bool{
 t.Helper()
 tx,err:=db.Begin();faultMust(t,err);defer tx.Rollback()
 result,err:=tx.Exec("UPDATE sm_schema SET version=version WHERE id=1 AND version=3");faultMust(t,err)
 n,err:=result.RowsAffected();faultMust(t,err)
 if n!=1||readSchema(t,tx)!=3||historicalInventory(t,tx)!=want{return false}
 result,err=tx.Exec("UPDATE sm_schema SET version=4 WHERE id=1 AND version=3");faultMust(t,err)
 n,err=result.RowsAffected();faultMust(t,err)
 if n!=1||readSchema(t,tx)!=4||historicalInventory(t,tx)!=want{t.Fatal("version change altered logical state")}
 if abort{return false}
 faultMust(t,tx.Commit())
 return true
}
func TestExactHistoricalV3Migration(t *testing.T){
 dir:=os.Getenv("SM_HISTORICAL_INPUT");if dir==""{t.Skip("exact historical fixture required")}
 migrated:=os.Getenv("SM_HISTORICAL_MIGRATED")
 out:=os.Getenv("SM_HISTORICAL_OUT");source:=os.Getenv("GITHUB_SHA")
 if migrated==""||out==""||len(source)!=40{t.Fatal("missing bounded output/source")}
 faultMust(t,os.MkdirAll(migrated,0700));faultMust(t,os.MkdirAll(out,0700))
 report:=[]map[string]any{}
 defer func(){
  raw,err:=json.MarshalIndent(map[string]any{"source_commit":source,"historical_commit":"f7d933ed4d0f75365575ae6c9b60ba7e27a84924","trials":report},"","  ");faultMust(t,err)
  faultMust(t,os.WriteFile(filepath.Join(out,"historical-migration.json"),raw,0600))
 }()
 for _,def:=range historicalDefs(){
  row:=map[string]any{"case":def.Name}
  report=append(report,row)
  row["passed"]=t.Run(def.Name,func(t *testing.T){
   raw,err:=os.ReadFile(filepath.Join(dir,def.Name+".json"));faultMust(t,err)
   var c historicalCase;faultMust(t,json.Unmarshal(raw,&c))
   if c.Name!=def.Name||c.Phase!=def.Phase||c.Committed!=def.Committed||c.Input.Cell.Phase!=def.Phase||len(c.ImageSHA)!=64||len(c.InventorySHA)!=64{t.Fatal("handoff mismatch")}
   image,err:=os.ReadFile(filepath.Join(dir,def.Name+".sqlite"));faultMust(t,err)
   if faultHash(image)!=c.ImageSHA{t.Fatal("source image changed")}
   damaged:=append([]byte(nil),image...);damaged[len(damaged)-1]^=1
   if faultHash(damaged)==c.ImageSHA{t.Fatal("tampered image admitted")}
   row["image_verified"]=true
   path:=filepath.Join(t.TempDir(),"migration.sqlite")
   faultMust(t,os.WriteFile(path,image,0600))
   db:=openRaw(t,path);defer db.Close()
   if readSchema(t,db)!=3||historicalInventory(t,db)!=c.InventorySHA{t.Fatal("historical inventory mismatch")}
   if _,err=core.NewSQLite(db);err==nil{t.Fatal("automatic active migration")}
   if err=core.MigrateFixtureSQLite3To4(db);err==nil{t.Fatal("metadata-only migration accepted active source")}
   if readSchema(t,db)!=3||historicalInventory(t,db)!=c.InventorySHA{t.Fatal("rejected migration changed source")}
   row["default_refused"]=true
   if historicalVersionTrial(t,db,faultHash([]byte("wrong inventory")),false){t.Fatal("changed inventory admitted")}
   if historicalVersionTrial(t,db,c.InventorySHA,true){t.Fatal("aborted version change committed")}
   if readSchema(t,db)!=3||historicalInventory(t,db)!=c.InventorySHA{t.Fatal("rollback changed source")}
   row["rollback_verified"]=true
   if !historicalVersionTrial(t,db,c.InventorySHA,false){t.Fatal("explicit migration rehearsal refused")}
   if readSchema(t,db)!=4||historicalInventory(t,db)!=c.InventorySHA{t.Fatal("migration changed inventory")}
   row["inventory_preserved"]=true
   faultMust(t,db.Close())
   db,s:=open(t,path)
   in:=c.Input
   faultOracle(t,db,s,in,c.Committed)
   if err=faultApply(s,in);err==nil{t.Fatal("bare restored operation admitted")}
   guarded:=faultGuard(t,s,in)
   faultMust(t,faultApply(guarded,in));faultMust(t,faultApply(guarded,in))
   faultOracle(t,db,s,in,true)
   row["protected_replay_verified"]=true
   dst:=filepath.Join(migrated,def.Name+".sqlite")
   _,err=db.Exec("VACUUM INTO ?",dst);faultMust(t,err)
   faultMust(t,db.Close())
   row["image_sha256"]=c.ImageSHA
   row["inventory_sha256"]=c.InventorySHA
  })
 }
}
