package sqliteintegration

import (
 "database/sql"
 "errors"
 "net/url"
 "path/filepath"
 "testing"

 "github.com/mark-e-deyoung/secure-messaging/v2/core"
)

// V2 table layout equals V3 minus the return journal, with version=2.
// Reconstruct this exact predecessor layout in a disposable database.
func openRaw(t *testing.T,path string)*sql.DB{
 t.Helper()
 u:=url.URL{Scheme:"file",Path:filepath.ToSlash(path)}
 q:=u.Query();q.Set("_busy_timeout","15000");q.Set("_journal_mode","WAL");q.Set("_synchronous","FULL");q.Set("_txlock","immediate");u.RawQuery=q.Encode()
 db,err:=sql.Open("sqlite3",u.String());if err!=nil{t.Fatal(err)}
 return db
}
func legacyFixture(t *testing.T,dbPath string,sealed bool){
 t.Helper()
 db,s:=open(t,dbPath)
 p:=core.Principal{ID:"demo-sender",Role:"sender"}
 c:=core.Command{ID:"migration-fixture",OpID:"submit",Action:"submit"}
 var store core.Store=s
 if sealed{var err error;store,err=s.BindFixtureData(c,core.BoundSealed,[]byte("synthetic bytes"));if err!=nil{t.Fatal(err)}}
 if _,err:=(core.Engine{Store:store}).Apply(p,c);err!=nil{t.Fatal(err)}
 if _,err:=db.Exec("DROP TABLE sm_return_events; UPDATE sm_schema SET version=2 WHERE id=1");err!=nil{t.Fatal(err)}
 if err:=db.Close();err!=nil{t.Fatal(err)}
}
func TestExplicitMetadataOnlyMigration(t *testing.T){
 path:=filepath.Join(t.TempDir(),"legacy.sqlite")
 legacyFixture(t,path,false)
 db:=openRaw(t,path);defer db.Close()
 if _,err:=core.NewSQLite(db);err==nil{t.Fatal("automatic migration")}
 if err:=core.MigrateFixtureSQLite2To3(db);err!=nil{t.Fatal(err)}
 if err:=core.MigrateFixtureSQLite2To3(db);err!=nil{t.Fatal("repeat migration",err)}
 if _,err:=core.NewSQLite(db);err==nil{t.Fatal("automatic v3->v4 migration")}
 if err:=core.MigrateFixtureSQLite3To4(db);err!=nil{t.Fatal(err)}
 if err:=core.MigrateFixtureSQLite3To4(db);err!=nil{t.Fatal("repeat v4 migration",err)}
 s,err:=core.NewSQLite(db);if err!=nil{t.Fatal(err)}
 p:=core.Principal{ID:"demo-sender",Role:"sender"}
 c:=core.Command{ID:"migration-fixture",OpID:"submit",Action:"submit"}
 r,ok,err:=s.Read(c.ID);if err!=nil||!ok||r.Version!=1{t.Fatalf("metadata lost %+v %v",r,err)}
 replay,err:=(core.Engine{Store:s}).Apply(p,c);if err!=nil||replay!=r{t.Fatalf("receipt lost %+v %v",replay,err)}
 var version int
 if err=db.QueryRow("SELECT version FROM sm_schema WHERE id=1").Scan(&version);err!=nil||version!=4{t.Fatalf("schema %d %v",version,err)}
}
func TestMigrationRejectsSealedAndUnknownSchema(t *testing.T){
 path:=filepath.Join(t.TempDir(),"sealed.sqlite")
 legacyFixture(t,path,true)
 db:=openRaw(t,path);defer db.Close()
 if err:=core.MigrateFixtureSQLite2To3(db);!errors.Is(err,core.ErrMigration){t.Fatalf("sealed migration %v",err)}
 var version,count int
 if err:=db.QueryRow("SELECT version FROM sm_schema WHERE id=1").Scan(&version);err!=nil||version!=2{t.Fatalf("partial version %d %v",version,err)}
 if err:=db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name='sm_return_events'").Scan(&count);err!=nil||count!=0{t.Fatalf("partial DDL %d %v",count,err)}
 if err:=db.QueryRow("SELECT COUNT(*) FROM sm_bound_data").Scan(&count);err!=nil||count!=1{t.Fatal("sealed bytes changed")}
 if _,err:=db.Exec("UPDATE sm_schema SET version=99 WHERE id=1");err!=nil{t.Fatal(err)}
 if err:=core.MigrateFixtureSQLite2To3(db);!errors.Is(err,core.ErrMigration){t.Fatalf("unknown migration %v",err)}
}
