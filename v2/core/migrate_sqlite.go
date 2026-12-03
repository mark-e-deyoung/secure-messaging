package core

import (
 "context"
 "database/sql"
 "errors"
 "fmt"
 "time"
)

// Offline, explicit fixture migration. The operator must stop other owners
// and retain an independently verified backup. No automatic migration or
// production restore/anti-rollback claim. V2 native/queued/sealed records
// need a separate reconciliation plan and are deliberately rejected.
var ErrMigration=errors.New("fixture_schema_migration_denied")

func MigrateFixtureSQLite2To3(db *sql.DB)error{
 if db==nil{return ErrInput}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 tx,err:=db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
 // Obtain writer reservation before observing the old schema or state.
 result,err:=tx.ExecContext(ctx,"UPDATE sm_schema SET version=version WHERE id=1 AND version IN (2,3)")
 if err!=nil{return err};n,err:=result.RowsAffected();if err!=nil||n!=1{return ErrMigration}
 var version int
 if err=tx.QueryRowContext(ctx,"SELECT version FROM sm_schema WHERE id=1").Scan(&version);err!=nil{return err}
 var integrity string
 if err=tx.QueryRowContext(ctx,"PRAGMA integrity_check").Scan(&integrity);err!=nil||integrity!="ok"{return ErrMigration}
 if version==3{
  var count int
  if err=tx.QueryRowContext(ctx,"SELECT COUNT(*) FROM sm_return_events").Scan(&count);err!=nil{return ErrMigration}
  return tx.Commit()
 }
 // Require the expected V2 table set. A partial return-table creation is
 // not a legacy source. Reject unknown schema objects rather than guess.
 expected:=map[string]bool{"sm_schema":true,"sm_records":true,"sm_receipts":true,"sm_bound_data":true,"sm_worker_leases":true,"sm_lease_operations":true,"sm_provider_effects":true,"sm_wire_events":true,"sm_trust_checkpoints":true,"sm_trust_requirement":true}
 rows,err:=tx.QueryContext(ctx,"SELECT name,type FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'");if err!=nil{return err}
 for rows.Next(){var name,kind string;if err=rows.Scan(&name,&kind);err!=nil{rows.Close();return err};if kind!="table"||!expected[name]{rows.Close();return ErrMigration};delete(expected,name)}
 err=rows.Err();rows.Close();if err!=nil{return err};if len(expected)!=0{return ErrMigration}
 for _,table:=range []string{"sm_bound_data","sm_worker_leases","sm_lease_operations","sm_provider_effects","sm_wire_events"}{
  var count int
  if err=tx.QueryRowContext(ctx,"SELECT COUNT(*) FROM "+table).Scan(&count);err!=nil||count!=0{return ErrMigration}
 }
 // Preserve metadata-only records, receipts, and any pinned trust scope.
 // Refuse malformed records before changing schema.
 records,err:=tx.QueryContext(ctx,"SELECT id FROM sm_records");if err!=nil{return err}
 ids:=[]string{}
 for records.Next(){var id string;if err=records.Scan(&id);err!=nil{records.Close();return err};if !validID(id){records.Close();return ErrMigration};ids=append(ids,id)}
 err=records.Err();records.Close();if err!=nil{return err}
 for _,id:=range ids{r,ok,e:=sqliteRead(ctx,tx,id);if e!=nil||!ok||r.Version>MaxVersion{return ErrMigration}}
 if _,err=tx.ExecContext(ctx,returnEventDDL);err!=nil{return err}
 result,err=tx.ExecContext(ctx,"UPDATE sm_schema SET version=3 WHERE id=1 AND version=2")
 if err!=nil{return err};n,err=result.RowsAffected();if err!=nil||n!=1{return fmt.Errorf("%w: schema transition",ErrMigration)}
 return tx.Commit()
}
