package core

import (
 "context"
 "database/sql"
 "time"
)

// MigrateFixtureSQLite3To4 is explicitly offline and metadata-only. It
// does not reconcile live sealed work, active effects, or external rollback
// authority. Back up, stop all owners and verify the source independently.
func MigrateFixtureSQLite3To4(db *sql.DB)error{
 if db==nil{return ErrInput}
 ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second);defer cancel()
 tx,err:=db.BeginTx(ctx,nil);if err!=nil{return err};defer tx.Rollback()
 result,err:=tx.ExecContext(ctx,"UPDATE sm_schema SET version=version WHERE id=1 AND version IN (3,4)")
 if err!=nil{return err};n,err:=result.RowsAffected();if err!=nil||n!=1{return ErrMigration}
 var version int
 if err=tx.QueryRowContext(ctx,"SELECT version FROM sm_schema WHERE id=1").Scan(&version);err!=nil{return err}
 var integrity string
 if err=tx.QueryRowContext(ctx,"PRAGMA integrity_check").Scan(&integrity);err!=nil||integrity!="ok"{return ErrMigration}
 expected:=map[string]bool{"sm_schema":true,"sm_records":true,"sm_receipts":true,"sm_bound_data":true,"sm_worker_leases":true,"sm_lease_operations":true,"sm_provider_effects":true,"sm_wire_events":true,"sm_return_events":true,"sm_trust_checkpoints":true,"sm_trust_requirement":true}
 rows,err:=tx.QueryContext(ctx,"SELECT name,type FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'");if err!=nil{return err}
 for rows.Next(){var name,kind string;if err=rows.Scan(&name,&kind);err!=nil{rows.Close();return err};if kind!="table"||!expected[name]{rows.Close();return ErrMigration};delete(expected,name)}
 err=rows.Err();rows.Close();if err!=nil{return err};if len(expected)!=0{return ErrMigration}
 if version==4{return tx.Commit()}
 for _,table:=range []string{"sm_bound_data","sm_worker_leases","sm_lease_operations","sm_provider_effects","sm_wire_events","sm_return_events"}{
  var count int
  if err=tx.QueryRowContext(ctx,"SELECT COUNT(*) FROM "+table).Scan(&count);err!=nil||count!=0{return ErrMigration}
 }
 records,err:=tx.QueryContext(ctx,"SELECT id FROM sm_records");if err!=nil{return err}
 ids:=[]string{}
 for records.Next(){var id string;if err=records.Scan(&id);err!=nil{records.Close();return err};if !validID(id){records.Close();return ErrMigration};ids=append(ids,id)}
 err=records.Err();records.Close();if err!=nil{return err}
 for _,id:=range ids{r,ok,e:=sqliteRead(ctx,tx,id);if e!=nil||!ok||r.Version>MaxVersion{return ErrMigration}}
 result,err=tx.ExecContext(ctx,"UPDATE sm_schema SET version=4 WHERE id=1 AND version=3")
 if err!=nil{return err};n,err=result.RowsAffected();if err!=nil||n!=1{return ErrMigration}
 return tx.Commit()
}
