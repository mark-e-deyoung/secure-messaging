"""Synthetic SQLite statement-level RDTE, not Go driver qualification.

Uses the exact SQL literals in core/sqlite.go. No network or third-party packages.
"""
import concurrent.futures
from contextlib import closing
import json
import os
import pathlib
import re
import sqlite3
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'core/sqlite.go').read_text(encoding='utf-8')
SQL = re.findall(r'"((?:CREATE TABLE|INSERT INTO|UPDATE sm_schema|SELECT (?:version|record|command,result))[^"\n]*)"', SOURCE)


def statement(prefix):
    matches = [q for q in SQL if q.startswith(prefix)]
    assert len(matches) == 1, (prefix, matches)
    return matches[0]


LOCK = statement('UPDATE sm_schema')
RECORD = statement('INSERT INTO sm_records')
RECEIPT = statement('INSERT INTO sm_receipts')
READ = statement('SELECT record FROM sm_records')
REPLAY = statement('SELECT command,result FROM sm_receipts')


def open_db(path):
    db = sqlite3.connect(path, timeout=15, isolation_level=None)
    db.execute('PRAGMA synchronous=FULL')
    return db


def initialize(path):
    with closing(open_db(path)) as db:
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('BEGIN')
        db.execute(statement('CREATE TABLE IF NOT EXISTS sm_schema'))
        db.execute(statement('INSERT INTO sm_schema'))
        assert db.execute(statement('SELECT version FROM sm_schema')).fetchone() == (3,)
        db.execute(statement('CREATE TABLE IF NOT EXISTS sm_records'))
        db.execute(statement('CREATE TABLE IF NOT EXISTS sm_receipts'))
        db.commit()


def apply(path, op, expected, target, crash=False):
    db = open_db(path)
    command = json.dumps({'id': 'fixture', 'op_id': op, 'expected': expected, 'state': target}, sort_keys=True)
    try:
        db.execute('BEGIN')
        assert db.execute(LOCK, (3,)).rowcount == 1
        prior = db.execute(REPLAY, ('fixture-principal', op)).fetchone()
        if prior:
            if prior[0] != command:
                return 'conflict'
            db.commit()
            return prior[1]
        row = db.execute(READ, ('fixture',)).fetchone()
        version = json.loads(row[0])['version'] if row else 0
        if version != expected:
            return 'stale'
        result = json.dumps({'version': version + 1, 'state': target}, sort_keys=True)
        db.execute(RECORD, ('fixture', result))
        if crash:
            os._exit(73)  # deliberately terminate before receipt/commit
        db.execute(RECEIPT, ('fixture-principal', op, command, result))
        db.commit()
        return result
    finally:
        db.close()


def run():
    with tempfile.TemporaryDirectory(prefix='sm-sql-fixture-') as td:
        path = str(pathlib.Path(td) / 'fixture.sqlite3')
        initialize(path)
        first = apply(path, 'submit', 0, 'accepted')
        initialize(path)  # already-converged schema initialization
        assert apply(path, 'submit', 0, 'accepted') == first
        assert apply(path, 'submit', 0, 'different') == 'conflict'
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda i: apply(path, 'start-' + str(i), 1, 'sending'), range(16)))
        assert results.count('stale') == 15, results
        assert sum(json.loads(x)['version'] == 2 for x in results if x != 'stale') == 1
        p = subprocess.run([sys.executable, __file__, 'crash', path], timeout=20)
        assert p.returncode == 73, p.returncode
        with closing(open_db(path)) as db:
            assert json.loads(db.execute(READ, ('fixture',)).fetchone()[0])['version'] == 2
            assert db.execute(REPLAY, ('fixture-principal', 'crash')).fetchone() is None
            assert db.execute('PRAGMA integrity_check').fetchone() == ('ok',)
        assert json.loads(apply(path, 'crash', 2, 'sent'))['version'] == 3
        assert apply(path, 'submit', 0, 'accepted') == first
    print('sqlite=' + sqlite3.sqlite_version + ' statement_probe=PASS replay/conflict/concurrency/crash_rollback/reopen/integrity')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == 'crash':
        apply(sys.argv[2], 'crash', 2, 'sent', crash=True)
        raise SystemExit('crash fixture did not exit')
    run()
