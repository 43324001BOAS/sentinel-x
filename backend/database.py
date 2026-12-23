import sqlite3, json
from datetime import datetime, timezone
from .config import DB_PATH

def connect():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    with connect() as con:
        con.executescript('''
        CREATE TABLE IF NOT EXISTS scans (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          kind TEXT NOT NULL, target TEXT NOT NULL, verdict TEXT NOT NULL,
          score INTEGER NOT NULL DEFAULT 0, result_json TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS quarantined (
          id INTEGER PRIMARY KEY AUTOINCREMENT, original_name TEXT NOT NULL,
          stored_name TEXT NOT NULL, sha256 TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
          key TEXT PRIMARY KEY, value TEXT NOT NULL
        );
        ''')
def save_scan(kind, target, result):
    with connect() as con:
        cur = con.execute(
          "INSERT INTO scans(kind,target,verdict,score,result_json,created_at) VALUES(?,?,?,?,?,?)",
          (kind, target, result.get("verdict","UNKNOWN"), result.get("score",0),
           json.dumps(result, ensure_ascii=False), datetime.now(timezone.utc).isoformat()))
        return cur.lastrowid
def list_scans(limit=100):
    with connect() as con:
        rows = con.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
def stats():
    with connect() as con:
        total = con.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        bad = con.execute("SELECT COUNT(*) FROM scans WHERE verdict='MALICIOUS'").fetchone()[0]
        suspicious = con.execute("SELECT COUNT(*) FROM scans WHERE verdict='SUSPICIOUS'").fetchone()[0]
        return {"total_scans":total,"malicious":bad,"suspicious":suspicious,"clean":max(0,total-bad-suspicious)}
