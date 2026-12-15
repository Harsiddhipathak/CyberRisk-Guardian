import sqlite3
from datetime import datetime, timezone

DB_PATH = "cyberrisk_audit.db"

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                module TEXT NOT NULL,
                target_preview TEXT NOT NULL,
                risk_score REAL NOT NULL,
                verdict TEXT NOT NULL
            )
        """)

def log_scan(module: str, target_preview: str, risk_score: float, verdict: str):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    clean_target = (target_preview[:55] + "...") if len(target_preview) > 58 else target_preview
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO scan_logs (timestamp, module, target_preview, risk_score, verdict) VALUES (?, ?, ?, ?, ?)",
            (ts, module, clean_target, risk_score, verdict),
        )

def get_recent_scans(limit: int = 8):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT timestamp, module, target_preview, risk_score, verdict FROM scan_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM scan_logs").fetchone()[0]
        blocked = conn.execute("SELECT COUNT(*) FROM scan_logs WHERE risk_score >= 0.5").fetchone()[0]
    return {"total_scans": total, "threats_flagged": blocked, "recent": [dict(r) for r in rows]}
