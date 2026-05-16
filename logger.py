"""
Alert Logger
Saves alerts to SQLite and prints color-coded console output.
"""

import sqlite3
import os
from datetime import datetime

# ANSI color codes
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

SEVERITY_COLORS = {
    "CRITICAL": RED + BOLD,
    "HIGH":     RED,
    "MEDIUM":   YELLOW,
    "LOW":      CYAN,
}


class AlertLogger:
    def __init__(self, db_path="reports/alerts.db"):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                src_ip      TEXT NOT NULL,
                severity    TEXT NOT NULL,
                detail      TEXT
            )
        """)
        conn.commit()
        conn.close()

    def alert(self, attack_type: str, src_ip: str, severity: str, detail: str = ""):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        color = SEVERITY_COLORS.get(severity, CYAN)

        # Colorized console output
        print(f"{color}[!] ALERT | {attack_type:<15} | src: {src_ip:<18} | {detail} | {ts}{RESET}")

        # Persist to SQLite
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO alerts (timestamp, attack_type, src_ip, severity, detail) VALUES (?,?,?,?,?)",
            (ts, attack_type, src_ip, severity, detail)
        )
        conn.commit()
        conn.close()

    def get_recent_alerts(self, limit: int = 50):
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute(
            "SELECT timestamp, attack_type, src_ip, severity, detail "
            "FROM alerts ORDER BY id DESC LIMIT ?",
            (limit,)
        ).fetchall()
        conn.close()
        return [
            {"timestamp": r[0], "attack_type": r[1], "src_ip": r[2],
             "severity": r[3], "detail": r[4]}
            for r in rows
        ]

    def get_stats(self):
        conn = sqlite3.connect(self.db_path)
        total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        by_type = conn.execute(
            "SELECT attack_type, COUNT(*) FROM alerts GROUP BY attack_type"
        ).fetchall()
        conn.close()
        return {"total": total, "by_type": dict(by_type)}
