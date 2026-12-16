import sqlite3
from typing import List, Dict

DB_PATH = "siem_alerts.db"

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            user TEXT NOT NULL,
            attack_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT NOT NULL,
            status TEXT DEFAULT 'Open'
        )
    """)
    conn.commit()
    conn.close()

def save_alerts(alerts: List[Dict], clear_existing: bool = False):
    conn = get_connection()
    cursor = conn.cursor()
    if clear_existing:
        cursor.execute("DELETE FROM alerts")
    for alert in alerts:
        cursor.execute("""
            INSERT INTO alerts (timestamp, source_ip, user, attack_type, severity, description, status)
            VALUES (?, ?, ?, ?, ?, ?, 'Open')
        """, (
            alert["timestamp"],
            alert["source_ip"],
            alert["user"],
            alert["attack_type"],
            alert["severity"],
            alert["description"]
        ))
    conn.commit()
    conn.close()

def get_all_alerts() -> List[Dict]:
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM alerts ORDER BY id DESC")
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows

def resolve_alert(alert_id: int):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE alerts SET status = 'Resolved' WHERE id = ?", (alert_id,))
    conn.commit()
    conn.close()