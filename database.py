import sqlite3
from datetime import datetime

DB_NAME = "alerts.db"

def init_db():
    """Create the alerts table if it doesn't exist."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            src_ip TEXT,
            dst_ip TEXT,
            details TEXT
        )
    ''')
    conn.commit()
    conn.close()

def save_alert(alert_type, src_ip, dst_ip, details):
    """Save a new alert to the database."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO alerts (timestamp, alert_type, src_ip, dst_ip, details)
        VALUES (?, ?, ?, ?, ?)
    ''', (
        datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        alert_type,
        src_ip,
        dst_ip,
        details
    ))
    conn.commit()
    conn.close()

def get_alerts(limit=100):
    """Retrieve the most recent alerts."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        SELECT id, timestamp, alert_type, src_ip, dst_ip, details
        FROM alerts
        ORDER BY id DESC
        LIMIT ?
    ''', (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_alert_counts():
    """Get count of each alert type for the dashboard chart."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        SELECT alert_type, COUNT(*) as count
        FROM alerts
        GROUP BY alert_type
        ORDER BY count DESC
    ''')
    rows = cursor.fetchall()
    conn.close()
    return rows