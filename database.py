import sqlite3

DATABASE = "snort.db"

def create_database():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT,
        severity TEXT,
        src_ip TEXT,
        dst_ip TEXT,
        protocol TEXT,
        sid TEXT,
        message TEXT
    )
    """)

    conn.commit()
    conn.close()


def insert_alert(alert):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute("""
    INSERT INTO alerts
    (timestamp,severity,src_ip,dst_ip,protocol,sid,message)

    VALUES(?,?,?,?,?,?,?)
    """,(
        alert["timestamp"],
        alert["severity"],
        alert["src_ip"],
        alert["dst_ip"],
        alert["protocol"],
        alert["sid"],
        alert["message"]
    ))

    conn.commit()
    conn.close()


def get_alerts():

    conn=sqlite3.connect(DATABASE)

    conn.row_factory=sqlite3.Row

    cursor=conn.cursor()

    cursor.execute("SELECT * FROM alerts ORDER BY id DESC")

    rows=cursor.fetchall()

    conn.close()

    return rows