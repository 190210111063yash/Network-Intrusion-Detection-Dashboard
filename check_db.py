import sqlite3

conn = sqlite3.connect("snort.db")
cursor = conn.cursor()

cursor.execute("SELECT * FROM alerts")

for row in cursor.fetchall():
    print(row)

conn.close()