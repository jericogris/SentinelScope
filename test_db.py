import sqlite3
conn = sqlite3.connect('sentinelscope.db')
cursor = conn.cursor()
cursor.execute('SELECT remediation_status, COUNT(*) FROM findings GROUP BY remediation_status')
print(cursor.fetchall())
