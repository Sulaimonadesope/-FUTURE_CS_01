import sqlite3

conn = sqlite3.connect('files.db')
c = conn.cursor()
c.execute("PRAGMA table_info(files)")
for col in c.fetchall():
    print(col)
conn.close()
