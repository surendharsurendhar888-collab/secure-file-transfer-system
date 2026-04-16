# init_db.py
import sqlite3, os

os.makedirs("database", exist_ok=True)
conn = sqlite3.connect("database/users.db")
cur = conn.cursor()

cur.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    email TEXT UNIQUE,
    mobile TEXT,
    password_hash TEXT,
    role TEXT DEFAULT 'user'
)
""")

cur.execute("""
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT,
    uploader TEXT,
    filehash TEXT,
    uploaded_at TEXT
)
""")

# Create default admin if not exists
cur.execute("SELECT * FROM users WHERE email='admin@secure.com'")
if not cur.fetchone():
    from werkzeug.security import generate_password_hash
    admin_pass = generate_password_hash("Admin@123")
    cur.execute(
        "INSERT INTO users (username, email, mobile, password_hash, role) VALUES (?, ?, ?, ?, ?)",
        ("admin", "admin@secure.com", "9999999999", admin_pass, "admin")
    )

conn.commit()
conn.close()
print("✅ Database initialized with admin credentials (email: admin@secure.com / password: Admin@123)")
