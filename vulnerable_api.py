"""
vulnerable_api.py — Intentionally vulnerable Flask API for testing the scanner.

IMPORTANT: Run this ONLY in an isolated development environment.
           Never deploy this anywhere publicly accessible.

Install deps:  pip install flask flask-jwt-extended bcrypt
Run:           python vulnerable_api.py
"""
from flask import Flask, request, jsonify
import sqlite3, bcrypt, os, time

app = Flask(__name__)
app.config["SECRET_KEY"] = "secret"   # Intentionally weak

DB = "vuln_test.db"

# ── Database setup ────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY, username TEXT, password TEXT,
        role TEXT DEFAULT 'user', email TEXT
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS orders (
        id INTEGER PRIMARY KEY, user_id INTEGER, product TEXT, amount REAL
    )""")
    # Seed data
    for u, p, r in [("admin","admin","admin"), ("alice","password123","user"),
                    ("bob","hunter2","user"), ("test","test","user")]:
        hashed = bcrypt.hashpw(p.encode(), bcrypt.gensalt()).decode()
        try:
            c.execute("INSERT INTO users (username,password,role) VALUES (?,?,?)", (u,hashed,r))
        except Exception:
            pass
    for uid, prod, amt in [(1,"Widget",19.99),(2,"Gadget",49.99),(3,"Doohickey",9.99)]:
        try:
            c.execute("INSERT INTO orders (user_id,product,amount) VALUES (?,?,?)", (uid,prod,amt))
        except Exception:
            pass
    conn.commit()
    conn.close()

# ── Helpers ───────────────────────────────────────────────────────────

_sessions: dict[str, dict] = {}

def current_user():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    return _sessions.get(token)

# ── Endpoints ─────────────────────────────────────────────────────────

# [VULN] Default credentials + no brute-force protection
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username = data.get("username", "")
    password = data.get("password", "")
    conn = get_db()
    # [VULN] SQLi via string interpolation
    row = conn.execute(
        f"SELECT * FROM users WHERE username = '{username}'"
    ).fetchone()
    conn.close()
    if row and bcrypt.checkpw(password.encode(), row["password"].encode()):
        import secrets
        token = secrets.token_hex(16)
        _sessions[token] = {"id": row["id"], "username": row["username"], "role": row["role"]}
        return jsonify({"token": token, "user": dict(row)})  # [VULN] leaks hashed password
    return jsonify({"error": "Invalid credentials"}), 401


# [VULN] No authentication required
@app.route("/api/users", methods=["GET"])
def list_users():
    conn = get_db()
    rows = conn.execute("SELECT id, username, role, email FROM users").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# [VULN] IDOR — any token can read any user
@app.route("/api/users/<int:user_id>", methods=["GET"])
def get_user(user_id):
    conn = get_db()
    # [VULN] SQLi in id (path param not sanitised)
    row = conn.execute(f"SELECT * FROM users WHERE id = {user_id}").fetchone()
    conn.close()
    if row:
        return jsonify(dict(row))
    return jsonify({"error": "Not found"}), 404


# [VULN] Mass assignment — accepts any JSON key
@app.route("/api/users/<int:user_id>", methods=["PUT"])
def update_user(user_id):
    data = request.get_json() or {}
    # [VULN] Mass assignment: user can set role = "admin"
    fields = ", ".join(f"{k} = ?" for k in data)
    values = list(data.values()) + [user_id]
    conn = get_db()
    conn.execute(f"UPDATE users SET {fields} WHERE id = ?", values)
    conn.commit()
    updated = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return jsonify(dict(updated))


# [VULN] No rate limiting on orders
@app.route("/api/orders", methods=["GET"])
def list_orders():
    conn = get_db()
    rows = conn.execute("SELECT * FROM orders").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# [VULN] SQLi in search param
@app.route("/api/search", methods=["GET"])
def search():
    q = request.args.get("q", "")
    conn = get_db()
    rows = conn.execute(
        f"SELECT id, username FROM users WHERE username LIKE '%{q}%'"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# [VULN] No pagination limits
@app.route("/api/products", methods=["GET"])
def products():
    limit = int(request.args.get("limit", 10))
    # [VULN] Honours any limit value — no cap
    items = [{"id": i, "name": f"Product {i}", "price": i * 1.5} for i in range(1, limit + 1)]
    return jsonify(items)


if __name__ == "__main__":
    init_db()
    print("\n⚠️  Vulnerable test API running on http://localhost:5000")
    print("   Use ONLY in an isolated lab environment.\n")
    app.run(debug=True, port=5000)
