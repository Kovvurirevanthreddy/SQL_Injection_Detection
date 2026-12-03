from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3
import os
import re
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "development-secret-key")
DATABASE = "database.db"

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn
def detect_sql_injection(user_input):
    patterns = [
        r"'\s*(OR|AND)\s+",
        r"\bOR\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",
        r"\bUNION\s+SELECT\b",
        r"\bSELECT\b.+\bFROM\b",
        r"--",
        r"/\*",
        r";\s*(DROP|DELETE|UPDATE|INSERT|ALTER)\b",
        r"\bEXEC(UTE)?\b"
    ]

    for pattern in patterns:
        if re.search(pattern, user_input, re.IGNORECASE):
            return True

    return False
def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS attack_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            attempted_input TEXT,
            attack_type TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

@app.route("/")
def home():
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password:
            flash("Please enter both username and password.")
            return redirect(url_for("register"))
        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("register"))
        password_hash = generate_password_hash(password)
        conn = get_db()
        try:
            conn.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, password_hash)
            )
            conn.commit()
            flash("Registration successful. Please log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already exists.")
        finally:
            conn.close()
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if detect_sql_injection(username):
            conn = get_db()
            conn.execute(
                "INSERT INTO attack_logs (attempted_input, attack_type) VALUES (?, ?)",
                (username, "SQL Injection Attempt")
            )
            conn.commit()
            conn.close()
            flash("Suspicious SQL injection attempt detected and blocked.")
            return redirect(url_for("login"))

        conn = get_db()
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        conn.close()

        if user and check_password_hash(user["password"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.")

    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db()

    total_attacks = conn.execute(
        "SELECT COUNT(*) FROM attack_logs"
    ).fetchone()[0]

    attack_logs = conn.execute(
    "SELECT attempted_input, attack_type, timestamp FROM attack_logs ORDER BY id DESC"
).fetchall()

    conn.close()

    return render_template(
        "dashboard.html",
        username=session["username"],
        total_attacks=total_attacks,
        blocked_attacks=total_attacks,
        attack_logs=attack_logs
    )
@app.route("/test-logs")
def test_logs():
    conn = get_db()
    logs = conn.execute("SELECT * FROM attack_logs").fetchall()
    conn.close()
    return "<br>".join([str(dict(log)) for log in logs])

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

init_db()

if __name__ == "__main__":
    app.run(debug=True)