from flask import Flask, request, session, redirect, url_for, render_template_string, abort
import sqlite3
from datetime import datetime
import bcrypt
import re
from time import time

app = Flask(__name__)
app.secret_key = "CHANGE_ME_IN_PROD"

DB_PATH = "app.db"

# brute-force memory store (demo-level)
FAILED_LOGINS = {}
MAX_FAILED_ATTEMPTS = 5
BLOCK_TIME_SECONDS = 300  # 5 წუთი

# ------------------------
# HTML TEMPLATES
# ------------------------

LOGIN_TEMPLATE = """
<!doctype html>
<title>Login</title>
<h1>Login</h1>
<form method="post">
  <label>Username: <input name="username"></label><br>
  <label>Password: <input name="password" type="password"></label><br>
  <button type="submit">Login</button>
</form>
<p style="color:red;">{{ error }}</p>
"""

DASHBOARD_TEMPLATE = """
<!doctype html>
<title>Dashboard</title>
<h1>Welcome, {{ user['username'] }}!</h1>
<p>Your role: {{ user['role'] }}</p>
<p><a href="{{ url_for('admin_panel') }}">Admin panel</a></p>
<p><a href="{{ url_for('logout') }}">Logout</a></p>
"""

ADMIN_TEMPLATE = """
<!doctype html>
<title>Admin</title>
<h1>Admin panel</h1>
<p>Admins only</p>
"""

# ------------------------
# DB HELPERS
# ------------------------

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# ------------------------
# PASSWORD SECURITY
# ------------------------

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

def verify_password(password: str, stored_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), stored_hash.encode())
    except Exception:
        return False

# ------------------------
# INPUT VALIDATION
# ------------------------

def validate_credentials(username: str, password: str) -> bool:
    if not (3 <= len(username) <= 30):
        return False
    if not (8 <= len(password) <= 128):
        return False
    if not re.match(r"^[a-zA-Z0-9_.-]+$", username):
        return False
    return True

# ------------------------
# SECURITY LOGGING
# ------------------------

def log_security_event(event, username, details):
    ts = datetime.utcnow().isoformat()
    with open("security.log", "a", encoding="utf-8") as f:
        f.write(f"{ts} | {event} | {username or '-'} | {details}\n")

# ------------------------
# BRUTE FORCE PROTECTION
# ------------------------

def _key(username, ip):
    return f"{username}:{ip}"

def is_blocked(username, ip):
    k = _key(username, ip)
    entry = FAILED_LOGINS.get(k)
    if not entry:
        return False

    if entry["count"] >= MAX_FAILED_ATTEMPTS:
        if time() - entry["blocked_at"] < BLOCK_TIME_SECONDS:
            return True
        FAILED_LOGINS.pop(k)
    return False

def register_failed(username, ip):
    k = _key(username, ip)
    if k not in FAILED_LOGINS:
        FAILED_LOGINS[k] = {"count": 1}
    else:
        FAILED_LOGINS[k]["count"] += 1

    if FAILED_LOGINS[k]["count"] == MAX_FAILED_ATTEMPTS:
        FAILED_LOGINS[k]["blocked_at"] = time()
        log_security_event(
            "account_blocked",
            username,
            f"IP {ip} blocked for {BLOCK_TIME_SECONDS}s"
        )

# ------------------------
# AUTH HELPERS
# ------------------------

def current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    db.close()
    return dict(user) if user else None

def login_required(fn):
    def wrapper(*a, **kw):
        if not current_user():
            return redirect(url_for("login"))
        return fn(*a, **kw)
    wrapper.__name__ = fn.__name__
    return wrapper

def role_required(role):
    def decorator(fn):
        def wrapper(*a, **kw):
            user = current_user()
            if user["role"] != role:
                log_security_event("rbac_violation", user["username"], f"Need {role}")
                abort(403)
            return fn(*a, **kw)
        wrapper.__name__ = fn.__name__
        return wrapper
    return decorator

# ------------------------
# ROUTES
# ------------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    ip = request.remote_addr or "unknown"

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if is_blocked(username, ip):
            error = "Account temporarily blocked"
            return render_template_string(LOGIN_TEMPLATE, error=error)

        if not validate_credentials(username, password):
            register_failed(username, ip)
            log_security_event("invalid_input", username, f"IP {ip}")
            error = "Invalid input"
            return render_template_string(LOGIN_TEMPLATE, error=error)

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        db.close()

        if user and verify_password(password, user["password_hash"]):
            session["user_id"] = user["id"]
            FAILED_LOGINS.pop(_key(username, ip), None)

            last_ip = user["last_login_ip"]
            last_time = user["last_login_at"]

            if last_ip and last_ip != ip and last_time:
                delta = time() - datetime.fromisoformat(last_time).timestamp()
                if delta < 300:
                    log_security_event(
                        "impossible_travel",
                        username,
                        f"{last_ip} -> {ip} in {int(delta)}s"
                    )

            db = get_db()
            db.execute(
                "UPDATE users SET last_login_ip=?, last_login_at=? WHERE id=?",
                (ip, datetime.utcnow().isoformat(), user["id"])
            )
            db.commit()
            db.close()

            return redirect(url_for("dashboard"))

        register_failed(username, ip)
        log_security_event("failed_login", username, f"IP {ip}")
        error = "Invalid credentials"

    return render_template_string(LOGIN_TEMPLATE, error=error)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template_string(DASHBOARD_TEMPLATE, user=current_user())

@app.route("/admin")
@login_required
@role_required("admin")
def admin_panel():
    return render_template_string(ADMIN_TEMPLATE)

# ------------------------

if __name__ == "__main__":
    app.run(debug=True)
