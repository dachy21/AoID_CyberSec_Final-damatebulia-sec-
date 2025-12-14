"""Combined environment setup script.

Usage:
  python scripts/setup_env.py         # init + seed
  python scripts/setup_env.py --init  # only init DB and security.log
  python scripts/setup_env.py --seed  # only seed users

This script is idempotent.
"""
import argparse
import sqlite3
import pathlib
import importlib.util
import sys


ROOT = pathlib.Path(__file__).resolve().parents[1]


def ensure_db(db_path="app.db"):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute('''
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL,
          last_login_ip TEXT,
          last_login_at TEXT
        )
    ''')
    conn.commit()
    conn.close()


def ensure_security_log():
    pathlib.Path("security.log").touch()


def load_solve_app():
    # Load app module so solve_app can import it by name
    app_spec = importlib.util.spec_from_file_location("app", ROOT / "app.py")
    app = importlib.util.module_from_spec(app_spec)
    app_spec.loader.exec_module(app)
    sys.modules["app"] = app

    # Load solve_app which depends on `app`
    spec = importlib.util.spec_from_file_location("solve_app", ROOT / "solve_app.py")
    solve_app = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(solve_app)
    return solve_app


def seed(db_path="app.db"):
    solve_app = load_solve_app()
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    users = [
        ("admin", "AdminPass123!", "admin"),
        ("alice", "alicepw", "user"),
        ("bob", "bobpw", "user"),
    ]

    for username, password, role in users:
        pw_hash = solve_app.hash_password(password)
        cur.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, pw_hash, role),
        )

    conn.commit()
    cur.execute("SELECT id, username, role FROM users ORDER BY id")
    rows = cur.fetchall()
    conn.close()
    print("Seed complete. Users in DB:")
    for r in rows:
        print(r)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--init", action="store_true", help="only initialize DB and security.log")
    p.add_argument("--seed", action="store_true", help="only seed DB with example users")
    args = p.parse_args()

    if not args.init and not args.seed:
        # default: do both
        ensure_db()
        ensure_security_log()
        seed()
        return

    if args.init:
        ensure_db()
        ensure_security_log()
        print("Initialized: app.db and security.log created/ensured")

    if args.seed:
        seed()


if __name__ == "__main__":
    main()
