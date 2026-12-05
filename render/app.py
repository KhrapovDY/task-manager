import os
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path

import pyotp
from flask import Flask, abort, redirect, render_template_string, request, session
from prometheus_client import Counter, make_wsgi_app
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).resolve().parent
USERNAME = os.environ.get("TASK_MANAGER_USERNAME", "student")
PASSWORD = os.environ["TASK_MANAGER_PASSWORD"]
TOTP_SECRET = os.environ["TASK_MANAGER_TOTP_SECRET"]
os.umask(0o077)

app = Flask(__name__)
app.secret_key = os.environ["TASK_MANAGER_SESSION_KEY"]
app.config.update(
    SESSION_COOKIE_SECURE=os.environ.get("RENDER") == "true",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

PAGE_VIEWS = Counter(
    "taskmanager_page_views",
    "Number of visits to the main page"
)

def database():
    db = sqlite3.connect(str(BASE / "users.db"))
    db.row_factory = sqlite3.Row
    return db

def initialize_database():
    with closing(database()) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                totp_secret TEXT NOT NULL,
                last_totp_step INTEGER NOT NULL DEFAULT -1,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0
            )
        """)
        db.execute("DELETE FROM users WHERE username <> ?", (USERNAME,))
        db.execute("""
            INSERT INTO users (username, password_hash, totp_secret)
            VALUES (?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                password_hash = excluded.password_hash,
                last_totp_step = CASE WHEN totp_secret = excluded.totp_secret
                    THEN last_totp_step ELSE -1 END,
                totp_secret = excluded.totp_secret
        """, (USERNAME, generate_password_hash(PASSWORD), TOTP_SECRET))


initialize_database()


def get_user(username):
    with closing(database()) as db, db:
        return db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

def failed_attempt(username):
    with closing(database()) as db, db:
        db.execute("""
            UPDATE users
            SET failed_attempts = failed_attempts + 1,
                locked_until = CASE
                    WHEN failed_attempts + 1 >= 5 THEN ?
                    ELSE locked_until
                END
            WHERE username = ?
        """, (time.time() + 60, username))

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    return session["csrf"]

@app.before_request
def check_csrf():
    if request.method == "POST":
        expected = session.get("csrf", "")
        supplied = request.form.get("csrf", "")
        if not expected or not secrets.compare_digest(expected, supplied):
            abort(400)

def page(title, fields, error=""):
    return render_template_string("""
        <!doctype html>
        <html lang="ru">
        <meta charset="utf-8">
        <title>{{ title }}</title>
        <body style="font-family:Arial;max-width:600px;margin:60px auto">
        <h1>{{ title }}</h1>
        <p style="color:darkred">{{ error }}</p>
        <form method="post">
          <input type="hidden" name="csrf" value="{{ csrf }}">
          {% for name, label, kind in fields %}
            <p>
              <label>{{ label }}<br>
              <input name="{{ name }}" type="{{ kind }}" required>
              </label>
            </p>
          {% endfor %}
          <button type="submit">Продолжить</button>
        </form>
        </body>
        </html>
    """, title=title, fields=fields, error=error, csrf=csrf_token())

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        user = get_user(username)
        if user and user["locked_until"] > time.time():
            error = "Слишком много попыток. Подождите одну минуту."
        elif user and check_password_hash(
            user["password_hash"], request.form.get("password", "")
        ):
            session.clear()
            session["pending_user"] = username
            session["pending_until"] = time.time() + 300
            return redirect("/mfa")
        else:
            if user:
                failed_attempt(username)
            error = "Неверный логин или пароль."

    return page("Вход в Task Manager", [
        ("username", "Логин", "text"),
        ("password", "Пароль", "password"),
    ], error)

@app.route("/mfa", methods=["GET", "POST"])
def mfa():
    username = session.get("pending_user")
    if not username or session.get("pending_until", 0) < time.time():
        session.clear()
        return redirect("/login")

    user = get_user(username)
    if not user:
        session.clear()
        return redirect("/login")

    error = ""
    if request.method == "POST":
        if user["locked_until"] > time.time():
            error = "Слишком много попыток. Подождите одну минуту."
        else:
            code = request.form.get("code", "").strip()
            now = time.time()
            step = int(now // 30)
            valid = (
                len(code) == 6
                and code.isdigit()
                and pyotp.TOTP(user["totp_secret"]).verify(code, for_time=now)
            )
            if valid:
                with closing(database()) as db, db:
                    result = db.execute("""
                        UPDATE users
                        SET last_totp_step = ?,
                            failed_attempts = 0,
                            locked_until = 0
                        WHERE username = ? AND last_totp_step < ?
                    """, (step, username, step))
                    accepted = result.rowcount == 1

                if accepted:
                    session.clear()
                    session["user"] = username
                    return redirect("/")

            failed_attempt(username)
            error = "Код неверный или уже использован. Введите новый код."

    return page("Подтверждение входа — MFA", [
        ("code", "Шестизначный код с телефона", "text"),
    ], error)

@app.route("/")
def index():
    if session.get("user") != USERNAME:
        return redirect("/login")

    PAGE_VIEWS.inc()
    return render_template_string("""
        <!doctype html>
        <html lang="ru">
        <meta charset="utf-8">
        <title>Task Manager</title>
        <body style="font-family:Arial;max-width:600px;margin:60px auto">
          <h1>Welcome to Task Manager!</h1>
          <p>Пользователь: {{ username }}</p>
          <p>Вход по паролю и одноразовому коду выполнен.</p>
          <form method="post" action="/logout">
            <input type="hidden" name="csrf" value="{{ csrf }}">
            <button type="submit">Выйти</button>
          </form>
        </body>
        </html>
    """, username=session["user"], csrf=csrf_token())

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")

app.wsgi_app = DispatcherMiddleware(
    app.wsgi_app,
    {"/metrics": make_wsgi_app()}
)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
