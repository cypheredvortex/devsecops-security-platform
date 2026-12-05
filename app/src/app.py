"""Small user-management REST API used as the protected workload."""
import os
import re
import secrets
import sqlite3
from contextlib import closing
from functools import wraps

from flask import Flask, g, jsonify, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

USERNAME_RE = re.compile(r"[a-zA-Z0-9_.-]{3,32}")
TOKEN_TTL_SECONDS = 900


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("APP_SECRET_KEY", ""),
        DATABASE=os.environ.get("APP_DATABASE", "/data/app.db"),
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    app.config.update(config or {})
    # Fail closed: never start with a missing or guessable signing key.
    if len(app.config["SECRET_KEY"]) < 32:
        raise RuntimeError("APP_SECRET_KEY must be set and at least 32 characters long")

    with closing(sqlite3.connect(app.config["DATABASE"])) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS users "
            "(username TEXT PRIMARY KEY, password_hash TEXT NOT NULL)"
        )

    serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="auth-token")
    # Verified against when the user does not exist, to keep response timing similar.
    dummy_hash = generate_password_hash(secrets.token_hex(16))

    def database():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
        return g.db

    @app.teardown_appcontext
    def close_database(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'"
        return response

    def credentials():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return None
        username, password = data.get("username"), data.get("password")
        if not isinstance(username, str) or not isinstance(password, str):
            return None
        return username, password

    def require_token(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            scheme, _, token = request.headers.get("Authorization", "").partition(" ")
            if scheme != "Bearer" or not token:
                return jsonify(error="authentication required"), 401
            try:
                g.username = serializer.loads(token, max_age=TOKEN_TTL_SECONDS)
            except (BadSignature, SignatureExpired):
                return jsonify(error="invalid or expired token"), 401
            return view(*args, **kwargs)
        return wrapper

    @app.get("/healthz")
    def health():
        database().execute("SELECT 1")
        return jsonify(status="ok")

    @app.post("/users")
    def register():
        creds = credentials()
        if creds is None:
            return jsonify(error="JSON body with username and password required"), 400
        username, password = creds
        if not USERNAME_RE.fullmatch(username):
            return jsonify(error="username must be 3-32 characters: letters, digits, _ . -"), 400
        if not 12 <= len(password) <= 128:
            return jsonify(error="password must be 12-128 characters"), 400
        try:
            with database() as db:
                db.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
        except sqlite3.IntegrityError:
            return jsonify(error="username already exists"), 409
        return jsonify(username=username), 201

    @app.post("/login")
    def login():
        creds = credentials()
        if creds is None:
            return jsonify(error="JSON body with username and password required"), 400
        username, password = creds
        row = database().execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
        valid = check_password_hash(row[0] if row else dummy_hash, password)
        if not (row and valid):
            return jsonify(error="invalid credentials"), 401
        return jsonify(token=serializer.dumps(username))

    @app.get("/profile")
    @require_token
    def profile():
        return jsonify(username=g.username)

    @app.errorhandler(404)
    def not_found(_exc):
        return jsonify(error="not found"), 404

    @app.errorhandler(405)
    def method_not_allowed(_exc):
        return jsonify(error="method not allowed"), 405

    return app
