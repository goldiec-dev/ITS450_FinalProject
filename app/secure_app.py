"""FIXED login app showing defensive logging.

Defenses (layered):
  1. Input validation: usernames must match an allow-list pattern.
  2. Neutralization: control characters (CR, LF, ESC, ...) are escaped and
     values are length-limited before they reach the log.
  3. Structured logging: every event is one JSON object per line, and user
     input lives in its own field. json.dumps escapes control characters, so
     a value can never end the line or forge a new event.
  4. Output encoding: Jinja2 auto-escapes anything echoed back in HTML.
"""

import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone

from flask import Flask, render_template, request

from users import check_credentials

LOG_FILE = os.environ.get("LOG_FILE", "secure.log")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
MAX_LOG_VALUE = 64


def sanitize(value: str, max_len: int = MAX_LOG_VALUE) -> str:
    """Escape non-printable characters (incl. CR/LF) and truncate."""
    out = []
    for c in value:
        if c == "\r":
            out.append("\\r")
        elif c == "\n":
            out.append("\\n")
        elif c.isprintable():
            out.append(c)
        else:
            out.append(f"\\x{ord(c):02x}")
    s = "".join(out)
    return s if len(s) <= max_len else s[:max_len] + "...[truncated]"


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "event": record.getMessage(),
        }
        entry.update(getattr(record, "fields", {}))
        # ensure_ascii=True also escapes any non-ASCII look-alike characters.
        return json.dumps(entry, ensure_ascii=True)


logger = logging.getLogger("secure")
logger.setLevel(logging.INFO)
_handler = logging.FileHandler(LOG_FILE)
_handler.setFormatter(JsonFormatter())
logger.addHandler(_handler)


def log_event(level: int, event: str, **fields) -> None:
    fields = {k: sanitize(str(v)) for k, v in fields.items()}
    fields["request_id"] = str(uuid.uuid4())
    logger.log(level, event, extra={"fields": fields})


app = Flask(__name__)
PAGE = {"title": "Secure App (structured logging)", "color": "#27ae60"}


@app.get("/")
def index():
    return render_template("login.html", **PAGE)


@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    client_ip = request.remote_addr

    if not USERNAME_RE.fullmatch(username):
        # Rejected input is still recorded, but escaped and in its own field.
        log_event(logging.WARNING, "login_rejected_invalid_username",
                  username=username, client_ip=client_ip)
        return render_template("login.html", message="Invalid username format.", **PAGE), 400

    if check_credentials(username, password):
        log_event(logging.INFO, "login_success", username=username, client_ip=client_ip)
        return render_template("login.html", message=f"Welcome, {username}!", **PAGE)

    log_event(logging.WARNING, "login_failed", username=username, client_ip=client_ip)
    return render_template("login.html", message="Invalid credentials.", **PAGE), 401


@app.post("/logout")
def logout():
    username = request.form.get("username", "")
    if not USERNAME_RE.fullmatch(username):
        log_event(logging.WARNING, "logout_rejected_invalid_username",
                  username=username, client_ip=request.remote_addr)
        return "Invalid username format.\n", 400
    log_event(logging.INFO, "logout", username=username, client_ip=request.remote_addr)
    return "Logged out\n"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5002)
