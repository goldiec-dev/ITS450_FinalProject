"""VULNERABLE login app (CWE-117: Improper Output Neutralization for Logs).

User-controlled values are written verbatim into a plain-text, line-oriented
log. Nothing stops them from containing CR/LF or other control characters, so
one request can produce extra log lines that look exactly like real events.
"""

import logging
import os
import time

from flask import Flask, render_template, request

from users import check_credentials

LOG_FILE = os.environ.get("LOG_FILE", "vulnerable.log")

logger = logging.getLogger("vulnerable")
logger.setLevel(logging.INFO)
_handler = logging.FileHandler(LOG_FILE)
_formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
_formatter.converter = time.gmtime  # UTC, matching the Logstash date filter
_handler.setFormatter(_formatter)
logger.addHandler(_handler)

app = Flask(__name__)
PAGE = {"title": "Vulnerable App (plain-text logging)", "color": "#c0392b"}


@app.get("/")
def index():
    return render_template("login.html", **PAGE)


@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    client_ip = request.remote_addr

    # VULNERABLE: raw user input goes straight into the log line.
    if check_credentials(username, password):
        logger.info("Successful login for user: %s from %s", username, client_ip)
        return render_template("login.html", message=f"Welcome, {username}!", **PAGE)

    logger.warning("Failed login for user: %s from %s", username, client_ip)
    return render_template("login.html", message="Invalid credentials.", **PAGE), 401


@app.post("/logout")
def logout():
    username = request.form.get("username", "")
    logger.info("User logged out: %s from %s", username, request.remote_addr)
    return "Logged out\n"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001)
