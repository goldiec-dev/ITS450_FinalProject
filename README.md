# Log Injection Demo

A research demo showing how **log injection** attacks work, how they show up in a
log pipeline (the ELK stack: Elasticsearch, Logstash, Kibana), and how secure
programming can fix this vulnerability.

## 1. What is log injection?
Applications often write user-supplied data straight into their logs, for example:

```
2026-11-02 10:15:01 INFO Failed logthemin for user: <whatever the user typed>
```

If the application doesn't validate or encode that data, an attacker can control
part of the log file. OWASP ([Log Injection](https://owasp.org/www-community/attacks/Log_Injection)) lists several consequences, some of which are listed below:

### 1.1 Forged log entries

Most plain-text logs treat a **newline (CR `\r` / LF `\n`)** as the boundary between
events. When user input containing line-break characters gets written verbatim,
one request can produce what looks like *several* log lines. The extra lines can
copy the application's real log format, so a human reader or a log parser
can't tell them apart from genuine events.

### 1.2 Masking malicious behavior

Forged entries can be used to:
- **Hide activity** by adding misleading entries (a fake "logout" or "success"
  event) that make an investigator think nothing went wrong.
- **Pollute the logs**, burying real events in noise or breaking the parsing
  rules (Logstash grok patterns, SIEM alert rules), so real attacks don't
  trigger alerts.
- **Frame another user or IP** by creating events attributed to them.

### 1.3 Attacking the log viewer (second-order injection)

Logs get read by other tools: web dashboards, terminals, scripts. If those tools
handle log content unsafely, the injected data becomes a second attack:
- **Cross-site scripting (XSS):** an admin web page that renders log lines as raw
  HTML will run any markup that was injected into the log.
- **Command injection:** scripts that pass log fields to a shell
  (`os.system`, backticks, `eval`) can be made to run commands.
- **Terminal escape sequences:** ANSI control characters in a log can change what
  `cat`/`tail` shows in an analyst's terminal.

### 1.4 How it looks in ELK

In this demo, the application writes to a log file, **Logstash** splits the file
into events (one per line) and parses each line with a grok pattern,
**Elasticsearch** stores the events, and **Kibana** lets you search them.
With the vulnerable application, one injected request shows up in Kibana as
several separate, correctly parsed events, and nothing marks the fake ones as
fake. That's the core lesson: **a log pipeline can only be as trustworthy as the
data written into it.**
## 2. Defensive programming

The fixed version of the application uses these techniques, which work best
together.

| Technique | What it does |
|---|---|
| **Neutralize line breaks** | Replace or escape `\r`, `\n` and other control characters (e.g. `\n` → `\\n`) before logging, so one input is always one log line. |
| **Structured logging (JSON)** | Log events as JSON objects with user input in its own field. The JSON encoder escapes control characters, so input can't break out of its field or forge a new event. |
| **Input validation** | Allow-list what's valid (e.g. usernames match `^[A-Za-z0-9_.-]{1,32}$`) and reject everything else *before* it reaches the log. |
| **Length limits** | Truncate logged values so attackers can't flood the logs. |
| **Encode on output** | Log viewers must HTML-encode log content when they display it (Kibana does this by default; custom dashboards often don't). |
| **Never execute log data** | Don't pass log content to a shell, `eval`, or a template engine. |
| **Protect log integrity** | Ship logs off the host quickly, restrict write access, and consider append-only storage or signing, so tampering can be detected. |

Python example of the vulnerable and fixed patterns:
```python
# VULNERABLE: raw user input is written straight into a text log
logger.info("Failed login for user: %s", username)

# SAFER: neutralize control characters
def sanitize(value: str, max_len: int = 64) -> str:
    value = value.replace("\r", "\\r").replace("\n", "\\n")
    value = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in value)
    return value[:max_len]

logger.info("Failed login for user: %s", sanitize(username))

# BEST: structured JSON logging, user input kept in its own field
logger.info(json.dumps({"event": "login_failed", "username": username}))
```

## 3. Installing the tools

These instructions are for **Ubuntu 24.04** 
### 3.1 Docker and Docker Compose
ELK and the demo app run in containers.

```bash
sudo apt update
sudo apt install -y docker.io docker-compose-v2   # or: docker-compose (v1, standalone)

# Let your user run docker without sudo (log out and back in afterwards)
sudo usermod -aG docker "$USER"

# Check
docker --version
docker compose version      # v2 plugin
# or
docker-compose --version    # v1 standalone
```
Windows/macOS: install [Docker Desktop](https://docs.docker.com/get-docker/) (includes Compose)

**Elasticsearch requirement (Linux):** raise the virtual memory map limit or
Elasticsearch won't start:

```bash
sudo sysctl -w vm.max_map_count=262144
# make it permanent:
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-elasticsearch.conf
```

Give Docker at least **4 GB of RAM** for the ELK stack.

### 3.2 ELK stack

Elastic publishes official images:

```bash
docker pull docker.elastic.co/elasticsearch/elasticsearch:8.15.0
docker pull docker.elastic.co/logstash/logstash:8.15.0
docker pull docker.elastic.co/kibana/kibana:8.15.0
```
start docker group. first add current user to docker group and logout and back in 
```
sudo usermod -aG docker $USER
sudo docker-compose up -d --build
```
`docker-compose.yml` will start all three. Once running:
- Elasticsearch: <http://localhost:9200>
- Kibana: <http://localhost:5601>. Go to **Analytics → Discover**, create a data
  view for the demo index, and browse the events.

(For a lab setup, security can be turned off with
`xpack.security.enabled=false` in the Elasticsearch environment. **Never** do
this in production.)

### 3.3 Python 3 and the demo app's dependencies

```bash
sudo apt install -y python3 python3-venv python3-pip

cd "Log Injection Demo"
python3 -m venv .venv
source .venv/bin/activate
pip install flask
```

### 3.4 Scapy (packet crafting)

Scapy is a Python library for building and sending network packets by hand.
Here it's used to send HTTP requests whose content you control byte-for-byte.

```bash
source .venv/bin/activate
pip install scapy

# Check
python -c "import scapy; print(scapy.__version__)"
```

Notes:
- Sending **raw** packets (layer 2/3) needs root: `sudo .venv/bin/python script.py`
  or `sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python)`.
- Hand-built TCP sessions over raw sockets get reset by the kernel, because it
  doesn't know about the connection. For HTTP it's simpler to use Scapy's
  `StreamSocket` over a normal TCP socket, or to add an iptables rule that drops
  outgoing RSTs during the test.
- Optional extras: `sudo apt install -y tcpdump wireshark` to watch the traffic.

### 3.5 Burp Suite Community Edition (alternative to Scapy)

Burp Suite is an intercepting HTTP proxy. You can catch a request from the
browser, edit it (including inserting raw bytes), and resend it.

1. Download the **Community Edition** for Linux from
   <https://portswigger.net/burp/communitydownload>.
2. Install it:
   ```bash
   chmod +x burpsuite_community_linux_*.sh
   ./burpsuite_community_linux_*.sh
   ```
3. Start Burp → **Proxy → Intercept**, then either use Burp's built-in browser
   ("Open browser") or point your browser at proxy `127.0.0.1:8080`.
4. Use **Repeater** (Ctrl+R on a captured request) to edit and resend requests.
   In Repeater's Inspector or Hex view you can see and edit special characters
   like CR/LF exactly.

## demo checklist

1. Start the stack: `docker-compose up -d` (or `docker compose up -d`).
2. Use the demo app normally and confirm its log events show up in Kibana.
3. Send crafted requests to the **vulnerable** app with Scapy or Burp, and look
   in Kibana for how Logstash parsed them into events.
4. Send the same requests to the **fixed** app and compare: each request
   should produce exactly one event, with the input safely escaped in its field.
5. Stop everything: `docker-compose down` (add `-v` to delete stored log data).

### Project layout

```
docker-compose.yml          ELK + both apps (ports bound to 127.0.0.1 only)
app/
  vulnerable_app.py         plain-text logging of raw input       -> logs/vulnerable.log
  secure_app.py             validation + sanitizing + JSON logging -> logs/secure.log
  users.py                  demo accounts (alice/wonderland, bob/builder)
  templates/login.html      shared login page
  test_secure_logging.py    unit tests for the defenses
logstash/pipeline/logstash.conf
                            vulnerable.log -> grok -> index demo-vulnerable
                            secure.log     -> json -> index demo-secure
scripts/
  normal_traffic.py         generates benign baseline logins
  setup_kibana.sh           creates the two Kibana data views
logs/                       shared log directory (bind-mounted into the containers)
```

| Service | URL |
|---|---|
| Vulnerable app | <http://127.0.0.1:5001> |
| Secure app | <http://127.0.0.1:5002> |
| Kibana | <http://127.0.0.1:5601> |
| Elasticsearch | <http://127.0.0.1:9200> |

Both apps have `POST /login` (`username`, `password`) and `POST /logout`
(`username`), sent as form data.

### Helper commands

```bash
docker-compose up -d --build                 # first run pulls ~2 GB of images
./scripts/setup_kibana.sh                    # create data views demo-vulnerable / demo-secure
python3 scripts/normal_traffic.py 20         # benign baseline traffic
tail -f logs/vulnerable.log logs/secure.log  # watch the raw log files
cd app && ../.venv/bin/python -m unittest -v test_secure_logging   # test the defenses
curl -X DELETE 'http://127.0.0.1:9200/demo-*'  # clear indices before re-running
```

In Kibana, compare the number of requests you sent with the number of events
created, and look at the `event_type`, `username` and `client_ip` fields. In
`demo-secure`, invalid usernames show up as `login_rejected_invalid_username`,
with control characters escaped inside the `username` field.

### Troubleshooting

- **`permission denied ... /var/run/docker.sock`:** your user isn't in the
  `docker` group yet. Run `sudo usermod -aG docker "$USER"`, then log out and
  back in (or run `newgrp docker`).
- **Elasticsearch exits right away:** check `vm.max_map_count` (section 3.1)
  and Docker's memory: `docker logs lid-elasticsearch`.
- **No events in Kibana:** check `docker logs lid-logstash`, set the time
  picker to "Last 1 hour", and confirm the files in `logs/` aren't empty.
- **Duplicate events after a restart:** Logstash re-reads the log files from
  the start (`sincedb_path => /dev/null`). Delete the indices first (see above).

---

## 5. References

- OWASP: Log Injection — <https://owasp.org/www-community/attacks/Log_Injection>
- OWASP Logging Cheat Sheet — <https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html>
- CWE-117: Improper Output Neutralization for Logs — <https://cwe.mitre.org/data/definitions/117.html>
- Elastic Docker docs — <https://www.elastic.co/guide/en/elasticsearch/reference/current/docker.html>
- Scapy docs — <https://scapy.readthedocs.io/>
- Burp Suite docs — <https://portswigger.net/burp/documentation>
